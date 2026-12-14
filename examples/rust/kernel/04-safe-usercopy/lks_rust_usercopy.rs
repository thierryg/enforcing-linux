// SPDX-License-Identifier: GPL-2.0

//! Safe user-space copies in a Rust misc device (pinned to Linux v6.18).
//!
//! The ioctl ABI uses fixed-width fields only (no `long`, no pointers-as-
//! pointers, no implicit padding), so the same layout is valid for 32-bit
//! and 64-bit callers:
//!
//! ```c
//! struct lks_uc_buf {      /* 16 bytes */
//!     __u64 ptr;           /* user address of the data            */
//!     __u32 len;           /* length in bytes                     */
//!     __u32 flags;         /* must be 0 (reserved for extensions) */
//! };
//! struct lks_uc_info {     /* 16 bytes */
//!     __u32 name_len;
//!     __u32 blob_len;
//!     __u64 generation;
//! };
//! ```
//!
//! This module contains no `unsafe` block. Header structs are parsed field by
//! field with `UserSliceReader::read::<u64/u32>()` (primitive integers already
//! implement `FromBytes` in `rust/kernel/transmute.rs`), so no driver-side
//! `unsafe impl FromBytes` is needed, and replies are written field by field
//! with `UserSliceWriter::write`, so no padding byte can leak.
//!
//! APIs used, verified against v6.18 sources:
//! - `rust/kernel/uaccess.rs`: `UserPtr::from_addr`, `UserSlice::new`,
//!   `UserSlice::{reader, writer}`, `UserSliceReader::{read, read_all, len,
//!   strcpy_into_buf}`, `UserSliceWriter::{write, write_slice}`;
//!   `strcpy_into_buf` first appears in v6.17, `UserPtr` became a newtype in v6.17.
//! - `rust/kernel/ioctl.rs`: `_IOW`, `_IOR`, `_IOC_SIZE`;
//! - `rust/kernel/miscdevice.rs`: `MiscDevice::{open, ioctl}`.

use core::pin::Pin;

use kernel::{
    c_str,
    fs::File,
    ioctl::{_IOC_SIZE, _IOR, _IOW},
    miscdevice::{MiscDevice, MiscDeviceOptions, MiscDeviceRegistration},
    new_mutex,
    prelude::*,
    sync::Mutex,
    uaccess::{UserSlice, UserSliceReader},
};

/// Size-only mirror of `struct lks_uc_buf`, used to encode the ioctl numbers.
/// Never constructed: it only feeds `size_of` in `_IOW`/`_IOR`.
#[allow(dead_code)]
#[repr(C)]
struct LksUcBuf {
    _ptr: u64,
    _len: u32,
    _flags: u32,
}

/// Size-only mirror of `struct lks_uc_info`.
#[allow(dead_code)]
#[repr(C)]
struct LksUcInfo {
    _name_len: u32,
    _blob_len: u32,
    _generation: u64,
}

const LKS_UC_SET_NAME: u32 = _IOW::<LksUcBuf>('L' as u32, 0x10);
const LKS_UC_PUT_BLOB: u32 = _IOW::<LksUcBuf>('L' as u32, 0x11);
const LKS_UC_GET_BLOB: u32 = _IOW::<LksUcBuf>('L' as u32, 0x12);
const LKS_UC_GET_INFO: u32 = _IOR::<LksUcInfo>('L' as u32, 0x13);

/// Maximum name length, including the terminating NUL.
const LKS_NAME_MAX: usize = 32;
/// Maximum blob size accepted from user space.
const LKS_BLOB_MAX: usize = 4096;

module! {
    type: LksUsercopyModule,
    name: "lks_rust_usercopy",
    authors: ["Linux Kernel Security encyclopedia contributors"],
    description: "Rust misc device demonstrating bounded, unsafe-free user copies",
    license: "GPL",
}

#[pin_data]
struct LksUsercopyModule {
    #[pin]
    _miscdev: MiscDeviceRegistration<LksUsercopy>,
}

impl kernel::InPlaceModule for LksUsercopyModule {
    fn init(_module: &'static ThisModule) -> impl PinInit<Self, Error> {
        let options = MiscDeviceOptions {
            name: c_str!("lks-rust-usercopy"),
        };
        try_pin_init!(Self {
            _miscdev <- MiscDeviceRegistration::register(options),
        })
    }
}

struct Inner {
    name: KVec<u8>,
    blob: KVec<u8>,
    generation: u64,
}

#[pin_data]
struct LksUsercopy {
    #[pin]
    inner: Mutex<Inner>,
}

/// A validated `struct lks_uc_buf`.
struct BufArg {
    ptr: UserPtr,
    len: usize,
}

impl BufArg {
    /// Parse and validate the 16-byte header. Every field is checked before
    /// it is used: `flags` must be zero, `len` must not exceed `max`, and
    /// `ptr` must fit in `usize` (relevant on 32-bit kernels).
    fn parse(mut hdr: UserSliceReader, max: usize) -> Result<Self> {
        let ptr = hdr.read::<u64>()?;
        let len = hdr.read::<u32>()?;
        let flags = hdr.read::<u32>()?;

        if flags != 0 {
            return Err(EINVAL);
        }
        let len = usize::try_from(len).map_err(|_| EINVAL)?;
        if len > max {
            return Err(E2BIG);
        }
        let addr = usize::try_from(ptr).map_err(|_| EFAULT)?;
        Ok(BufArg {
            ptr: UserPtr::from_addr(addr),
            len,
        })
    }

    /// A reader limited to exactly `len` bytes: the length bound travels with
    /// the slice, so a later read cannot exceed it.
    fn reader(&self) -> UserSliceReader {
        UserSlice::new(self.ptr, self.len).reader()
    }
}

impl LksUsercopy {
    fn set_name(&self, arg: BufArg) -> Result<isize> {
        let mut buf = [0u8; LKS_NAME_MAX];
        // strncpy_from_user() underneath; always NUL-terminated, never reads
        // more than min(arg.len, LKS_NAME_MAX) bytes.
        let name = arg.reader().strcpy_into_buf(&mut buf)?;
        let bytes = name.to_bytes();

        if bytes.iter().any(|b| !b.is_ascii_graphic()) {
            return Err(EINVAL); // reject control characters and spaces
        }

        let mut copy = KVec::with_capacity(bytes.len(), GFP_KERNEL)?;
        copy.extend_from_slice(bytes, GFP_KERNEL)?;

        let mut inner = self.inner.lock();
        inner.name = copy;
        inner.generation = inner.generation.wrapping_add(1);
        Ok(0)
    }

    fn put_blob(&self, arg: BufArg) -> Result<isize> {
        // Copy into a fresh buffer first, outside the lock: a faulting user
        // page then never leaves the stored blob half-updated.
        let mut data = KVec::with_capacity(arg.len, GFP_KERNEL)?;
        arg.reader().read_all(&mut data, GFP_KERNEL)?;

        let mut inner = self.inner.lock();
        inner.blob = data;
        inner.generation = inner.generation.wrapping_add(1);
        Ok(0)
    }

    fn get_blob(&self, arg: BufArg) -> Result<isize> {
        let inner = self.inner.lock();
        let n = core::cmp::min(arg.len, inner.blob.len());
        let mut writer = UserSlice::new(arg.ptr, n).writer();
        writer.write_slice(&inner.blob[..n])?;
        isize::try_from(n).map_err(|_| EOVERFLOW)
    }

    fn get_info(&self, arg: usize) -> Result<isize> {
        let (name_len, blob_len, generation) = {
            let inner = self.inner.lock();
            (inner.name.len(), inner.blob.len(), inner.generation)
        };
        let mut w = UserSlice::new(UserPtr::from_addr(arg), size_of::<LksUcInfo>()).writer();
        w.write::<u32>(&u32::try_from(name_len).map_err(|_| EOVERFLOW)?)?;
        w.write::<u32>(&u32::try_from(blob_len).map_err(|_| EOVERFLOW)?)?;
        w.write::<u64>(&generation)?;
        Ok(0)
    }
}

#[vtable]
impl MiscDevice for LksUsercopy {
    type Ptr = Pin<KBox<Self>>;

    fn open(_file: &File, _misc: &MiscDeviceRegistration<Self>) -> Result<Pin<KBox<Self>>> {
        KBox::try_pin_init(
            try_pin_init!(LksUsercopy {
                inner <- new_mutex!(Inner {
                    name: KVec::new(),
                    blob: KVec::new(),
                    generation: 0,
                }),
            }),
            GFP_KERNEL,
        )
    }

    fn ioctl(me: Pin<&LksUsercopy>, _file: &File, cmd: u32, arg: usize) -> Result<isize> {
        // `cmd` is matched as a whole, so in every arm below `_IOC_SIZE(cmd)`
        // equals the size of the declared argument type; a caller using a
        // different struct size produces a different `cmd` and gets ENOTTY.
        // The header reader is bounded by that size: reading a field past it
        // fails with EFAULT instead of touching adjacent user memory.
        let hdr = || UserSlice::new(UserPtr::from_addr(arg), _IOC_SIZE(cmd)).reader();

        match cmd {
            LKS_UC_SET_NAME => me.set_name(BufArg::parse(hdr(), LKS_NAME_MAX)?),
            LKS_UC_PUT_BLOB => me.put_blob(BufArg::parse(hdr(), LKS_BLOB_MAX)?),
            LKS_UC_GET_BLOB => me.get_blob(BufArg::parse(hdr(), LKS_BLOB_MAX)?),
            LKS_UC_GET_INFO => me.get_info(arg),
            _ => Err(ENOTTY),
        }
    }
}
