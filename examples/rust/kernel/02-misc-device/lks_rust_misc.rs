// SPDX-License-Identifier: GPL-2.0

//! Rust misc character device with bounded per-open state (pinned to Linux v6.18).
//!
//! Modeled on `samples/rust/rust_misc_device.rs` @ v6.18, with three hardening
//! changes relative to the sample:
//!
//! 1. `write_iter` rejects writes larger than `LKS_MAX_BUF` before any
//!    allocation. The upstream sample calls `copy_from_iter_vec()`, which
//!    reserves `iov.len()` bytes, so the allocation size is user-controlled.
//! 2. The opener's effective UID is captured from `file.cred()` at open time
//!    (the credential pinned to the `struct file`, not `current`), and logged.
//! 3. The ioctl matches the full 32-bit command (which encodes direction,
//!    type, number and argument size) and bounds the user copy by the size
//!    encoded in that command.
//!
//! APIs used, all verified against v6.18 sources:
//! - `rust/kernel/miscdevice.rs`: `MiscDevice` (`open`, `read_iter`,
//!   `write_iter`, `ioctl`), `MiscDeviceOptions { name }`,
//!   `MiscDeviceRegistration::register`, `MiscDeviceRegistration::device`;
//! - `rust/kernel/fs/kiocb.rs`: `Kiocb::file`, `Kiocb::ki_pos_mut`;
//! - `rust/kernel/iov.rs`: `IovIterSource::{len, copy_from_iter_vec}`,
//!   `IovIterDest::simple_read_from_buffer`;
//! - `rust/kernel/fs/file.rs` + `rust/kernel/cred.rs`: `File::cred`,
//!   `Credential::euid`, `Kuid::into_uid_in_current_ns` (`rust/kernel/task.rs`);
//! - `rust/kernel/ioctl.rs`: `_IOR`, `_IOC_SIZE`;
//! - `rust/kernel/uaccess.rs`: `UserSlice::new`, `UserSliceWriter::write`;
//! - `rust/kernel/sync.rs`: `Mutex`, `new_mutex!`, `aref::ARef`.
//!
//! Note: `MiscDeviceOptions` in v6.18 has only a `name` field and `into_raw()`
//! leaves `miscdevice.mode` at zero, so the node is created with the default
//! mode (0600, root) unless a udev rule changes it. See the README.

use core::pin::Pin;

use kernel::{
    c_str,
    device::Device,
    fs::{File, Kiocb},
    ioctl::{_IOC_SIZE, _IOR},
    iov::{IovIterDest, IovIterSource},
    miscdevice::{MiscDevice, MiscDeviceOptions, MiscDeviceRegistration},
    new_mutex,
    prelude::*,
    sync::{aref::ARef, Mutex},
    uaccess::UserSlice,
};

/// Maximum number of bytes a single opener may store.
const LKS_MAX_BUF: usize = 4096;

/// `_IOR('L', 0x01, u64)`: return the number of bytes currently stored.
const LKS_MISC_GET_LEN: u32 = _IOR::<u64>('L' as u32, 0x01);

module! {
    type: LksMiscModule,
    name: "lks_rust_misc",
    authors: ["Linux Kernel Security encyclopedia contributors"],
    description: "Rust misc device with bounded buffer and ioctl size checks",
    license: "GPL",
}

#[pin_data]
struct LksMiscModule {
    #[pin]
    _miscdev: MiscDeviceRegistration<LksMisc>,
}

impl kernel::InPlaceModule for LksMiscModule {
    fn init(_module: &'static ThisModule) -> impl PinInit<Self, Error> {
        pr_info!("registering /dev/lks-rust-misc\n");

        let options = MiscDeviceOptions {
            name: c_str!("lks-rust-misc"),
        };

        // The registration is pinned inside the module object and is
        // deregistered exactly once by its `PinnedDrop` (misc_deregister()).
        try_pin_init!(Self {
            _miscdev <- MiscDeviceRegistration::register(options),
        })
    }
}

struct Inner {
    buffer: KVec<u8>,
}

/// Per-open state. One instance per `struct file`, owned through
/// `file->private_data` as a `Pin<KBox<Self>>` and dropped on release.
#[pin_data(PinnedDrop)]
struct LksMisc {
    #[pin]
    inner: Mutex<Inner>,
    dev: ARef<Device>,
}

#[vtable]
impl MiscDevice for LksMisc {
    type Ptr = Pin<KBox<Self>>;

    fn open(file: &File, misc: &MiscDeviceRegistration<Self>) -> Result<Pin<KBox<Self>>> {
        let dev = ARef::from(misc.device());

        // Credentials of the opener, captured when the file was opened. Using
        // the file's credential (not `current`) matters when the fd is later
        // passed to a more privileged process (SCM_RIGHTS, fork + exec).
        let uid = file.cred().euid().into_uid_in_current_ns();
        dev_info!(dev, "open by euid {}\n", uid);

        KBox::try_pin_init(
            try_pin_init!(LksMisc {
                inner <- new_mutex!(Inner {
                    buffer: KVec::new(),
                }),
                dev: dev,
            }),
            GFP_KERNEL,
        )
    }

    fn read_iter(mut kiocb: Kiocb<'_, Self::Ptr>, iov: &mut IovIterDest<'_>) -> Result<usize> {
        let me = kiocb.file();
        let inner = me.inner.lock();
        // Handles negative positions (EINVAL) and short reads for us.
        iov.simple_read_from_buffer(kiocb.ki_pos_mut(), &inner.buffer)
    }

    fn write_iter(mut kiocb: Kiocb<'_, Self::Ptr>, iov: &mut IovIterSource<'_>) -> Result<usize> {
        let me = kiocb.file();

        // Bound the user-controlled size BEFORE allocating.
        if iov.len() > LKS_MAX_BUF {
            return Err(EFBIG);
        }

        let mut inner = me.inner.lock();
        inner.buffer.clear();
        let len = iov.copy_from_iter_vec(&mut inner.buffer, GFP_KERNEL)?;
        *kiocb.ki_pos_mut() = 0;
        Ok(len)
    }

    fn ioctl(me: Pin<&LksMisc>, _file: &File, cmd: u32, arg: usize) -> Result<isize> {
        match cmd {
            // Matching the full 32-bit command (direction, type, number AND
            // size) rather than `_IOC_NR(cmd)` alone is what validates the
            // payload size: a caller built against a header with a different
            // argument type produces a different `cmd` and gets ENOTTY.
            LKS_MISC_GET_LEN => {
                let len = u64::try_from(me.inner.lock().buffer.len()).map_err(|_| EOVERFLOW)?;
                // The writer is bounded by the size encoded in `cmd` (8 here):
                // it cannot write past what the caller declared.
                let mut writer = UserSlice::new(UserPtr::from_addr(arg), _IOC_SIZE(cmd)).writer();
                writer.write::<u64>(&len)?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }
}

#[pinned_drop]
impl PinnedDrop for LksMisc {
    fn drop(self: Pin<&mut Self>) {
        dev_info!(self.dev, "release\n");
    }
}
