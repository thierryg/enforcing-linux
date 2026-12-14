// SPDX-License-Identifier: MIT
//! Rust counterpart of demo.c: the same "copy into a 16-byte buffer" request
//! cannot overflow, because slice indexing is bounds-checked. With
//! `-C overflow-checks=on` arithmetic overflow also panics in release builds.

use std::env;
use std::process::ExitCode;

fn copy_checked(src: &str) -> Result<usize, String> {
    let mut buf = [0u8; 16];
    let bytes = src.as_bytes();
    // `get_mut(..n)` returns None instead of writing out of bounds.
    let dst = buf
        .get_mut(..bytes.len())
        .ok_or_else(|| format!("input of {} bytes does not fit in 16", bytes.len()))?;
    dst.copy_from_slice(bytes);
    Ok(bytes.len())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("copy") => match args.get(2) {
            Some(s) => match copy_checked(s) {
                Ok(n) => {
                    println!("copied {n} bytes");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("refused: {e}");
                    ExitCode::FAILURE
                }
            },
            None => {
                eprintln!("missing argument");
                ExitCode::FAILURE
            }
        },
        Some("add") => {
            // u8::MAX + 1: wraps silently without overflow-checks,
            // panics with them.
            let base: u8 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(255);
            let r = base + std::hint::black_box(1u8);
            println!("{base} + 1 = {r}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: rust-demo copy <s> | add <u8>");
            ExitCode::FAILURE
        }
    }
}
