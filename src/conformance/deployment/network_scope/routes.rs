//! Observe configured IPv4 and IPv6 default forwarding rows.
//!
//! This does not evaluate policy rules, specific routes, resolver selection, or
//! changes that revert between reads. The independent authority still owns
//! effective egress policy and the restore epoch.

use std::io;

#[cfg(any(target_os = "macos", test))]
mod darwin;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
pub(super) use darwin::current;
#[cfg(target_os = "linux")]
pub(super) use linux::current;

type Rows = Vec<Vec<u8>>;
const MAX_DUMP_BYTES: usize = 1024 * 1024;

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}
