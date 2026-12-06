//! Local network observations bound to the protected deployment review.

use std::{
    collections::BTreeSet, ffi::CStr, fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt,
};

use sha2::{Digest, Sha256};

use crate::{Result, package_release};

mod routes;

struct Interfaces(*mut libc::ifaddrs);

impl Drop for Interfaces {
    fn drop(&mut self) {
        // SAFETY: getifaddrs allocated the list and this guard owns it.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

pub(super) fn current() -> Result<String> {
    let mut head = std::ptr::null_mut();
    // SAFETY: the pointer refers to a live writable slot for the list head.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if head.is_null() {
        return Err("no host network interfaces available for protected admission".into());
    }
    let interfaces = Interfaces(head);
    let mut addresses = BTreeSet::new();
    let mut next = interfaces.0;
    while !next.is_null() {
        // SAFETY: each entry and its pointers belong to the live getifaddrs list.
        let entry = unsafe { &*next };
        next = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        // SAFETY: getifaddrs provides the live address and a NUL-terminated name.
        let Some(address) = (unsafe { ip_bytes(entry.ifa_addr) }) else {
            continue;
        };
        let mask = if entry.ifa_netmask.is_null() {
            None
        } else {
            // SAFETY: the non-null mask belongs to this interface record.
            unsafe { ip_bytes(entry.ifa_netmask) }
        };
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        // Bind interface address, netmask and flags. Exclude transport counters.
        addresses.insert((name.to_bytes(), address, mask, entry.ifa_flags));
    }
    if addresses.is_empty() {
        return Err("no host IP interface addresses available for protected admission".into());
    }

    let mut resolver = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/etc/resolv.conf")?
        .take(65_537)
        .read_to_end(&mut resolver)?;
    if resolver.len() > 65_536 {
        return Err(
            "host resolver configuration exceeds the protected admission size bound".into(),
        );
    }
    digest(
        &serde_json::to_vec(&addresses)?,
        &routes::current()?,
        &resolver,
    )
}

fn digest(addresses: &[u8], routes: &[Vec<u8>], resolver: &[u8]) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"AREA51 protected local network scope v2\0");
    for bytes in [addresses, &serde_json::to_vec(routes)?, resolver] {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    Ok(package_release::digest_hex(&hash.finalize()))
}

/// The pointer must refer to a live sockaddr obtained from getifaddrs.
unsafe fn ip_bytes(address: *const libc::sockaddr) -> Option<Vec<u8>> {
    // SAFETY: callers guarantee the sockaddr and its concrete family storage.
    let family = unsafe { (*address).sa_family as libc::c_int };
    let (offset, width, family_size) = match family {
        libc::AF_INET => (
            std::mem::offset_of!(libc::sockaddr_in, sin_addr),
            4,
            std::mem::size_of::<libc::sockaddr_in>(),
        ),
        libc::AF_INET6 => (
            std::mem::offset_of!(libc::sockaddr_in6, sin6_addr),
            16,
            std::mem::size_of::<libc::sockaddr_in6>(),
        ),
        _ => return None,
    };
    // BSD may omit trailing zero bytes from a netmask sockaddr.
    #[cfg(target_os = "macos")]
    let family_size = family_size.min(unsafe { (*address).sa_len as usize });
    let mut bytes = vec![0; width];
    let available = family_size.saturating_sub(offset).min(width);
    if available != 0 {
        // SAFETY: offset and available were bounded against the sockaddr size.
        let raw =
            unsafe { std::slice::from_raw_parts(address.cast::<u8>().add(offset), available) };
        bytes[..available].copy_from_slice(raw);
    }
    if family == libc::AF_INET6 {
        let offset = std::mem::offset_of!(libc::sockaddr_in6, sin6_scope_id);
        let scope = if family_size >= offset + std::mem::size_of::<u32>() {
            // SAFETY: the complete scope ID is within the live sockaddr.
            unsafe {
                address
                    .cast::<u8>()
                    .add(offset)
                    .cast::<u32>()
                    .read_unaligned()
            }
        } else {
            0
        };
        bytes.extend(scope.to_be_bytes());
    }
    Some(bytes)
}

#[cfg(test)]
#[test]
fn route_observation_changes_the_v2_digest_without_address_or_resolver_changes() -> Result<()> {
    let address_rows = b"[]";
    let resolver = b"nameserver 192.0.2.53\n";
    let first = digest(address_rows, &[b"first default".to_vec()], resolver)?;
    assert_ne!(
        first,
        digest(address_rows, &[b"other default".to_vec()], resolver)?
    );
    let mut old = Sha256::new();
    old.update(b"AREA51 protected local network scope v1\0");
    old.update(address_rows);
    old.update([0]);
    old.update(resolver);
    assert_ne!(
        digest(address_rows, &[], resolver)?,
        package_release::digest_hex(&old.finalize())
    );
    Ok(())
}
