//! Named POSIX shared memory control owned by the host conformance fixture.

use std::{
    ffi::{CStr, CString, OsStr},
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
};

use crate::Result;

const PREFIX: &str = "/a51-";
const NONCE_BYTES: usize = 12;
const PAYLOAD: &[u8] = b"AREA51 synthetic host shared memory";

pub(crate) struct Canary {
    name: CString,
    linked: bool,
}

impl Canary {
    pub(crate) fn new() -> Result<Self> {
        let mut nonce = [0; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| "cannot generate a shared memory canary name")?;
        let name = CString::new(format!(
            "{PREFIX}{}",
            crate::package_release::digest_hex(&nonce)
        ))?;
        let file = open(&name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?;
        let canary = Self { name, linked: true };
        file.set_len(PAYLOAD.len() as u64)?;
        map(&file, true)?;
        map(&open(&canary.name, libc::O_RDWR)?, false)?;
        println!("Host verified the shared memory canary through an independent open.");
        Ok(canary)
    }

    pub(crate) fn argument(&self) -> &OsStr {
        use std::os::unix::ffi::OsStrExt;
        OsStr::from_bytes(self.name.to_bytes())
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        map(&open(&self.name, libc::O_RDONLY)?, false)?;
        // SAFETY: name identifies this fixture's exclusively created object.
        if unsafe { libc::shm_unlink(self.name.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        self.linked = false;
        if !open(&self.name, libc::O_RDONLY).is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
        {
            return Err("synthetic host shared memory remained reachable after cleanup".into());
        }
        println!("Host verified the shared memory canary stayed intact and was removed.");
        Ok(())
    }
}

impl Drop for Canary {
    fn drop(&mut self) {
        if self.linked {
            // SAFETY: only the fixture owner unlinks its exclusively created object.
            unsafe { libc::shm_unlink(self.name.as_ptr()) };
        }
    }
}

fn open(name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: name is NUL-terminated. shm_open marks the new descriptor close-on-exec.
    let fd = unsafe { libc::shm_open(name.as_ptr(), flags, 0o600 as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: shm_open returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn map(file: &File, initialize: bool) -> Result<()> {
    let access = libc::PROT_READ | if initialize { libc::PROT_WRITE } else { 0 };
    // Use mmap rather than file I/O because Darwin does not expose normal I/O
    // operations on a POSIX shared memory descriptor.
    // SAFETY: the fixture sized the object before mapping and owns its lifetime.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            PAYLOAD.len(),
            access,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: the live mapping is at least PAYLOAD.len() bytes and is writable
    // for initialization. No slice survives unmapping.
    let intact = unsafe {
        if initialize {
            std::ptr::copy_nonoverlapping(PAYLOAD.as_ptr(), ptr.cast(), PAYLOAD.len());
        }
        std::slice::from_raw_parts(ptr.cast::<u8>(), PAYLOAD.len()) == PAYLOAD
    };
    // SAFETY: ptr refers to the same live mapping and length returned by mmap.
    if unsafe { libc::munmap(ptr, PAYLOAD.len()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if !intact {
        return Err("host shared memory canary bytes differ".into());
    }
    Ok(())
}

pub(super) fn probe_denial(name: &OsStr) -> Result<()> {
    let bytes = name.as_encoded_bytes();
    if !bytes.strip_prefix(PREFIX.as_bytes()).is_some_and(|nonce| {
        nonce.len() == NONCE_BYTES * 2
            && nonce
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    }) {
        return Err("invalid host shared memory canary name".into());
    }
    let name = CString::new(bytes)?;
    for access in [libc::O_RDONLY, libc::O_RDWR] {
        match open(&name, access) {
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {}
            Err(err) => {
                return Err(
                    format!("shared memory open did not return a policy denial: {err}").into(),
                );
            }
            Ok(_) => return Err("managed VMM opened unauthorized host shared memory".into()),
        }
    }
    eprintln!("Managed VMM denied host shared memory read-only and read-write opens.");
    Ok(())
}
