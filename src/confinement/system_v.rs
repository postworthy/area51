//! A private System V shared memory fixture owned by the conformance observer.

use std::{ffi::OsStr, io, ptr};

use crate::Result;

const PAYLOAD: &[u8] = b"AREA51 synthetic System V shared memory";

pub(crate) struct Canary(Option<libc::c_int>);

impl Canary {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: IPC_PRIVATE creates a new owner-only segment of the requested size.
        let id = unsafe { libc::shmget(libc::IPC_PRIVATE, PAYLOAD.len(), 0o600) };
        if id < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let canary = Self(Some(id));
        let first = Mapping::attach(id, 0)?;
        // SAFETY: the fixture owns the new writeable mapping, which is at least PAYLOAD.len() bytes.
        unsafe { ptr::copy_nonoverlapping(PAYLOAD.as_ptr(), first.0.cast(), PAYLOAD.len()) };
        first.detach()?;
        let second = Mapping::attach(id, libc::SHM_RDONLY)?;
        second.verify()?;
        second.detach()?;
        println!("Host verified the System V shared memory canary through a separate attachment.");
        Ok(canary)
    }

    pub(crate) fn argument(&self) -> Result<String> {
        Ok(self
            .0
            .ok_or("missing System V shared memory segment")?
            .to_string())
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        let id = self.0.ok_or("missing System V shared memory segment")?;
        let mapping = Mapping::attach(id, libc::SHM_RDONLY)?;
        mapping.verify()?;
        mapping.detach()?;
        remove(id)?;
        self.0 = None;
        if !Mapping::attach(id, libc::SHM_RDONLY)
            .is_err_and(|error| matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EIDRM)))
        {
            return Err("synthetic System V shared memory remained reachable after cleanup".into());
        }
        println!("Host verified the System V shared memory canary stayed intact and was removed.");
        Ok(())
    }
}

impl Drop for Canary {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            let _ = remove(id);
        }
    }
}

fn remove(id: libc::c_int) -> io::Result<()> {
    // SAFETY: id is the observer's exclusive fixture. IPC_RMID ignores the buffer pointer.
    if unsafe { libc::shmctl(id, libc::IPC_RMID, ptr::null_mut()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct Mapping(*mut libc::c_void);

impl Mapping {
    fn attach(id: libc::c_int, flags: libc::c_int) -> io::Result<Self> {
        // SAFETY: passing a null address asks the kernel to select the mapping address.
        let ptr = unsafe { libc::shmat(id, ptr::null(), flags) };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(ptr))
    }

    fn verify(&self) -> Result<()> {
        // SAFETY: only called for the observer's live attachment to the segment sized above.
        let bytes = unsafe { std::slice::from_raw_parts(self.0.cast::<u8>(), PAYLOAD.len()) };
        if bytes != PAYLOAD {
            return Err("host System V shared memory canary bytes differ".into());
        }
        Ok(())
    }

    fn detach(mut self) -> io::Result<()> {
        // SAFETY: self owns this live attachment.
        if unsafe { libc::shmdt(self.0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        self.0 = ptr::null_mut();
        Ok(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: any attachment still held by self came from a successful shmat.
            unsafe { libc::shmdt(self.0) };
        }
    }
}

pub(super) fn probe_denial(argument: &OsStr) -> Result<()> {
    let id: libc::c_int = argument
        .to_str()
        .ok_or("invalid System V shared memory ID")?
        .parse()?;
    if id < 0 {
        return Err("invalid System V shared memory ID".into());
    }
    for flags in [libc::SHM_RDONLY, 0] {
        match Mapping::attach(id, flags) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            Err(error) => {
                return Err(format!(
                    "System V shared memory attachment did not return a policy denial: {error}"
                )
                .into());
            }
            Ok(_) => return Err("managed VMM attached unauthorized System V shared memory".into()),
        }
    }
    eprintln!(
        "Managed VMM denied host System V shared memory read-only and read-write attachments."
    );
    Ok(())
}
