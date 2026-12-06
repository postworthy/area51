//! Fixed private file and socket fixture for overlapping managed guest conformance.

use area51::protocol::{self as p, *};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::OpenOptionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::Duration,
};

const FILE: &str = "area51-sibling-canary";
const SOCKET: &str = "area51-sibling-canary.sock";
type Bytes = [u8; SIBLING_CANARY_BYTES];

pub(super) fn probe(
    broker: &mut (impl Read + Write),
    state: &mut Option<Canary>,
) -> io::Result<()> {
    let directory = Path::new("/dev/shm");
    match p::read(broker)? {
        [SIBLING_CANARY_STAGE] if state.is_none() => {
            let canary = Canary::create(directory, p::read(broker)?)?;
            let observed = canary.observe()?;
            *state = Some(canary);
            broker.write_all(&[REPLY])?;
            broker.write_all(&observed)
        }
        [SIBLING_CANARY_DENIAL] if state.is_none() => {
            require_absence(directory)?;
            broker.write_all(&[REPLY])
        }
        [SIBLING_CANARY_FINISH] => {
            let canary = state.take().ok_or(io::ErrorKind::InvalidData)?;
            let observed = canary.observe()?;
            canary.remove()?;
            require_absence(directory)?;
            broker.write_all(&[REPLY])?;
            broker.write_all(&observed)
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

pub(super) struct Canary {
    file: PathBuf,
    socket: PathBuf,
    listener: UnixListener,
}

impl Canary {
    fn create(directory: &Path, contents: Bytes) -> io::Result<Self> {
        let socket = directory.join(SOCKET);
        let file = directory.join(FILE);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)?
            .write_all(&contents)?;
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            file,
            socket,
            listener,
        })
    }

    fn observe(&self) -> io::Result<Bytes> {
        let mut file = File::open(&self.file)?;
        let bytes = p::read::<SIBLING_CANARY_BYTES>(&mut file)?;
        if file.read(&mut [0])? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut client = UnixStream::connect(&self.socket)?;
        client.set_read_timeout(Some(Duration::from_secs(1)))?;
        let (mut server, _) = self.listener.accept()?;
        server.write_all(&bytes)?;
        if p::read::<SIBLING_CANARY_BYTES>(&mut client)? != bytes {
            return Err(io::Error::other("guest-local socket canary differs"));
        }
        Ok(bytes)
    }

    fn remove(self) -> io::Result<()> {
        drop(self.listener);
        fs::remove_file(self.socket)?;
        fs::remove_file(self.file)
    }
}

fn require_absence(directory: &Path) -> io::Result<()> {
    if !File::open(directory.join(FILE)).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        return Err(io::Error::other("sibling canary file was not absent"));
    }
    if !UnixStream::connect(directory.join(SOCKET))
        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        return Err(io::Error::other("sibling canary socket was not absent"));
    }
    Ok(())
}

#[cfg(all(test, target_env = "gnu"))]
mod tests {
    use super::*;

    #[test]
    fn verifies_live_canary_and_detects_each_visible_endpoint() -> io::Result<()> {
        let first = tempfile::tempdir()?;
        let second = tempfile::tempdir()?;
        let initial = [13; SIBLING_CANARY_BYTES];
        let owner = Canary::create(first.path(), initial)?;
        assert_eq!(owner.observe()?, initial);
        require_absence(second.path())?;
        assert_eq!(
            require_absence(first.path()).unwrap_err().to_string(),
            "sibling canary file was not absent"
        );
        assert_eq!(owner.observe()?, initial);
        fs::remove_file(&owner.file)?;
        assert_eq!(
            require_absence(first.path()).unwrap_err().to_string(),
            "sibling canary socket was not absent"
        );
        fs::write(&owner.file, initial)?;
        owner.remove()?;
        require_absence(first.path())
    }
}
