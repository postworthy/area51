//! Read exact, explicitly selected text files from a Director checkout.

use std::{
    ffi::CString,
    fmt::Write as _,
    fs::{File, Metadata, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use area51::repository_capsule::RepositoryPath;

pub(crate) struct Checkout(File);

impl Checkout {
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
        // Normalize trailing separators and "." so they cannot obscure the
        // final root component from O_NOFOLLOW.
        let root: PathBuf = root.components().collect();
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map(Self)
    }

    pub(crate) fn read(&self, relative: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
        let relative = RepositoryPath::new(relative)?;
        let mut components = relative.as_str().split('/').peekable();
        let mut directory = None;
        while let Some(component) = components.next() {
            let parent = directory.as_ref().unwrap_or(&self.0);
            if components.peek().is_none() {
                return read_file_at(parent.as_raw_fd(), component, max_bytes);
            }
            directory = Some(open_at(parent.as_raw_fd(), component, libc::O_DIRECTORY)?);
        }
        unreachable!("validated selector has a final component")
    }
}

fn open_at(parent: RawFd, name: &str, flags: libc::c_int) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
    open_component(parent, &name, flags)
}

fn open_component(parent: RawFd, name: &std::ffi::CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: The caller holds the parent descriptor and the C string is one component.
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | flags,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh descriptor owned by this function.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn read_file_at(parent: RawFd, component: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
    let name = CString::new(component).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: The descriptor, component and output buffer are valid for this call.
    let result = unsafe {
        libc::fstatat(
            parent,
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful fstatat initialized the stat structure.
    let selected = unsafe { metadata.assume_init() };
    if selected.st_mode & libc::S_IFMT != libc::S_IFREG || selected.st_nlink != 1 {
        return Err(not_regular());
    }
    let file = open_component(parent, &name, libc::O_NONBLOCK | libc::O_NOCTTY)?;
    let opened = file.metadata()?;
    #[cfg(target_os = "linux")]
    let device = selected.st_dev;
    #[cfg(target_os = "macos")]
    let device = selected.st_dev as u64;
    if (opened.dev(), opened.ino()) != (device, selected.st_ino) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "checkout input was replaced before opening",
        ));
    }
    read_text(&file, max_bytes)
}

fn read_text(file: &File, max_bytes: usize) -> io::Result<Vec<u8>> {
    let before = file.metadata()?;
    if !before.is_file() || before.nlink() != 1 {
        return Err(not_regular());
    }
    let limit = max_bytes as u64;
    if before.len() > limit {
        return Err(input_too_large());
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(input_too_large());
    }
    let after = file.metadata()?;
    if !after.is_file()
        || after.nlink() != 1
        || after.len() != before.len()
        || after.len() != bytes.len() as u64
        || change_stamp(&after) != change_stamp(&before)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "checkout input changed while reading its bytes",
        ));
    }
    if bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "checkout input must be UTF-8 text without NUL bytes",
        ));
    }
    Ok(bytes)
}

fn not_regular() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "checkout input must be a singly linked regular file",
    )
}

fn change_stamp(data: &Metadata) -> (i64, i64, i64, i64) {
    (
        data.mtime(),
        data.mtime_nsec(),
        data.ctime(),
        data.ctime_nsec(),
    )
}

fn input_too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "checkout input exceeds its byte limit",
    )
}

/// Renders encoded JSON as ASCII without changing the decoded text.
pub(crate) fn escape_json_for_terminal(encoded: &str) -> String {
    let mut escaped = String::with_capacity(encoded.len());
    for character in encoded.chars() {
        match character {
            '\n' | ' '..='~' => escaped.push(character),
            '\t' | '\r' => escaped.push(' '),
            _ => {
                for unit in character.encode_utf16(&mut [0; 2]) {
                    write!(escaped, "\\u{unit:04x}").expect("cannot fail writing to a String");
                }
            }
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn checkout_reads_exact_named_bytes_from_a_pinned_root() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("checkout");
        fs::create_dir_all(root.join("src/bin"))?;
        let bytes = b"// caf\xc3\xa9\r\nfn main() {}\n";
        fs::write(root.join("src/bin/Main.rs"), bytes)?;
        let checkout = Checkout::open(&root)?;
        let moved = temporary.path().join("moved");
        fs::rename(&root, &moved)?;
        fs::create_dir_all(root.join("src/bin"))?;
        fs::write(root.join("src/bin/Main.rs"), b"replacement root")?;
        assert_eq!(checkout.read("src/bin/Main.rs", bytes.len())?, bytes);
        assert!(checkout.read("src/bin/Main.rs", bytes.len() - 1).is_err());
        Ok(())
    }

    #[test]
    fn checkout_rejects_noncanonical_selectors() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let checkout = Checkout::open(temporary.path())?;
        for invalid in [
            "",
            "../main.rs",
            "/main.rs",
            "src/../main.rs",
            "src/./main.rs",
            ".git/config",
            "src/.hidden",
            "src//main.rs",
            "src/main.rs/",
            "src\\main.rs",
            "src/bad\0name",
            "src/sp ace",
            "src/µ.rs",
        ] {
            assert_eq!(
                checkout.read(invalid, 1024).unwrap_err().to_string(),
                "invalid canonical checkout-relative file path",
                "{invalid:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn checkout_rejects_symlinks_nonregular_inputs_and_hardlinks() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("checkout");
        let outside = temporary.path().join("outside");
        fs::create_dir(&root)?;
        fs::create_dir(&outside)?;
        let foreign = outside.join("main.rs");
        fs::write(&foreign, b"external text")?;
        let linked_root = temporary.path().join("linked");
        symlink(&root, &linked_root)?;
        assert!(Checkout::open(&linked_root).is_err());
        assert!(Checkout::open(&linked_root.join(".")).is_err());
        let checkout = Checkout::open(&root)?;
        symlink(&foreign, root.join("linked.rs"))?;
        symlink(&outside, root.join("linked-dir"))?;
        fs::create_dir(root.join("directory.rs"))?;
        fs::hard_link(&foreign, root.join("hardlink.rs"))?;
        let fifo_name = CString::new("pipe").unwrap();
        // SAFETY: Checkout holds the descriptor and the C string names one component.
        if unsafe { libc::mkfifoat(checkout.0.as_raw_fd(), fifo_name.as_ptr(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for selector in [
            "linked.rs",
            "linked-dir/main.rs",
            "directory.rs",
            "hardlink.rs",
            "pipe",
        ] {
            assert!(checkout.read(selector, 64).is_err(), "{selector}");
        }
        Ok(())
    }

    #[test]
    fn checkout_rejects_non_text_without_changing_valid_bytes() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let checkout = Checkout::open(temporary.path())?;
        fs::write(temporary.path().join("invalid.rs"), [0xFF])?;
        fs::write(temporary.path().join("nul.rs"), b"a\0b")?;
        fs::write(temporary.path().join("empty.rs"), b"")?;
        assert!(checkout.read("invalid.rs", 64).is_err());
        assert!(checkout.read("nul.rs", 64).is_err());
        assert!(checkout.read("empty.rs", 0)?.is_empty());
        Ok(())
    }
}
