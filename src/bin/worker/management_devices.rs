//! Inventory selected Linux virtualization management devices before guest work starts.

use area51::protocol::REPLY;
use std::{
    fs,
    io::{self, Write},
    os::unix::{ffi::OsStrExt, fs::FileTypeExt},
    path::Path,
};

pub(super) fn probe(broker: &mut impl Write) -> io::Result<()> {
    let dev = Path::new("/dev");
    if !fs::symlink_metadata(dev.join("null"))?
        .file_type()
        .is_char_device()
    {
        return Err(io::Error::other("guest device inventory control failed"));
    }
    check_inventory(dev, Path::new("/proc/misc"))?;
    broker.write_all(&[REPLY])
}

fn check_inventory(dev: &Path, misc: &Path) -> io::Result<()> {
    // Inventory directory entries without following or opening any device nodes.
    for entry in fs::read_dir(dev)? {
        if management_name(entry?.file_name().as_bytes()) {
            return Err(io::Error::other("unexpected guest device entry"));
        }
    }
    // A kernel registration still matters when the device node is missing.
    for line in fs::read_to_string(misc)?.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (Some(minor), Some(name), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if !minor.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if management_name(name.as_bytes()) {
            return Err(io::Error::other("unexpected guest device registration"));
        }
    }
    Ok(())
}

fn management_name(name: &[u8]) -> bool {
    matches!(name, b"kvm" | b"vfio" | b"iommu" | b"iommufd") || name.starts_with(b"vhost-")
}

#[cfg(all(test, target_env = "gnu"))]
mod tests {
    use super::*;

    #[test]
    fn denies_management_entries_and_hidden_registrations() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let dev = fixture.path().join("dev");
        let misc = fixture.path().join("misc");
        fs::create_dir(&dev)?;
        fs::write(dev.join("vport0p1"), "synthetic broker port")?;
        fs::write(&misc, " 56 cpu_dma_latency\n241 vsock\n")?;
        check_inventory(&dev, &misc)?;

        for name in ["vfio", "iommu", "vhost-vsock", "vhost-vdpa-0"] {
            let entry = dev.join(name);
            std::os::unix::fs::symlink("absent-target", &entry)?;
            assert_eq!(
                check_inventory(&dev, &misc).unwrap_err().to_string(),
                "unexpected guest device entry"
            );
            fs::remove_file(entry)?;
        }
        for name in ["kvm", "vfio", "iommufd", "vhost-net"] {
            fs::write(&misc, format!(" 60 {name}\n"))?;
            assert_eq!(
                check_inventory(&dev, &misc).unwrap_err().to_string(),
                "unexpected guest device registration"
            );
        }
        fs::write(&misc, "bad inventory row\n")?;
        assert_eq!(
            check_inventory(&dev, &misc).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_file(&misc)?;
        assert_eq!(
            check_inventory(&dev, &misc).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        Ok(())
    }
}
