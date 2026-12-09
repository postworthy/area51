//! Bounded materialization transport. Paths are derived from an enum and
//! binary digests. Neither party can send a guest or Director path.

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    path::PathBuf,
};

use crate::protocol;

pub const MATERIALIZE_OCI: u8 = 0xa9;
pub const MATERIALIZED_OCI: u8 = 0xaa;
pub const MIB: u64 = 1024 * 1024;
pub const MAX_INPUT: u64 = 128 * MIB;
pub const MAX_EXPANDED: u64 = 256 * MIB;
pub const MAX_DISK: u64 = 384 * MIB;
const MAX_OBJECTS: usize = 68;
const MAX_METADATA: u64 = MIB;

pub type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layer {
    Tar(Hash),
    Gzip(Hash),
    Zstd(Hash),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Entry {
    Layout,
    Index,
    Blob(Option<Layer>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Object {
    pub entry: Entry,
    pub digest: Hash,
    pub bytes: u64,
}

impl Object {
    pub fn relative_path(&self) -> PathBuf {
        match self.entry {
            Entry::Layout => "oci-layout".into(),
            Entry::Index => "index.json".into(),
            Entry::Blob(_) => {
                use std::fmt::Write as _;
                let mut name = String::with_capacity(64);
                for byte in self.digest {
                    write!(&mut name, "{byte:02x}").expect("write to String");
                }
                PathBuf::from("blobs/sha256").join(name)
            }
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn validate(objects: &[Object]) -> io::Result<()> {
    if !(5..=MAX_OBJECTS).contains(&objects.len()) {
        return Err(invalid("invalid OCI provisioning object count"));
    }
    let mut total = 0u64;
    let mut names = BTreeSet::new();
    for (index, object) in objects.iter().enumerate() {
        let valid_kind = match index {
            0 => object.entry == Entry::Layout,
            1 => object.entry == Entry::Index,
            2 | 3 => object.entry == Entry::Blob(None),
            _ => matches!(object.entry, Entry::Blob(Some(_))),
        };
        let bound = if index < 4 { MAX_METADATA } else { MAX_INPUT };
        if !valid_kind
            || !(1..=bound).contains(&object.bytes)
            || !names.insert(object.relative_path())
        {
            return Err(invalid(
                "invalid, duplicate or oversized OCI provisioning object",
            ));
        }
        total += object.bytes;
        if total > MAX_INPUT {
            return Err(invalid("OCI provisioning input exceeds the total bound"));
        }
    }
    Ok(())
}

pub fn write_plan(out: &mut impl Write, objects: &[Object]) -> io::Result<()> {
    validate(objects)?;
    out.write_all(&[objects.len() as u8])?;
    for object in objects {
        let (tag, diff) = match object.entry {
            Entry::Layout => (1, None),
            Entry::Index => (2, None),
            Entry::Blob(None) => (3, None),
            Entry::Blob(Some(Layer::Tar(hash))) => (4, Some(hash)),
            Entry::Blob(Some(Layer::Gzip(hash))) => (5, Some(hash)),
            Entry::Blob(Some(Layer::Zstd(hash))) => (6, Some(hash)),
        };
        out.write_all(&[tag])?;
        out.write_all(&object.digest)?;
        out.write_all(&object.bytes.to_be_bytes())?;
        if let Some(hash) = diff {
            out.write_all(&hash)?;
        }
    }
    Ok(())
}

pub fn read_plan(reader: &mut impl Read) -> io::Result<Vec<Object>> {
    let count = usize::from(protocol::read::<1>(reader)?[0]);
    if !(5..=MAX_OBJECTS).contains(&count) {
        return Err(invalid("invalid OCI provisioning object count"));
    }
    let mut objects = Vec::with_capacity(count);
    for _ in 0..count {
        let [tag] = protocol::read(reader)?;
        let digest = protocol::read(reader)?;
        let bytes = u64::from_be_bytes(protocol::read(reader)?);
        let entry = match tag {
            1 => Entry::Layout,
            2 => Entry::Index,
            3 => Entry::Blob(None),
            4 => Entry::Blob(Some(Layer::Tar(protocol::read(reader)?))),
            5 => Entry::Blob(Some(Layer::Gzip(protocol::read(reader)?))),
            6 => Entry::Blob(Some(Layer::Zstd(protocol::read(reader)?))),
            _ => return Err(invalid("unknown OCI provisioning object kind")),
        };
        objects.push(Object {
            entry,
            digest,
            bytes,
        });
    }
    validate(&objects)?;
    Ok(objects)
}

pub fn copy_verified(
    input: &mut impl Read,
    output: &mut impl Write,
    bytes: u64,
    digest: Hash,
) -> io::Result<()> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut remaining = bytes;
    while remaining > 0 {
        let len = remaining.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..len])?;
        output.write_all(&buffer[..len])?;
        hash.update(&buffer[..len]);
        remaining -= len as u64;
    }
    if <Hash>::from(hash.finalize()) != digest {
        return Err(invalid("OCI provisioning bytes differ from their digest"));
    }
    Ok(())
}

pub fn output_size(expanded: u64) -> u64 {
    (expanded + expanded / 8)
        .div_ceil(MIB)
        .saturating_add(64)
        .clamp(128, MAX_DISK / MIB)
        * MIB
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_plan_rejects_duplicate_wrong_kind_and_total_overflow() -> io::Result<()> {
        let entries = [
            Entry::Layout,
            Entry::Index,
            Entry::Blob(None),
            Entry::Blob(None),
            Entry::Blob(Some(Layer::Gzip([9; 32]))),
        ];
        let mut objects: Vec<_> = entries
            .into_iter()
            .enumerate()
            .map(|(i, entry)| Object {
                entry,
                digest: [i as u8; 32],
                bytes: 20,
            })
            .collect();
        let mut wire = Vec::new();
        write_plan(&mut wire, &objects)?;
        assert_eq!(read_plan(&mut wire.as_slice())?, objects);
        assert!(read_plan(&mut &wire[..wire.len() - 1]).is_err());
        assert!(objects[4].relative_path().starts_with("blobs/sha256"));
        objects[4].bytes = MAX_INPUT;
        assert!(write_plan(&mut Vec::new(), &objects).is_err());
        objects[4].bytes = 20;
        objects[4].digest = objects[3].digest;
        assert!(write_plan(&mut Vec::new(), &objects).is_err());
        objects[4].entry = Entry::Index;
        assert!(write_plan(&mut Vec::new(), &objects).is_err());
        Ok(())
    }

    #[test]
    fn streamed_object_checks_exact_bytes_and_leaves_the_next_frame() -> io::Result<()> {
        let digest = Sha256::digest(b"abc").into();
        let mut input = b"abcNEXT".as_slice();
        let mut output = Vec::new();
        copy_verified(&mut input, &mut output, 3, digest)?;
        assert_eq!(output, b"abc");
        assert_eq!(input, b"NEXT");
        assert!(copy_verified(&mut b"ab".as_slice(), &mut io::sink(), 3, digest).is_err());
        assert!(copy_verified(&mut b"abd".as_slice(), &mut io::sink(), 3, digest).is_err());
        Ok(())
    }
}
