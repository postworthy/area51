//! Canonical bounded staging and exact receipt for reviewed Rust Assembly.

use std::io::{self, Read, Write};

use crate::{
    protocol,
    repository_capsule::RepositoryPath,
    repository_oracle::{OracleCase, OraclePlan},
};

pub const STAGE_REPOSITORY_ASSEMBLY: u8 = 89;
pub const REPOSITORY_ASSEMBLY_STAGED: u8 = 1;
pub const RUN_REPOSITORY_ASSEMBLY: u8 = 2;
pub const REPOSITORY_ASSEMBLY_PASSED: u8 = 3;
pub const REPOSITORY_ASSEMBLY_FAILED: u8 = 4;
pub const REPOSITORY_ASSEMBLY_OBSERVED: u8 = 5;

const VERSION: u8 = 1;
const RUST_2024_TEST_RECIPE: u8 = 1;
const RUST_2024_EXECUTE_ORACLE_RECIPE: u8 = 2;
const MAX_FILES: usize = 8;
const MAX_FILE_BYTES: usize = 4096;
const MAX_SOURCE_BYTES: usize = 32_768;

/// The exact staged sources, entry, and fixed reviewed Rust recipe.
#[derive(Debug, Eq, PartialEq)]
pub struct RepositoryAssembly {
    entry: RepositoryPath,
    files: Vec<(RepositoryPath, Vec<u8>)>,
    oracle: Option<OracleCase>,
}

impl RepositoryAssembly {
    pub fn new(entry: RepositoryPath, files: Vec<(RepositoryPath, Vec<u8>)>) -> io::Result<Self> {
        if !(1..=MAX_FILES).contains(&files.len())
            || files.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(invalid(
                "Assembly sources must be bounded, unique and ordered",
            ));
        }
        if !files.iter().any(|(path, _)| *path == entry) {
            return Err(invalid("Assembly entry has no exact reviewed Rust source"));
        }
        let mut total = 0;
        for (index, (path, bytes)) in files.iter().enumerate() {
            if !path.as_str().ends_with(".rs")
                || !(1..=MAX_FILE_BYTES).contains(&bytes.len())
                || bytes.contains(&0)
                || std::str::from_utf8(bytes).is_err()
            {
                return Err(invalid(
                    "Assembly source must be bounded NUL-free UTF-8 Rust",
                ));
            }
            total += bytes.len();
            if total > MAX_SOURCE_BYTES
                || files[..index]
                    .iter()
                    .any(|(earlier, _)| paths_alias(earlier, path))
            {
                return Err(invalid("Assembly sources exceed their byte bound or alias"));
            }
        }
        Ok(Self {
            entry,
            files,
            oracle: None,
        })
    }

    /// Authorize exactly one literal invocation in one fresh compiler guest.
    pub fn new_oracle(
        entry: RepositoryPath,
        files: Vec<(RepositoryPath, Vec<u8>)>,
        case: OracleCase,
    ) -> io::Result<Self> {
        let mut plan = Self::new(entry, files)?;
        plan.oracle = Some(case);
        Ok(plan)
    }

    pub fn oracle_case(&self) -> Option<&OracleCase> {
        self.oracle.as_ref()
    }

    pub fn entry(&self) -> &RepositoryPath {
        &self.entry
    }

    pub fn files(&self) -> &[(RepositoryPath, Vec<u8>)] {
        &self.files
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write(&mut bytes)?;
        Ok(bytes)
    }

    pub fn from_bytes(mut bytes: &[u8]) -> io::Result<Self> {
        let plan = Self::read(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(invalid("Assembly stage has trailing bytes"));
        }
        Ok(plan)
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        let recipe = if self.oracle.is_some() {
            RUST_2024_EXECUTE_ORACLE_RECIPE
        } else {
            RUST_2024_TEST_RECIPE
        };
        stream.write_all(&[VERSION, recipe])?;
        self.entry.write(stream)?;
        stream.write_all(&[self.files.len() as u8])?;
        for (path, bytes) in &self.files {
            path.write(stream)?;
            stream.write_all(&(bytes.len() as u16).to_be_bytes())?;
            stream.write_all(bytes)?;
        }
        if let Some(case) = &self.oracle {
            OraclePlan::new(vec![case.clone()])?.write(stream)?;
        }
        Ok(())
    }

    /// Read one stage, leaving the next broker frame untouched.
    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        let [version, recipe] = protocol::read::<2>(stream)?;
        if version != VERSION
            || !matches!(
                recipe,
                RUST_2024_TEST_RECIPE | RUST_2024_EXECUTE_ORACLE_RECIPE
            )
        {
            return Err(invalid("unsupported Assembly stage version or recipe"));
        }
        let entry = RepositoryPath::read(stream)?;
        let [count] = protocol::read(stream)?;
        let count = usize::from(count);
        if !(1..=MAX_FILES).contains(&count) {
            return Err(invalid("Assembly stage source count exceeds its bound"));
        }
        let mut files = Vec::with_capacity(count);
        let mut remaining = MAX_SOURCE_BYTES;
        for _ in 0..count {
            let path = RepositoryPath::read(stream)?;
            let size = usize::from(u16::from_be_bytes(protocol::read(stream)?));
            if !(1..=MAX_FILE_BYTES.min(remaining)).contains(&size) {
                return Err(invalid("Assembly stage source length exceeds its bound"));
            }
            let mut bytes = vec![0; size];
            stream.read_exact(&mut bytes)?;
            remaining -= size;
            files.push((path, bytes));
        }
        if recipe == RUST_2024_EXECUTE_ORACLE_RECIPE {
            let oracle = OraclePlan::read(stream)?;
            let [case] = oracle.cases() else {
                return Err(invalid(
                    "Assembly Oracle recipe requires exactly one case per guest",
                ));
            };
            Self::new_oracle(entry, files, case.clone())
        } else {
            Self::new(entry, files)
        }
    }

    /// Check the guest's bounded canonical readback against the reviewed stage.
    pub fn verify_receipt(&self, stream: &mut impl Read) -> io::Result<()> {
        if &Self::read(stream)? != self {
            return Err(invalid(
                "Assembly receipt differs from the exact reviewed stage",
            ));
        }
        Ok(())
    }
}

fn paths_alias(first: &RepositoryPath, second: &RepositoryPath) -> bool {
    for (left, right) in first.as_str().split('/').zip(second.as_str().split('/')) {
        if !left.eq_ignore_ascii_case(right) {
            return false;
        }
        if left != right {
            return true;
        }
    }
    // Equal names and a file used as the parent of another file both alias.
    true
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(value: &str) -> RepositoryPath {
        RepositoryPath::new(value).unwrap()
    }

    fn source(value: &str) -> (RepositoryPath, Vec<u8>) {
        (path(value), b"fn example() {}\n".to_vec())
    }

    #[test]
    fn repository_assembly_requires_exact_canonical_stage_and_receipt() -> io::Result<()> {
        let plan = RepositoryAssembly::new(
            path("src/tests.rs"),
            vec![source("src/example.rs"), source("src/tests.rs")],
        )?;
        let bytes = plan.encode()?;
        assert_eq!(RepositoryAssembly::from_bytes(&bytes)?, plan);
        assert_eq!(plan.entry(), &path("src/tests.rs"));
        assert_eq!(plan.files()[0], source("src/example.rs"));
        for cut in 0..bytes.len() {
            assert!(RepositoryAssembly::from_bytes(&bytes[..cut]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(7);
        assert!(RepositoryAssembly::from_bytes(&trailing).is_err());
        let mut stream = trailing.as_slice();
        plan.verify_receipt(&mut stream)?;
        assert_eq!(stream, &[7]);

        let mut changed = bytes;
        let last = changed.len() - 1;
        changed[last] = b' ';
        assert!(plan.verify_receipt(&mut changed.as_slice()).is_err());
        let crossed = RepositoryAssembly::new(path("src/example.rs"), plan.files().to_vec())?;
        assert!(
            plan.verify_receipt(&mut crossed.encode()?.as_slice())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn repository_assembly_rejects_aliases_invalid_text_and_wrong_recipe() -> io::Result<()> {
        for selected in [
            ["src/main.rs", "src/main.rs"],
            ["src/tests.rs", "src/main.rs"],
            ["src/Main.rs", "src/main.rs"],
            ["Src/rules.rs", "src/main.rs"],
            ["src/main.rs", "src/main.rs/tests.rs"],
            ["src/main.rs", "src/main.txt"],
        ] {
            let files = selected.into_iter().map(source).collect();
            assert!(RepositoryAssembly::new(path(selected[0]), files).is_err());
        }
        assert!(RepositoryAssembly::new(path("src/Main.rs"), vec![source("src/main.rs")]).is_err());
        for bytes in [
            b"\0".to_vec(),
            vec![0xff],
            vec![],
            vec![b'a'; MAX_FILE_BYTES + 1],
        ] {
            assert!(
                RepositoryAssembly::new(path("main.rs"), vec![(path("main.rs"), bytes)]).is_err()
            );
        }
        let plan = RepositoryAssembly::new(path("main.rs"), vec![source("main.rs")])?;
        let mut inbound = plan.encode()?;
        inbound[1] = RUST_2024_TEST_RECIPE + 1;
        assert!(RepositoryAssembly::from_bytes(&inbound).is_err());
        inbound[1] = RUST_2024_TEST_RECIPE;
        inbound[4..11].copy_from_slice(b"../x.rs");
        assert!(RepositoryAssembly::from_bytes(&inbound).is_err());
        Ok(())
    }

    #[test]
    fn repository_oracle_recipe_binds_every_literal_and_keeps_one_case_per_guest() -> io::Result<()>
    {
        let case = |arg: &str, stdin: &[u8], size, hash, exit| {
            OracleCase::new(vec![arg.into()], stdin.to_vec(), size, hash, exit)
        };
        let recipe = |case: OracleCase| {
            RepositoryAssembly::new_oracle(path("main.rs"), vec![source("main.rs")], case)
        };
        let exact = case("--one value", b"\0\xFF", 2, [4; 32], 7)?;
        let approved = recipe(exact.clone())?;
        let encoded = approved.encode()?;
        assert_eq!(&encoded[..2], &[VERSION, RUST_2024_EXECUTE_ORACLE_RECIPE]);
        assert_eq!(
            RepositoryAssembly::from_bytes(&encoded)?.oracle_case(),
            Some(&exact)
        );
        for crossed in [
            case("--other", b"\0\xFF", 2, [4; 32], 7)?,
            case("--one value", b"\0\xFE", 2, [4; 32], 7)?,
            case("--one value", b"\0\xFF", 3, [4; 32], 7)?,
            case("--one value", b"\0\xFF", 2, [5; 32], 7)?,
            case("--one value", b"\0\xFF", 2, [4; 32], 8)?,
        ] {
            assert!(
                approved
                    .verify_receipt(&mut recipe(crossed)?.encode()?.as_slice())
                    .is_err()
            );
        }
        let test = RepositoryAssembly::new(path("main.rs"), vec![source("main.rs")])?.encode()?;
        assert_eq!(&test[..2], &[VERSION, RUST_2024_TEST_RECIPE]);
        assert!(
            RepositoryAssembly::from_bytes(&test)?
                .oracle_case()
                .is_none()
        );
        assert!(approved.verify_receipt(&mut test.as_slice()).is_err());
        let mut multi = test;
        multi[1] = RUST_2024_EXECUTE_ORACLE_RECIPE;
        OraclePlan::new(vec![exact.clone(), exact])?.write(&mut multi)?;
        assert!(RepositoryAssembly::from_bytes(&multi).is_err());
        assert!(RepositoryAssembly::from_bytes(&encoded[..encoded.len() - 1]).is_err());
        Ok(())
    }

    #[test]
    fn repository_assembly_enforces_frame_bounds_before_reading_sources() -> io::Result<()> {
        let bounded = (0..MAX_FILES)
            .map(|index| (path(&format!("src/{index}.rs")), vec![b'a'; MAX_FILE_BYTES]))
            .collect();
        let plan = RepositoryAssembly::new(path("src/0.rs"), bounded)?;
        assert_eq!(RepositoryAssembly::from_bytes(&plan.encode()?)?, plan);

        let mut inbound = vec![VERSION, RUST_2024_TEST_RECIPE];
        path("main.rs").write(&mut inbound)?;
        inbound.push((MAX_FILES + 1) as u8);
        let err = RepositoryAssembly::from_bytes(&inbound).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        *inbound.last_mut().unwrap() = 1;
        path("main.rs").write(&mut inbound)?;
        inbound.extend_from_slice(&((MAX_FILE_BYTES + 1) as u16).to_be_bytes());
        let err = RepositoryAssembly::from_bytes(&inbound).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        Ok(())
    }
}
