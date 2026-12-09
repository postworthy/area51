//! Canonical bounded staging and exact receipt for reviewed Rust Assembly.

use std::io::{self, Read, Write};

use crate::{
    protocol,
    repository_capsule::RepositoryPath,
    repository_oracle::{OracleCase, OraclePlan},
};

mod cargo;
pub use cargo::{MAX_CARGO_LOCK_BYTES, OfflineCargoPins, offline_cargo_vendor_digest};

pub const STAGE_REPOSITORY_ASSEMBLY: u8 = 89;
pub const REPOSITORY_ASSEMBLY_STAGED: u8 = 1;
pub const RUN_REPOSITORY_ASSEMBLY: u8 = 2;
pub const REPOSITORY_ASSEMBLY_PASSED: u8 = 3;
pub const REPOSITORY_ASSEMBLY_FAILED: u8 = 4;
pub const REPOSITORY_ASSEMBLY_OBSERVED: u8 = 5;
pub const REPOSITORY_ASSEMBLY_CARGO_LOCK: u8 = 6;

const VERSION: u8 = 1;
const PATCH_TEST_VERSION: u8 = 2;
const OFFLINE_CARGO_VERSION: u8 = 3;
const PYTHON_CHECK_VERSION: u8 = 4;
const RUST_2024_TEST_RECIPE: u8 = 1;
const RUST_2024_EXECUTE_ORACLE_RECIPE: u8 = 2;
const OFFLINE_CARGO_RECIPE: u8 = 3;
const PYTHON_CHECK_RECIPE: u8 = 4;
const MAX_FILES: usize = 8;
const MAX_FILE_BYTES: usize = crate::repository_capsule::MAX_REPOSITORY_OUTPUT_BYTES;
const MAX_SOURCE_BYTES: usize = MAX_FILES * MAX_FILE_BYTES;

/// The exact staged sources, entry, and fixed reviewed Rust recipe.
#[derive(Debug, Eq, PartialEq)]
pub struct RepositoryAssembly {
    entry: RepositoryPath,
    files: Vec<(RepositoryPath, Vec<u8>)>,
    oracle: Option<OracleCase>,
    patch_test: bool,
    cargo: Option<OfflineCargoPins>,
    python: bool,
}

impl RepositoryAssembly {
    pub fn new(entry: RepositoryPath, files: Vec<(RepositoryPath, Vec<u8>)>) -> io::Result<Self> {
        Self::bounded(entry, files, false, None, false)
    }

    /// A separately reviewed verification stage for a bounded patch candidate.
    /// It uses the fixed Rust test recipe, not arbitrary guest commands.
    pub fn new_patch_test(
        entry: RepositoryPath,
        files: Vec<(RepositoryPath, Vec<u8>)>,
    ) -> io::Result<Self> {
        Self::bounded(entry, files, true, None, false)
    }

    pub fn new_offline_cargo(
        files: Vec<(RepositoryPath, Vec<u8>)>,
        pins: OfflineCargoPins,
    ) -> io::Result<Self> {
        Self::bounded(
            RepositoryPath::new("Cargo.toml")?,
            files,
            false,
            Some(pins),
            false,
        )
    }

    pub fn new_python_check(
        entry: RepositoryPath,
        files: Vec<(RepositoryPath, Vec<u8>)>,
        case: OracleCase,
    ) -> io::Result<Self> {
        let mut plan = Self::bounded(entry, files, false, None, true)?;
        plan.oracle = Some(case);
        Ok(plan)
    }

    fn bounded(
        entry: RepositoryPath,
        files: Vec<(RepositoryPath, Vec<u8>)>,
        patch_test: bool,
        cargo: Option<OfflineCargoPins>,
        python: bool,
    ) -> io::Result<Self> {
        let (file_count, file_size, source_size) = limits(patch_test || cargo.is_some() || python);
        if !(1..=file_count).contains(&files.len())
            || files.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(invalid(
                "Assembly sources must be bounded, unique and ordered",
            ));
        }
        if !files.iter().any(|(path, _)| *path == entry) {
            return Err(invalid("Assembly entry has no exact reviewed file"));
        }
        let mut total = 0;
        for (index, (path, bytes)) in files.iter().enumerate() {
            let path_allowed = if cargo.is_some() {
                cargo::allowed_path(path)
            } else {
                path.as_str().ends_with(if python { ".py" } else { ".rs" })
            };
            if !path_allowed
                || !(1..=file_size).contains(&bytes.len())
                || bytes.contains(&0)
                || std::str::from_utf8(bytes).is_err()
            {
                return Err(invalid(
                    "Assembly stage requires bounded NUL-free UTF-8 and recipe paths",
                ));
            }
            total += bytes.len();
            if total > source_size
                || files[..index]
                    .iter()
                    .any(|(earlier, _)| paths_alias(earlier, path))
            {
                return Err(invalid("Assembly sources exceed their byte bound or alias"));
            }
        }
        if let Some(pins) = cargo {
            cargo::check(&files, pins)?;
        }
        Ok(Self {
            entry,
            files,
            oracle: None,
            patch_test,
            cargo,
            python,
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

    pub fn offline_cargo_pins(&self) -> Option<OfflineCargoPins> {
        self.cargo
    }

    pub fn is_python_check(&self) -> bool {
        self.python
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
        let recipe = if self.python {
            PYTHON_CHECK_RECIPE
        } else if self.cargo.is_some() {
            OFFLINE_CARGO_RECIPE
        } else if self.oracle.is_some() {
            RUST_2024_EXECUTE_ORACLE_RECIPE
        } else {
            RUST_2024_TEST_RECIPE
        };
        stream.write_all(&[
            if self.python {
                PYTHON_CHECK_VERSION
            } else if self.cargo.is_some() {
                OFFLINE_CARGO_VERSION
            } else if self.patch_test {
                PATCH_TEST_VERSION
            } else {
                VERSION
            },
            recipe,
        ])?;
        if let Some(pins) = self.cargo {
            stream.write_all(&pins.vendor_sha256)?;
            stream.write_all(&pins.expected_lock_sha256)?;
        }
        self.entry.write(stream)?;
        stream.write_all(&[self.files.len() as u8])?;
        for (path, bytes) in &self.files {
            path.write(stream)?;
            if self.patch_test || self.cargo.is_some() || self.python {
                stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
            } else {
                stream.write_all(&(bytes.len() as u16).to_be_bytes())?;
            }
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
        let patch_test = version == PATCH_TEST_VERSION;
        let offline = (version, recipe) == (OFFLINE_CARGO_VERSION, OFFLINE_CARGO_RECIPE);
        let python = (version, recipe) == (PYTHON_CHECK_VERSION, PYTHON_CHECK_RECIPE);
        if !matches!(
            (version, recipe),
            (
                VERSION,
                RUST_2024_TEST_RECIPE | RUST_2024_EXECUTE_ORACLE_RECIPE
            ) | (PATCH_TEST_VERSION, RUST_2024_TEST_RECIPE)
                | (OFFLINE_CARGO_VERSION, OFFLINE_CARGO_RECIPE)
                | (PYTHON_CHECK_VERSION, PYTHON_CHECK_RECIPE)
        ) {
            return Err(invalid("unsupported Assembly stage version or recipe"));
        }
        let cargo = if offline {
            Some(OfflineCargoPins {
                vendor_sha256: protocol::read(stream)?,
                expected_lock_sha256: protocol::read(stream)?,
            })
        } else {
            None
        };
        let (file_count, file_size, source_size) = limits(patch_test || offline || python);
        let entry = RepositoryPath::read(stream)?;
        if offline && entry.as_str() != "Cargo.toml" {
            return Err(invalid(
                "offline Cargo stage requires the exact root manifest entry",
            ));
        }
        let [count] = protocol::read(stream)?;
        let count = usize::from(count);
        if !(1..=file_count).contains(&count) {
            return Err(invalid("Assembly stage source count exceeds its bound"));
        }
        let mut files = Vec::with_capacity(count);
        let mut remaining = source_size;
        for _ in 0..count {
            let path = RepositoryPath::read(stream)?;
            let size = if patch_test || offline || python {
                u32::from_be_bytes(protocol::read(stream)?) as usize
            } else {
                usize::from(u16::from_be_bytes(protocol::read(stream)?))
            };
            if !(1..=file_size.min(remaining)).contains(&size) {
                return Err(invalid("Assembly stage source length exceeds its bound"));
            }
            let mut bytes = vec![0; size];
            stream.read_exact(&mut bytes)?;
            remaining -= size;
            files.push((path, bytes));
        }
        if recipe == RUST_2024_EXECUTE_ORACLE_RECIPE || python {
            let oracle = OraclePlan::read(stream)?;
            let [case] = oracle.cases() else {
                return Err(invalid(
                    "Assembly Oracle recipe requires exactly one case per guest",
                ));
            };
            if python {
                Self::new_python_check(entry, files, case.clone())
            } else {
                Self::new_oracle(entry, files, case.clone())
            }
        } else {
            Self::bounded(entry, files, patch_test, cargo, false)
        }
    }

    /// Check the guest's bounded canonical readback against the reviewed stage.
    pub fn verify_receipt(&self, stream: &mut impl Read) -> io::Result<()> {
        // Use only lengths from the trusted stage. A legacy receipt must
        // not be able to select the larger patch wire format, nor can a
        // malformed length make the host read past the expected frame.
        self.write(&mut ExactReceipt(stream))
    }
}

struct ExactReceipt<'a, R>(&'a mut R);

impl<R: Read> Write for ExactReceipt<'_, R> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut buffer = [0; 8192];
        for chunk in bytes.chunks(buffer.len()) {
            let received = &mut buffer[..chunk.len()];
            self.0.read_exact(received)?;
            if received != chunk {
                return Err(invalid(
                    "Assembly receipt differs from the exact reviewed stage",
                ));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn limits(patch_test: bool) -> (usize, usize, usize) {
    if patch_test {
        (
            crate::repository_capsule::MAX_PATCH_INPUTS,
            crate::source_bundle::MAX_REPOSITORY_SOURCE_BYTES,
            crate::source_bundle::MAX_CHECKOUT_STAGED_BYTES,
        )
    } else {
        (MAX_FILES, MAX_FILE_BYTES, MAX_SOURCE_BYTES)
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
    fn python_check_is_a_distinct_bounded_recipe() -> io::Result<()> {
        use sha2::{Digest, Sha256};
        let entry = path("check.py");
        let case = OracleCase::new(
            vec!["2".into()],
            vec![],
            3,
            Sha256::digest(b"ok\n").into(),
            0,
        )?;
        let files = vec![(entry.clone(), b"print('ok')\n".to_vec())];
        assert!(
            RepositoryAssembly::new_oracle(entry.clone(), files.clone(), case.clone()).is_err()
        );
        let plan = RepositoryAssembly::new_python_check(entry, files, case)?;
        let mut encoded = plan.encode()?;
        assert!(plan.is_python_check());
        assert_eq!(RepositoryAssembly::from_bytes(&encoded)?, plan);
        encoded[1] = RUST_2024_EXECUTE_ORACLE_RECIPE;
        assert!(RepositoryAssembly::from_bytes(&encoded).is_err());
        Ok(())
    }

    #[test]
    fn offline_cargo_plan_binds_the_vendor_and_lock_pins() -> io::Result<()> {
        use sha2::{Digest, Sha256};
        let inputs = vec![
            (path("Cargo.lock"), b"old lock".to_vec()),
            (path("Cargo.toml"), b"reviewed manifest".to_vec()),
            source("src/lib.rs"),
            (path("vendor/units/Cargo.toml"), b"vetted manifest".to_vec()),
            source("vendor/units/src/lib.rs"),
        ];
        let pins = OfflineCargoPins {
            vendor_sha256: offline_cargo_vendor_digest(&inputs)?,
            expected_lock_sha256: Sha256::digest(b"new lock").into(),
        };
        let plan = RepositoryAssembly::new_offline_cargo(inputs.clone(), pins)?;
        let encoded = plan.encode()?;
        assert_eq!(RepositoryAssembly::from_bytes(&encoded)?, plan);
        assert!(RepositoryAssembly::from_bytes(&encoded[..encoded.len() - 1]).is_err());

        let mut tampered = inputs.clone();
        tampered[4].1.push(b' ');
        assert!(RepositoryAssembly::new_offline_cargo(tampered, pins).is_err());
        let mut absent = inputs.clone();
        absent.remove(3);
        assert!(RepositoryAssembly::new_offline_cargo(absent, pins).is_err());
        let unchanged = OfflineCargoPins {
            expected_lock_sha256: Sha256::digest(b"old lock").into(),
            ..pins
        };
        assert!(RepositoryAssembly::new_offline_cargo(inputs, unchanged).is_err());
        Ok(())
    }

    #[test]
    fn patch_verifier_assembly_accepts_megabyte_source_without_weakening_legacy() -> io::Result<()>
    {
        let entry = path("src/lib.rs");
        let mut code = b"#[test]\nfn okay() { assert!(true); }\n// ".to_vec();
        code.resize(1024 * 1024, b'x');
        let files = vec![(entry.clone(), code)];
        assert!(RepositoryAssembly::new(entry.clone(), files.clone()).is_err());
        let plan = RepositoryAssembly::new_patch_test(entry, files)?;
        let encoded = plan.encode()?;
        assert_eq!(encoded[0], PATCH_TEST_VERSION);
        assert_eq!(RepositoryAssembly::from_bytes(&encoded)?, plan);
        assert!(RepositoryAssembly::from_bytes(&encoded[..encoded.len() - 1]).is_err());
        let mut crossed = encoded;
        crossed[1] = RUST_2024_EXECUTE_ORACLE_RECIPE;
        assert!(RepositoryAssembly::from_bytes(&crossed).is_err());
        Ok(())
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
        let v2 = RepositoryAssembly::new_patch_test(plan.entry().clone(), plan.files().to_vec())?;
        let crossed = v2.encode()?;
        let mut stream = crossed.as_slice();
        assert!(plan.verify_receipt(&mut stream).is_err());
        assert_eq!(stream, &crossed[2..]);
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
