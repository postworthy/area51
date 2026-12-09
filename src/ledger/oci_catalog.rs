//! Director-only exact image admission and terminal revocation.

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS director_oci_approvals (
    review_sha256 BLOB PRIMARY KEY CHECK(length(review_sha256) = 32),
    director BLOB NOT NULL CHECK(length(director) = 16),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    exact_review BLOB NOT NULL,
    FOREIGN KEY(program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TABLE IF NOT EXISTS director_oci_revocations (
    review_sha256 BLOB PRIMARY KEY REFERENCES director_oci_approvals(review_sha256),
    revoked_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER IF NOT EXISTS director_oci_approval_no_update
    BEFORE UPDATE ON director_oci_approvals BEGIN SELECT RAISE(ABORT,'OCI approval is immutable'); END;
CREATE TRIGGER IF NOT EXISTS director_oci_approval_no_delete
    BEFORE DELETE ON director_oci_approvals BEGIN SELECT RAISE(ABORT,'OCI approval is retained'); END;
CREATE TRIGGER IF NOT EXISTS director_oci_revocation_no_update
    BEFORE UPDATE ON director_oci_revocations BEGIN SELECT RAISE(ABORT,'OCI revocation is immutable'); END;
CREATE TRIGGER IF NOT EXISTS director_oci_revocation_no_delete
    BEFORE DELETE ON director_oci_revocations BEGIN SELECT RAISE(ABORT,'OCI revocation is retained'); END;";

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod methods {
    use super::super::{DIRECTOR_APPLICATION_ID, Ledger, pragma, require_catalog_origin};
    use crate::{Result, oci_catalog::LaunchGate, research_reference::current_seconds};
    use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
    use sha2::{Digest, Sha256};

    impl Ledger {
        pub(crate) fn approve_oci(&self, gate: LaunchGate<'_>, exact_review: &[u8]) -> Result<()> {
            self.require_oci_owner(gate.director)?;
            self.require_cell(gate.scope)?;
            if gate.hash != <[u8; 32]>::from(Sha256::digest(exact_review)) {
                return Err("OCI catalog review digest does not match its bytes".into());
            }
            let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
            if gate.expires_at <= current_seconds()? {
                return Err("OCI catalog review expired before approval".into());
            }
            tx.execute(
                "INSERT INTO director_oci_approvals
                 (review_sha256,director,program,cell,expires_at,exact_review)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    gate.hash,
                    gate.director,
                    gate.scope.program,
                    gate.scope.cell,
                    gate.expires_at,
                    exact_review
                ],
            )?;
            tx.commit()?;
            Ok(())
        }

        fn require_oci_owner(&self, director: [u8; 16]) -> Result<()> {
            if pragma(&self.0, "application_id")? != DIRECTOR_APPLICATION_ID {
                return Err("OCI approval requires a Director-owned catalog".into());
            }
            require_catalog_origin(&self.0, DIRECTOR_APPLICATION_ID, Some(director))
        }

        pub(crate) fn resolve_oci(&self, gate: LaunchGate<'_>) -> Result<(Vec<u8>, i64)> {
            self.require_oci_owner(gate.director)?;
            self.require_cell(gate.scope)?;
            let (stored, expires_at): (Vec<u8>, i64) = self.0.query_row(
                "SELECT exact_review, expires_at FROM director_oci_approvals AS a
                 WHERE review_sha256=?1 AND director=?2 AND program=?3 AND cell=?4
                   AND expires_at>?5 AND NOT EXISTS(
                     SELECT 1 FROM director_oci_revocations AS r WHERE r.review_sha256=a.review_sha256
                   )",
                params![gate.hash, gate.director, gate.scope.program, gate.scope.cell, current_seconds()?],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()?.ok_or("no current exact OCI approval for this Director, Program and Cell")?;
            if gate.hash != <[u8; 32]>::from(Sha256::digest(&stored))
                || (gate.expires_at != 0 && gate.expires_at != expires_at)
            {
                return Err("OCI catalog record content or expiry changed".into());
            }
            Ok((stored, expires_at))
        }

        pub(crate) fn revoke_oci(&self, director: [u8; 16], hash: [u8; 32]) -> Result<()> {
            self.require_oci_owner(director)?;
            let changed = self.0.execute(
                "INSERT INTO director_oci_revocations(review_sha256)
                 SELECT review_sha256 FROM director_oci_approvals
                 WHERE review_sha256=?1 AND director=?2 ON CONFLICT DO NOTHING",
                params![hash, director],
            )?;
            if changed != 1 {
                return Err("OCI approval is absent or already revoked".into());
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{director::VerifiedStateLease, ledger::Scope};

        #[test]
        fn exact_oci_approval_is_scoped_expiring_and_terminally_revocable() -> Result<()> {
            let temp = tempfile::tempdir()?;
            let root = temp.path().join("state");
            crate::director::report(Some(&root), true)?;
            let lease = VerifiedStateLease::acquire(&root, true)?;
            let mut ledger = Ledger::create_or_open(&root)?;
            ledger.create_program("Synthetic")?;
            ledger.create_cell("Synthetic", "Exact")?;
            ledger.create_cell("Synthetic", "Other")?;
            let a = b"synthetic exact OCI review bytes";
            let gate = LaunchGate {
                director: lease.identity,
                scope: Scope {
                    program: "Synthetic",
                    cell: "Exact",
                },
                hash: Sha256::digest(a).into(),
                expires_at: current_seconds()? + 600,
            };
            assert!(ledger.resolve_oci(gate).is_err());
            assert!(ledger.approve_oci(gate, b"different bytes").is_err());
            let mut expired = gate;
            expired.expires_at = current_seconds()? - 1;
            assert!(ledger.approve_oci(expired, a).is_err());
            ledger.approve_oci(gate, a)?;
            assert_eq!(ledger.resolve_oci(gate)?, (a.to_vec(), gate.expires_at));
            let crossed = LaunchGate {
                scope: Scope {
                    cell: "Other",
                    ..gate.scope
                },
                ..gate
            };
            assert!(ledger.resolve_oci(crossed).is_err());
            assert!(
                ledger
                    .resolve_oci(LaunchGate {
                        director: [0; 16],
                        ..gate
                    })
                    .is_err()
            );
            ledger.revoke_oci(gate.director, gate.hash)?;
            assert!(ledger.resolve_oci(gate).is_err());
            assert!(ledger.approve_oci(gate, a).is_err());
            assert!(ledger.revoke_oci(gate.director, gate.hash).is_err());
            Ok(())
        }
    }
}
