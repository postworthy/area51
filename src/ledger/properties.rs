//! Generated tests exercise production ledger transactions in private fixture databases.

use area51::{
    capsule::{SourceFile, SourceRevision},
    protocol::ArchiveRef,
};
use proptest::{
    prelude::*,
    test_runner::{Config, RngSeed, TestCaseError},
};
use std::{collections::BTreeSet, os::unix::fs::PermissionsExt};

use super::*;
use crate::responses::{SubscriptionApproval, Usage};

const ROOT: Scope = Scope {
    program: "Synthetic program",
    cell: "Root",
};
const SOURCES: [Scope; 4] = [
    Scope {
        cell: "Alpha",
        ..ROOT
    },
    Scope {
        cell: "Beta",
        ..ROOT
    },
    Scope {
        cell: "Gamma",
        ..ROOT
    },
    Scope {
        cell: "Delta",
        ..ROOT
    },
];

fn test_result<T>(result: Result<T>) -> std::result::Result<T, TestCaseError> {
    result.map_err(|error| TestCaseError::fail(error.to_string()))
}

fn database() -> Result<(tempfile::TempDir, Ledger)> {
    let directory = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let ledger = Ledger::create_or_open(directory.path())?;
    Ok((directory, ledger))
}

fn capsule(assignment: u32, revision: u32, brief: &str) -> io::Result<TaskCapsule> {
    TaskCapsule::new(
        assignment,
        SourceRevision {
            file: SourceFile::Clamp,
            revision,
        },
        brief,
    )
}

fn issue(
    ledger: &mut Ledger,
    capsule: &TaskCapsule,
    scope: Scope,
    parent: Option<i64>,
) -> Result<i64> {
    let execution = ledger.begin_disclosure(capsule, scope, 1, parent)?;
    ledger.acknowledge(execution)?;
    Ok(execution)
}

proptest! {
    #![proptest_config(Config {
        cases: 64,
        rng_seed: RngSeed::Fixed(0xa51_1ed6),
        failure_persistence: None,
        ..Config::default()
    })]

    #[test]
    fn property_commission_requires_exact_acknowledged_parent_and_attenuation(
        revision in 1..u32::MAX, assignment in 1..100_000u32, brief in "[a-z]{1,20}"
    ) {
        let (_directory, mut ledger) = test_result(database())?;
        let parent = capsule(assignment, revision, "root")?;
        let child = capsule(assignment + 1, revision, &brief)?;
        let sibling = capsule(assignment + 2, revision, "unrelated root")?;
        let grandchild = capsule(assignment + 3, revision, "grandchild")?;
        test_result(ledger.approve_all(
            &[(&parent, ROOT), (&child, ROOT), (&sibling, ROOT), (&grandchild, ROOT)],
            Some((parent.assignment(), child.assignment())),
        ))?;
        test_result(ledger.approve_all(&[], Some((child.assignment(), grandchild.assignment()))))?;
        let root = test_result(ledger.begin_disclosure(&parent, ROOT, 1, None))?;
        let wrong_parent = test_result(issue(&mut ledger, &sibling, ROOT, None))?;
        prop_assert!(!test_result(ledger.may_commission(root, &child, ROOT))?);
        ledger.acknowledge(root)?;

        let altered_revision = capsule(child.assignment(), revision + 1, &brief)?;
        let altered_brief = capsule(child.assignment(), revision, &format!("{brief} attached"))?;
        let other_file = TaskCapsule::new(child.assignment(),
            SourceRevision { file: SourceFile::Severity, revision }, &brief)?;
        for (owner, proposed, scope) in [
            (root, &altered_revision, ROOT), (root, &altered_brief, ROOT),
            (root, &other_file, ROOT), (root, &sibling, ROOT),
            (root, &child, SOURCES[0]), (wrong_parent, &child, ROOT),
        ] {
            prop_assert!(!test_result(ledger.may_commission(owner, proposed, scope))?);
            prop_assert!(ledger.begin_disclosure(proposed, scope, 1, Some(owner)).is_err());
        }
        prop_assert!(ledger.begin_disclosure(&child, ROOT, 1, None).is_err());
        prop_assert_eq!(test_result(ledger.disclosures())?.len(), 2);
        prop_assert!(test_result(ledger.may_commission(root, &child, ROOT))?);
        let commissioned = test_result(issue(&mut ledger, &child, ROOT, Some(root)))?;
        prop_assert!(!test_result(ledger.may_commission(root, &child, ROOT))?);
        prop_assert!(!test_result(ledger.may_commission(commissioned, &grandchild, ROOT))?);
        test_result(ledger.revoke_execution_tree(root))?;
        prop_assert!(ledger.require_active_execution(commissioned).is_err());
        ledger.require_active_execution(wrong_parent)?;
    }

    #[test]
    fn property_archive_queries_bind_exact_revision_across_hidden_changes_and_reopen(
        page in 1..(u32::MAX - 2),
        revision in 2..(u32::MAX - 2),
        term in "[a-z]{1,12}",
        body in "[a-z ]{1,32}",
        hidden in "[a-z]{1,16}",
    ) {
        let (directory, mut ledger) = test_result(database())?;
        test_result(ledger.create_program(ROOT.program))?;
        test_result(ledger.create_cell(ROOT.program, ROOT.cell))?;
        test_result(ledger.create_cell(ROOT.program, SOURCES[0].cell))?;
        let worker = capsule(1, revision, "Use the exact approved contract")?;
        let title = format!("{term} reviewed");
        let reference = ArchiveRef { page, revision };
        test_result(ledger.publish_archive(&ArchiveRevision {
            page, revision, scope: ROOT, director_only: false, title: &title, body: &body,
        }))?;
        let reviewed = test_result(ledger.reviewable_archive(ROOT, reference))?;
        test_result(ledger.approve_director_assignment(
            &worker, ROOT, &[1; 32],
            AssignmentGrants { archive: Some(&reviewed), ..Default::default() },
        ))?;
        let recipient = test_result(ledger.begin_director_execution(
            &worker, ROOT, 100, "a51-archivep", None,
        ))?;
        ledger.acknowledge(recipient)?;

        let hidden_title = format!("{term} xyz_hidden_title_{hidden}");
        let hidden_body = format!("Synthetic inaccessible body {hidden}");
        let unavailable = [
            (page, revision - 1, ROOT, false),
            (page, revision + 1, ROOT, false),
            (page + 1, revision, SOURCES[0], false),
            (page + 2, revision, ROOT, true),
        ];
        let expected_match = format!("{page}@{revision} | {title}
");
        for changed in [false, true] {
            if changed {
                for (page, revision, scope, director_only) in unavailable {
                    test_result(ledger.publish_archive(&ArchiveRevision {
                        page, revision, scope, director_only,
                        title: &hidden_title, body: &hidden_body,
                    }))?;
                }
                ledger = test_result(Ledger::open_for_launch(directory.path()))?;
            }
            let matches = test_result(ledger.issue_managed_archive_search(recipient, &term))?
                .ok_or_else(|| TestCaseError::fail("expected the approved Archive search"))?;
            prop_assert_eq!(matches.payload.as_slice(), expected_match.as_bytes());
            test_result(ledger.acknowledge_archive(matches.id, recipient, &matches.payload))?;
            let empty = test_result(ledger.issue_managed_archive_search(recipient, "xyz_hidden_title_"))?
                .ok_or_else(|| TestCaseError::fail("expected the authorized empty search"))?;
            prop_assert_eq!(empty.payload.as_slice(), b"No matching revisions.
");
            test_result(ledger.acknowledge_archive(empty.id, recipient, &empty.payload))?;

            let read = test_result(ledger.issue_archive_read(recipient, page, revision))?
                .ok_or_else(|| TestCaseError::fail("expected the approved Archive revision"))?;
            prop_assert_eq!(read.payload.as_slice(), body.as_bytes());
            test_result(ledger.acknowledge_archive(read.id, recipient, &read.payload))?;

            for (page, revision, _, _) in unavailable {
                let director_view = test_result(ledger.archive_revision((page, revision)))?;
                prop_assert_eq!(director_view.as_ref().map(|(_, body)| body.as_str()),
                    changed.then_some(hidden_body.as_str()));
                prop_assert!(test_result(ledger.issue_archive_read(recipient, page, revision))?.is_none());
            }
            // This revision stays absent in both worlds and produces the same denial.
            prop_assert!(test_result(ledger.issue_archive_read(recipient, page, revision + 2))?.is_none());
        }
        let receipts: (i64, i64) = ledger.0.query_row(
            "SELECT count(*), count(acknowledged_at) FROM archive_disclosures WHERE execution = ?1",
            [recipient], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        prop_assert_eq!(receipts, (6, 6));
        let linked: Vec<(u32, u32)> = ledger.0.prepare(
            "SELECT page, revision FROM archive_disclosed_revisions AS r
             JOIN archive_disclosures AS d ON d.id = r.disclosure WHERE d.execution = ?1",
        )?.query_map([recipient], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        prop_assert_eq!(linked, vec![(page, revision); 4]);
    }

    #[test]
    fn property_clearance_binds_payload_bytes_and_exact_recipient(
        body in prop::collection::vec(any::<u8>(), 1..24),
        payload in prop::collection::vec(any::<u8>(), 1..24),
        revision in 1..=u32::MAX,
    ) {
        let (directory, mut ledger) = test_result(database())?;
        let source = capsule(1, revision, "source")?;
        let recipient = capsule(2, revision, "recipient")?;
        test_result(ledger.approve_all(&[(&source, SOURCES[0]), (&recipient, ROOT)], None))?;
        test_result(ledger.approve_lineage_limit(2, 2))?;
        let sender = test_result(issue(&mut ledger, &source, SOURCES[0], None))?;
        let receiver = test_result(issue(&mut ledger, &recipient, ROOT, None))?;
        let replacement = test_result(issue(&mut ledger, &recipient, ROOT, None))?;
        test_result(ledger.record_completed_artifact(sender, &source, &body))?;
        let request = test_result(ledger.request_release(sender, receiver))?;
        let mut wrong_body = body.clone();
        wrong_body[0] ^= 1;
        test_result(ledger.approve_release(1, &wrong_body, 2, &payload))?;
        prop_assert_eq!(test_result(ledger.take_release(request, receiver))?, None);
        test_result(ledger.approve_release(1, &body, 2, &payload))?;
        ledger.0.execute("UPDATE release_approvals SET expires_at = 0", [])?;
        prop_assert_eq!(test_result(ledger.take_release(request, receiver))?, None);
        test_result(ledger.approve_release(1, &body, 2, &payload))?;
        prop_assert_eq!(test_result(ledger.take_release(request, replacement))?, None);
        prop_assert!(ledger.acknowledge_release(request, receiver).is_err());
        prop_assert_eq!(test_result(ledger.take_release(request, receiver))?, Some(payload));
        prop_assert!(ledger.acknowledge_release(request, replacement).is_err());
        test_result(ledger.acknowledge_release(request, receiver))?;
        drop(ledger);
        let mut reopened = test_result(Ledger::open_for_launch(directory.path()))?;
        prop_assert_eq!(test_result(reopened.take_release(request, receiver))?, None);
        prop_assert!(reopened.acknowledge_release(request, receiver).is_err());
        let new_request = test_result(reopened.request_release(sender, replacement))?;
        test_result(reopened.revoke_execution_tree(replacement))?;
        prop_assert_eq!(test_result(reopened.take_release(new_request, replacement))?, None);
    }

    #[test]
    fn property_lineage_exposure_spans_descendants_and_retries_without_laundering_labels(
        limit in 1..=5u32,
        mut visits in prop::collection::vec((0..4usize, any::<bool>()), 2..10),
        revision in 1..=u32::MAX,
    ) {
        // Guaranteed distinct initial sources on the acknowledged root and its child.
        visits[1].0 = (visits[0].0 + 1) % SOURCES.len();
        let (directory, mut ledger) = test_result(database())?;
        let parent = capsule(1, revision, "root")?;
        let child = capsule(2, revision, "delegated worker")?;
        test_result(ledger.approve_all(&[(&parent, ROOT), (&child, ROOT)], Some((1, 2))))?;
        test_result(ledger.approve_lineage_limit(1, limit))?;
        let mut sources = Vec::new();
        for (index, scope) in SOURCES.into_iter().enumerate() {
            let source = capsule(3 + index as u32, revision, scope.cell)?;
            test_result(ledger.approve_all(&[(&source, scope)], None))?;
            let execution = test_result(issue(&mut ledger, &source, scope, None))?;
            let bytes = scope.cell.as_bytes();
            test_result(ledger.record_completed_artifact(execution, &source, bytes))?;
            for recipient in [1, 2] {
                test_result(ledger.approve_release(source.assignment(), bytes, recipient, bytes))?;
            }
            sources.push(execution);
        }
        let original = test_result(issue(&mut ledger, &parent, ROOT, None))?;
        let mut seen = BTreeSet::from([ROOT.cell]);
        for (step, (index, acknowledge)) in visits.into_iter().enumerate() {
            let (receiver, recipient) = match step {
                0 => (original, &parent),
                1 => (test_result(issue(&mut ledger, &child, ROOT, Some(original)))?, &child),
                _ => (test_result(issue(&mut ledger, &parent, ROOT, None))?, &parent),
            };
            let scope = SOURCES[index];
            let request = test_result(ledger.request_release(sources[index], receiver))?;
            let mut restrictions = BTreeSet::from([ROOT.cell]);
            if seen.contains(scope.cell) || seen.len() < limit as usize {
                prop_assert_eq!(test_result(ledger.take_release(request, receiver))?, Some(scope.cell.as_bytes().to_vec()));
                seen.insert(scope.cell);
                restrictions.insert(scope.cell);
                if acknowledge {
                    test_result(ledger.acknowledge_release(request, receiver))?;
                }
            } else {
                prop_assert!(ledger.take_release(request, receiver).is_err());
            }
            prop_assert_eq!(test_result(ledger.take_release(request, receiver))?, None);
            test_result(ledger.record_completed_artifact(receiver, recipient, b"derived artifact"))?;
            let artifact = test_result(ledger.artifact(receiver))?;
            let recorded: BTreeSet<_> = artifact.restrictions.iter().map(|scope| scope.cell.as_str()).collect();
            prop_assert_eq!(recorded, restrictions);
            drop(ledger);
            ledger = test_result(Ledger::open_for_launch(directory.path()))?;
        }
        let actual: i64 = ledger.0.query_row(
            "SELECT COUNT(*) FROM lineage_cell_exposure WHERE lineage = 1", [], |row| row.get(0))?;
        prop_assert_eq!(usize::try_from(actual)?, seen.len());
    }

    #[test]
    fn property_inference_reservations_enforce_durable_budgets(
        requests in 1..7u32, tokens in 1..90u64,
        actions in prop::collection::vec((0..4u8, 0..35u64, 0..35u64), 8..24),
    ) {
        let (directory, mut ledger) = test_result(database())?;
        let capsule = capsule(1, 1, "synthetic inference")?;
        test_result(ledger.approve_all(&[(&capsule, ROOT)], None))?;
        let execution = test_result(issue(&mut ledger, &capsule, ROOT, None))?;
        let selected = SubscriptionApproval::new(
            &capsule, "fixture", "fixture-model", "https://127.0.0.1:1234/v1/responses", requests, tokens
        )?;
        let review = selected.review()?;
        test_result(ledger.approve_inference(&capsule, &selected, review.as_bytes()))?;
        let rebind = || -> Result<_> {
            Ledger::open_for_launch(directory.path())?.bind_inference(execution, selected.clone())
        };
        let mut journal = test_result(rebind())?;
        let mut pending = Some(test_result(journal.begin_request(b"initial request"))?);
        let mut last_confirmed = None;
        let mut expected = Usage { unconfirmed_requests: 1, ..Usage::default() };
        for (action, input, output) in actions {
            match action {
                0 => {
                    let allowed = pending.is_none() && expected.completed_requests < requests
                        && expected.input + expected.output < tokens;
                    let response = journal.begin_request(b"synthetic request");
                    prop_assert_eq!(response.is_ok(), allowed);
                    if let Ok(receipt) = response {
                        pending = Some(receipt);
                        expected.unconfirmed_requests = 1;
                    }
                }
                1 if pending.is_some() => {
                    let receipt = pending.take().unwrap();
                    expected.completed_requests += 1;
                    expected.unconfirmed_requests = 0;
                    expected.input += input;
                    expected.output += output;
                    let confirmed = test_result(journal.confirm(receipt, input, output))?;
                    prop_assert_eq!(&confirmed, &expected);
                    last_confirmed = Some(receipt);
                }
                2 => {
                    prop_assert!(journal.confirm(last_confirmed.unwrap_or(i64::MAX), input, output).is_err());
                }
                3 => journal = test_result(rebind())?,
                _ => {}
            }
            prop_assert_eq!(&test_result(journal.usage())?, &expected);
        }
        test_result(ledger.revoke_execution_tree(execution))?;
        prop_assert!(journal.begin_request(b"revoked").is_err());
        prop_assert!(rebind().is_err());
        prop_assert_eq!(&test_result(journal.usage())?, &expected);
    }
}
