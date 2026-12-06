use std::{sync::Barrier, thread};

use super::*;

#[test]
fn concurrent_seals_publish_one_exact_backup_with_one_matching_key() -> Result<()> {
    let fixture = Fixture::new()?;
    let other_key = fixture.key.with_extension("other");

    // Both requests pass preflight before either key or backup is published.
    // This exercises collision at the no-replace writer, even if one thread
    // reaches ciphertext persistence well before the other.
    let first = BackupDestinations::new(&fixture.snapshot, &fixture.key, &fixture.backup)?;
    let second = BackupDestinations::new(&fixture.snapshot, &other_key, &fixture.backup)?;

    let signed_manifest = read_manifest(&fixture.snapshot)?;
    let signature = package_release::read_signature(&fixture.receipt)?;
    let public = package_release::trusted_public(&fixture.public)?;
    verify_reviewer(&public, &signed_manifest, &signature)?;
    let image = fs::read(fixture.snapshot.join(DATABASE))?;
    let parsed = parse_manifest(&signed_manifest)?;
    check_database_fingerprint(&parsed, image.len() as u64, &hex(&Sha256::digest(&image)))?;
    let (mut payload, start) = prepare_payload(&signed_manifest, &signature, image.len())?;
    payload[start..].copy_from_slice(&image);
    let competing = payload.clone();

    let both_ready = Barrier::new(2);
    let (first_published, second_published) = thread::scope(|scope| {
        let start = &both_ready;
        let left = scope.spawn(move || {
            start.wait();
            publish_backup(first, payload).is_ok()
        });
        let right = scope.spawn(move || {
            start.wait();
            publish_backup(second, competing).is_ok()
        });
        (
            left.join().expect("first seal process finished"),
            right.join().expect("second seal process finished"),
        )
    });
    assert_ne!(first_published, second_published);
    let (winner, loser) = if first_published {
        (&fixture.key, &other_key)
    } else {
        (&other_key, &fixture.key)
    };
    for key in [winner, loser] {
        let info = fs::metadata(key)?;
        assert_eq!(info.len(), 32);
        assert_eq!(info.permissions().mode() & 0o777, 0o600);
    }

    let pin = Fixture::digest(&fixture.backup)?;
    let body = open_ciphertext(&fixture.backup, winner, &pin)?;
    let (captured_manifest, captured_signature, captured_image) = split_payload(&body)?;
    verify_reviewer(&public, captured_manifest, captured_signature)?;
    assert_eq!(captured_manifest, signed_manifest);
    assert_eq!(captured_image, image);
    let denied = open_ciphertext(&fixture.backup, loser, &pin).unwrap_err();
    assert_eq!(
        denied.to_string(),
        "encrypted snapshot authentication failed"
    );
    assert_eq!(Fixture::digest(&fixture.backup)?, pin);
    assert_eq!(fs::read_dir(fixture.backup.parent().unwrap())?.count(), 1);

    let new_name = fixture.backup.with_extension("retry");
    assert!(fixture.seal(loser, &new_name).is_err());
    assert!(!new_name.exists());
    assert_eq!(Fixture::digest(&fixture.backup)?, pin);
    Ok(())
}
