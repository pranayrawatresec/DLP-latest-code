//! `detect::verdict_bytes` gate (content-over-port, kguard v2): the kernel
//! minifilter now reads the file IN-KERNEL and ships the bytes inline, so the
//! agent scores content in memory and NEVER re-opens the file. This proves
//! `verdict_bytes` fires on protected material (same matching core as
//! `verdict(path)`/`verdict_text`) and stays quiet on innocent bytes.
//!
//! Reuses the server-produced golden bundle fixture in
//! dlp-management-server/test/fixtures/bundle-sample/ (the same one
//! tests/bundle_loader.rs and tests/clipboard_verdict.rs gate) — no new fixture.

use dlp_agent::detect::bundle::Bundle;
use dlp_agent::detect::{verdict, verdict_bytes, Extraction};
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../dlp-management-server/test/fixtures/bundle-sample")
}

fn load_bundle() -> Bundle {
    let dir = fixture_dir();
    let bytes = std::fs::read(dir.join("sample.bundle")).expect("sample.bundle");
    let ca = std::fs::read(dir.join("ca-cert.pem")).expect("ca-cert.pem");
    Bundle::load(&bytes, &ca).expect("golden bundle must load")
}

/// DOC_A_TEXT from scripts/gen-bundle-fixture.js, reproduced verbatim (same as
/// tests/bundle_loader.rs / tests/clipboard_verdict.rs).
fn doc_a_text() -> String {
    let sentences: Vec<String> = (1..=12)
        .map(|i| {
            format!(
                "Unit {i} advances to grid reference alpha {i} and holds the \
                 river crossing until the fuel convoy has cleared checkpoint delta {i}."
            )
        })
        .collect();
    format!("Operation fixture alpha. {}", sentences.join(" "))
}

#[test]
fn verdict_bytes_matches_protected_document() {
    let bundle = load_bundle();
    let content = doc_a_text().into_bytes();
    let v = verdict_bytes(&content, "alpha.txt", &bundle);

    assert_eq!(v.extraction, Extraction::Ok { format: "text".into() });
    assert_eq!(v.file_name, "alpha.txt", "filename comes from the caller, not a re-opened path");
    let top = v.idm.first().expect("doc A must match on protected content bytes");
    assert_eq!(top.title, "Fixture Plan Alpha");
    assert_eq!(top.containment, 1.0, "verbatim content contains 100% of doc A");
}

#[test]
fn verdict_bytes_is_quiet_on_innocent_bytes() {
    let bundle = load_bundle();
    let content = b"Let us meet for coffee at ten and discuss the picnic.";
    let v = verdict_bytes(content, "note.txt", &bundle);
    assert!(v.idm.is_empty(), "innocent content must not match any document");
    assert!(v.edm.is_empty());
}

#[test]
fn verdict_bytes_reproduces_verdict_path() {
    // Behavior-preserving refactor: verdict_bytes on a file's bytes must yield
    // the SAME verdict as verdict(path) reading that file (golden-vector safe).
    let bundle = load_bundle();
    let text = doc_a_text();

    let dir = std::env::temp_dir().join(format!("dlp-vbytes-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("alpha.txt");
    std::fs::write(&path, &text).expect("write scan file");

    let from_path = verdict(&path, &bundle).expect("verdict(path)");
    let from_bytes = verdict_bytes(text.as_bytes(), "alpha.txt", &bundle);

    assert_eq!(from_path.idm, from_bytes.idm, "idm must be byte-identical");
    assert_eq!(from_path.edm, from_bytes.edm, "edm must be byte-identical");
    assert_eq!(from_path.file_sha256, from_bytes.file_sha256, "same content hash");
    assert_eq!(from_path.file_name, from_bytes.file_name, "same basename");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn encodings_and_renamed_archives_keep_the_sensitive_match() {
    use base64::Engine;
    use std::io::{Cursor, Write};
    let bundle = load_bundle();
    let text = doc_a_text();
    let encoded = base64::engine::general_purpose::STANDARD.encode(&text);
    let wrapped = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----", encoded);
    let json = format!("{{\"payload\":\"{encoded}\"}}");
    let script = format!("decoded = base64.b64decode('{encoded}')");
    let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("hidden.data", zip::write::SimpleFileOptions::default()).unwrap();
    zip.write_all(text.as_bytes()).unwrap();
    let archive = zip.finish().unwrap().into_inner();
    let mut cabinet = cab::CabinetBuilder::new();
    cabinet.add_folder(cab::CompressionType::None).add_file("secret.data");
    let mut writer = cabinet.build(Cursor::new(Vec::new())).unwrap();
    while let Some(mut entry) = writer.next_file().unwrap() { entry.write_all(text.as_bytes()).unwrap(); }
    let cab = writer.finish().unwrap().into_inner();
    for (name, bytes) in [("base64.txt", encoded.as_bytes()), ("certutil.txt", wrapped.as_bytes()),
        ("hex.txt", hex.as_bytes()), ("archive.txt", archive.as_slice()), ("cabinet.txt", cab.as_slice()),
        ("payload.json", json.as_bytes()), ("script.py", script.as_bytes())] {
        let v = verdict_bytes(bytes, name, &bundle);
        assert!(v.inspection_complete(), "{name}: {:?}", v.extraction);
        assert_eq!(v.idm.first().unwrap().containment, 1.0, "{name}");
    }
}

#[cfg(windows)]
#[test]
fn a_clean_carrier_does_not_hide_a_sensitive_named_stream() {
    let bundle = load_bundle();
    let directory = std::env::temp_dir().join(format!("dlp-stream-test-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("clean.txt");
    std::fs::write(&path, b"Coffee and picnic plans.").unwrap();
    let stream = std::path::PathBuf::from(format!("{}:hidden:$DATA", path.display()));
    std::fs::write(&stream, doc_a_text()).unwrap();
    let v = verdict(&path, &bundle).unwrap();
    assert_eq!(v.idm.first().unwrap().containment, 1.0);
    let streams = dlp_agent::ml::cache::read_streams_for_classification(&path, 8 * 1024 * 1024).unwrap();
    assert_eq!(streams.len(), 2);
    assert_ne!(streams[0].key, streams[1].key);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

#[test]
fn clean_prose_stays_complete_and_unsupported_archive_members_stay_unknown() {
    use std::io::{Cursor, Write};
    let bundle = load_bundle();
    let text = "This ordinary document contains only words and spaces and should remain readable by regular applications";
    let v = verdict_bytes(text.as_bytes(), "notes.txt", &bundle);
    assert!(v.inspection_complete());
    assert!(v.idm.is_empty());
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("opaque.bin", zip::write::SimpleFileOptions::default()).unwrap();
    zip.write_all(b"\0\xff\x02opaque").unwrap();
    let bytes = zip.finish().unwrap().into_inner();
    let v = verdict_bytes(&bytes, "carrier.txt", &bundle);
    assert!(matches!(v.extraction, Extraction::Incomplete { .. }));
    assert!(!v.inspection_complete());
}

#[test]
fn an_empty_carrier_does_not_clear_incomplete_ml_stream_coverage() {
    let bundle = load_bundle();
    let mut v = verdict_bytes(b"", "carrier.txt", &bundle);
    v.ml = Some(dlp_agent::detect::MlResult::empty("V6.2.01"));
    assert!(v.inspection_complete());
    // Stream aggregation can keep the carrier's empty result while recording
    // that another stream could not be classified. That coverage must win.
    v.ml = v.ml.take().map(|m| m.coverage(false));
    assert!(!v.inspection_complete());
}

#[test]
fn whole_fingerprint_cache_is_bound_to_bundle_identity() {
    use dlp_agent::detect::fullcache;
    use std::sync::Arc;
    let bytes = doc_a_text().into_bytes();
    let key = dlp_agent::ml::VerdictCache::key_for(&bytes);
    fullcache::set_bundle(1, Some(Arc::new(load_bundle())));
    fullcache::classify(&bytes, "document.txt", true);
    assert_eq!(fullcache::lookup(key, "document.txt").unwrap().idm[0].containment, 1.0);
    // A new live bundle object can reuse a restart's numeric generation.
    fullcache::set_bundle(1, Some(Arc::new(load_bundle())));
    assert!(fullcache::lookup(key, "document.txt").is_none());
    fullcache::classify(&bytes, "document.txt", false);
    assert!(fullcache::lookup(key, "document.txt").is_none(), "partial inputs cannot create whole-file proof");
    fullcache::set_bundle(1, None);
}
