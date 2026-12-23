//! Synthetic CLI compatibility and mode gates; all artifacts are temporary.
use bitbuffer::{BitWriteStream, LittleEndian};
use serde_json::Value;
use std::{fs, process::Command};
use tf_demo_parser::demo::header::Header;
fn empty_demo(path: &std::path::Path, stop: bool) {
    let mut bytes = Vec::new();
    let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
    out.write(&Header {
        demo_type: "HL2DEMO".into(),
        version: 3,
        protocol: 24,
        server: "synthetic".into(),
        nick: "synthetic".into(),
        map: "cp_synthetic".into(),
        game: "tf".into(),
        duration: 1.0,
        ticks: 100,
        frames: 1,
        signon: 0,
    })
    .unwrap();
    if stop {
        out.write_int(7u8, 8).unwrap();
        out.write(&100u32).unwrap();
    }
    fs::write(path, bytes).unwrap();
}
#[test]
fn default_output_is_schema1_and_opt_in_mode_is_source_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("synthetic.dem");
    empty_demo(&input, true);
    let old = tmp.path().join("old.json");
    let new = tmp.path().join("new.json");
    let revision = "a".repeat(64);
    assert!(
        Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"))
            .args([
                input.to_str().unwrap(),
                "--output",
                old.to_str().unwrap(),
                "--parser-revision",
                &revision
            ])
            .status()
            .unwrap()
            .success()
    );
    let legacy: Value = serde_json::from_slice(&fs::read(&old).unwrap()).unwrap();
    assert_eq!(legacy["schema_version"], 1);
    assert!(legacy.get("condition_summary").is_none());
    assert!(
        Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"))
            .args([
                input.to_str().unwrap(),
                "--output",
                new.to_str().unwrap(),
                "--parser-revision",
                &revision,
                "--include-condition-rises"
            ])
            .status()
            .unwrap()
            .success()
    );
    let candidate: Value = serde_json::from_slice(&fs::read(&new).unwrap()).unwrap();
    assert_eq!(candidate["schema_version"], 2);
    assert_eq!(
        candidate["source"]["ordering"],
        "native-game-event-gap-1048576-v1"
    );
    assert_eq!(candidate["events"], legacy["events"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&new).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let before = fs::read(&new).unwrap();
    assert!(
        !Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"))
            .args([
                input.to_str().unwrap(),
                "--output",
                new.to_str().unwrap(),
                "--parser-revision",
                &revision,
                "--include-condition-rises"
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(&new).unwrap(), before);
}
#[test]
fn old_revision_and_truncation_fail_without_creating_feature_output() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("synthetic.dem");
    empty_demo(&input, false);
    let output = tmp.path().join("new.json");
    for revision in ["unversioned".to_owned(), "a".repeat(64)] {
        assert!(
            !Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"))
                .args([
                    input.to_str().unwrap(),
                    "--output",
                    output.to_str().unwrap(),
                    "--parser-revision",
                    &revision,
                    "--include-condition-rises"
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(!output.exists());
    }
}

#[test]
fn structurally_short_final_message_recovers_only_complete_command_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("prefix.dem");
    empty_demo(&input, false);
    let mut bytes = fs::read(&input).unwrap();
    {
        let mut tail = Vec::new();
        let mut out = BitWriteStream::new(&mut tail, LittleEndian);
        out.write_int(3u8, 8).unwrap(); // complete SyncTick
        out.write(&42u32).unwrap();
        out.write_int(2u8, 8).unwrap(); // message with a short payload
        out.write(&43u32).unwrap();
        out.write_bytes(&[0; 84]).unwrap();
        out.write(&4u32).unwrap();
        out.write_bytes(&[1, 2]).unwrap();
        drop(out);
        bytes.extend(tail);
    }
    fs::write(&input, &bytes).unwrap();
    let revision = "a".repeat(64);
    let output = tmp.path().join("gameplay.json");
    let invoke = |allow: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"));
        cmd.args([
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--parser-revision",
            &revision,
            "--include-condition-rises",
        ]);
        if allow {
            cmd.arg("--allow-truncated");
        }
        cmd.output().unwrap().status.success()
    };
    assert!(!invoke(false));
    assert!(!output.exists());
    assert!(invoke(true));
    let value: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
    assert_eq!(value["source"]["completeness"], "truncated");
    assert_eq!(value["source"]["last_certain_tick"], 42);
    assert_eq!(value["events"].as_array().unwrap().len(), 0);
    fs::remove_file(&output).unwrap();
    // The input ending inside the final command's header, or at a command
    // boundary without Stop, is the same certain prefix.
    for cut in [90, 95] {
        fs::write(&input, &bytes[..bytes.len() - cut]).unwrap();
        assert!(!invoke(false));
        assert!(!output.exists());
        assert!(invoke(true), "cut {cut}");
        let value: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
        assert_eq!(value["source"]["completeness"], "truncated");
        assert_eq!(value["source"]["last_certain_tick"], 42);
        fs::remove_file(&output).unwrap();
    }
    // A whole final command whose payload is not a valid message stays an error.
    let mut malformed = bytes.clone();
    malformed.truncate(malformed.len() - 2);
    malformed.extend([0xff; 4]);
    fs::write(&input, &malformed).unwrap();
    assert!(!invoke(true));
    assert!(!output.exists());
}
