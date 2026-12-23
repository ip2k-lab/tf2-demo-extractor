//! End-to-end fixtures are generated here; no corpus text or identities.
use bitbuffer::{BitWrite, BitWriteStream, LittleEndian};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};
use tf_demo_parser::demo::{data::userinfo::PlayerInfo, header::Header};

fn synthetic_demo() -> Vec<u8> {
    let header = Header {
        demo_type: "HL2DEMO".into(),
        version: 3,
        protocol: 24,
        server: "synthetic server".into(),
        nick: "synthetic recorder".into(),
        map: "cp_synthetic".into(),
        game: "tf".into(),
        duration: 1.0,
        ticks: 100,
        frames: 1,
        signon: 0,
    };
    let mut demo = Vec::new();
    header
        .write(&mut BitWriteStream::new(&mut demo, LittleEndian))
        .unwrap();
    let mut person = Vec::new();
    PlayerInfo {
        name: "synthetic sender".into(),
        user_id: 11u16.into(),
        steam_id: "[U:1:1]".into(),
        ..Default::default()
    }
    .write(&mut BitWriteStream::new(&mut person, LittleEndian))
    .unwrap();
    let mut table = Vec::new();
    {
        let mut w = BitWriteStream::new(&mut table, LittleEndian);
        w.write_int(1u8, 8).unwrap();
        w.write_bytes(b"userinfo\0").unwrap();
        w.write_int(1u16, 16).unwrap();
        w.write_bytes(b"0\0").unwrap();
        w.write_int(1u8, 1).unwrap();
        w.write_int(person.len() as u16, 16).unwrap();
        w.write_bytes(&person).unwrap();
        w.write_int(0u8, 1).unwrap();
    }
    demo.push(8);
    demo.extend_from_slice(&0u32.to_le_bytes());
    demo.extend_from_slice(&(table.len() as u32).to_le_bytes());
    demo.extend_from_slice(&table);
    let mut body = vec![1, 1];
    for s in [
        "TF_Chat_All",
        "synthetic sender",
        "  synthetic: text  ",
        "",
        "",
    ] {
        body.extend_from_slice(s.as_bytes());
        body.push(0);
    }
    let mut network = Vec::new();
    {
        let mut w = BitWriteStream::new(&mut network, LittleEndian);
        w.write_int(23u8, 6).unwrap();
        w.write_int(4u8, 8).unwrap();
        w.write_int((body.len() * 8) as u16, 11).unwrap();
        w.write_bytes(&body).unwrap();
    }
    demo.push(2);
    demo.extend_from_slice(&100u32.to_le_bytes());
    demo.extend_from_slice(&[0; 84]);
    demo.extend_from_slice(&(network.len() as u32).to_le_bytes());
    demo.extend_from_slice(&network);
    demo.extend_from_slice(&[7, 100, 0, 0]);
    demo
}
fn command(input: &Path, output: &Path, digest: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-chat"));
    cmd.arg(input)
        .arg("--output")
        .arg(output)
        .arg("--parser-revision")
        .arg("synthetic-revision")
        .arg("--expected-sha256")
        .arg(digest);
    cmd
}
#[test]
fn authored_cli_is_deterministic_private_filterable_and_immutable() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("synthetic.dem");
    let output = dir.path().join("chat.json");
    let bytes = synthetic_demo();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    fs::write(&input, &bytes).unwrap();
    let first = command(&input, &output, &digest)
        .arg("--stats")
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(first.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&first.stderr).contains("synthetic sender"));
    let saved = fs::read(&output).unwrap();
    let data: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(data["entries"].as_array().unwrap().len(), 1);
    assert_eq!(data["entries"][0]["text"], "  synthetic: text  ");
    assert_eq!(data["entries"][0]["handle"], "synthetic sender");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let repeat = dir.path().join("repeat.json");
    assert!(
        command(&input, &repeat, &digest)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(repeat).unwrap(), saved);
    assert!(
        !command(&input, &output, &digest)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(&output).unwrap(), saved);
    let excluded = dir.path().join("excluded.json");
    assert!(
        command(&input, &excluded, &digest)
            .args(["--exclude-steam-id", "76561197960265729"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let data: serde_json::Value = serde_json::from_slice(&fs::read(excluded).unwrap()).unwrap();
    assert_eq!(data["entries"], serde_json::json!([]));
    let wrong = dir.path().join("wrong.json");
    assert!(
        !command(&input, &wrong, &"0".repeat(64))
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!wrong.exists());
    let truncated = dir.path().join("truncated.dem");
    fs::write(&truncated, &bytes[..bytes.len() - 4]).unwrap();
    let truncated_output = dir.path().join("truncated.json");
    let truncated_digest = format!("{:x}", Sha256::digest(&bytes[..bytes.len() - 4]));
    assert!(
        !command(&truncated, &truncated_output, &truncated_digest)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!truncated_output.exists());
}

#[test]
fn truncated_payload_keeps_complete_chat_only_and_requires_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("prefix.dem");
    let mut bytes = synthetic_demo();
    bytes.truncate(bytes.len() - 4); // Replace Stop with a short final command.
    bytes.push(2);
    bytes.extend_from_slice(&101u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 84]);
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 3]);
    fs::write(&input, &bytes).unwrap();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let denied = dir.path().join("denied.json");
    assert!(
        !command(&input, &denied, &digest)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!denied.exists());
    let output = dir.path().join("prefix.json");
    let result = command(&input, &output, &digest)
        .arg("--allow-truncated")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let data: serde_json::Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
    assert_eq!(data["completeness"], "truncated");
    assert_eq!(data["last_certain_tick"], 100);
    assert_eq!(data["entries"].as_array().unwrap().len(), 1);
    assert_eq!(data["entries"][0]["text"], "  synthetic: text  ");
    // A full-length but malformed network payload cannot be accepted as truncation.
    bytes.push(0xff);
    fs::write(&input, &bytes).unwrap();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let bad = dir.path().join("bad.json");
    assert!(
        !command(&input, &bad, &digest)
            .arg("--allow-truncated")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!bad.exists());
}

#[test]
fn presence_evidence_is_private_and_leaves_the_sidecar_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("synthetic.dem");
    let bytes = synthetic_demo();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    fs::write(&input, &bytes).unwrap();
    let plain = dir.path().join("plain.json");
    assert!(command(&input, &plain, &digest).status().unwrap().success());
    let output = dir.path().join("chat.json");
    let presence = dir.path().join("presence.json");
    let run = command(&input, &output, &digest)
        .arg("--presence")
        .arg(&presence)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(fs::read(&output).unwrap(), fs::read(&plain).unwrap());
    let data: serde_json::Value = serde_json::from_slice(&fs::read(&presence).unwrap()).unwrap();
    assert_eq!(data["kind"], "human_presence");
    assert_eq!(data["demo_sha256"], digest.as_str());
    assert_eq!(data["completeness"], "complete");
    let intervals = data["intervals"].as_array().unwrap();
    assert_eq!(intervals.len(), 1);
    assert_eq!(intervals[0]["steam_id"], "76561197960265729");
    assert_eq!(intervals[0]["handle"], "synthetic sender");
    assert!(data["interval_per_tick"].as_f64().unwrap() > 0.0);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&presence).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Exclusions apply to presence evidence too.
    let excluded = dir.path().join("excluded-presence.json");
    let out2 = dir.path().join("chat2.json");
    assert!(
        command(&input, &out2, &digest)
            .args(["--exclude-steam-id", "76561197960265729", "--presence"])
            .arg(&excluded)
            .status()
            .unwrap()
            .success()
    );
    let data: serde_json::Value = serde_json::from_slice(&fs::read(&excluded).unwrap()).unwrap();
    assert_eq!(data["intervals"], serde_json::json!([]));
}

fn order(input: &Path, chat: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tf2-order"))
        .arg(input)
        .arg("--output")
        .arg(output)
        .arg("--chat")
        .arg(chat)
        .output()
        .unwrap()
}

#[test]
fn order_places_logged_chat_by_estimated_tick_and_keeps_native_chat_on_the_wire() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("synthetic.dem");
    let bytes = synthetic_demo();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    fs::write(&input, &bytes).unwrap();
    let native = dir.path().join("native.json");
    assert!(
        command(&input, &native, &digest)
            .status()
            .unwrap()
            .success()
    );
    let packet = dir.path().join("native-order.json");
    let run = order(&input, &native, &packet);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&packet).unwrap()).unwrap();
    let entries = value["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["basis"], "native_message");
    let wire = entries[0]["coordinate"].clone();

    let logged = |ordinal: u64, tick: u64| {
        let id = format!(
            "{:x}",
            Sha256::digest(format!("{digest}:chat:hlstats_log:{ordinal}").as_bytes())
        );
        serde_json::json!({"chat_id": id, "source_ordinal": ordinal, "demo_tick": tick, "demo_time_ms": tick * 15,
            "round_number": null, "round_time_ms": null, "steam_id": "76561197960265729", "handle": "synthetic sender",
            "channel": "unknown", "is_dead": null, "text": "synthetic logged text"})
    };
    let sidecar = |name: &str, entries: Vec<serde_json::Value>| {
        let path = dir.path().join(name);
        let body = serde_json::json!({"schema_version": 1, "demo_sha256": digest, "parser_revision": "e".repeat(64),
            "generation": 1, "completeness": "complete", "last_certain_tick": null, "entries": entries});
        fs::write(&path, body.to_string()).unwrap();
        path
    };
    let good = sidecar("logged.json", vec![logged(1, 0), logged(2, 100)]);
    let packet = dir.path().join("logged-order.json");
    let run = order(&input, &good, &packet);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&fs::read(&packet).unwrap()).unwrap();
    let entries = value["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .all(|e| e["basis"] == "server_log_wall_clock_estimate" && e["family"] == "chat")
    );
    // The tick-100 row follows the last wire message at or before tick 100.
    assert_eq!(entries[1]["coordinate"], wire);
    // Before the first message there is no earlier coordinate: it shares the first.
    assert_eq!(entries[0]["coordinate"], wire);
    assert!(entries[0]["source_event_order"].as_u64() < entries[1]["source_event_order"].as_u64());
    assert_eq!(value["inputs"]["chat"]["count"], 2);

    for (name, rows) in [
        ("beyond.json", vec![logged(1, 101)]),
        ("mixed.json", {
            let mut native: serde_json::Value =
                serde_json::from_slice(&fs::read(&native).unwrap()).unwrap();
            let mut rows = native["entries"].as_array_mut().unwrap().clone();
            rows.push(logged(9, 100));
            rows
        }),
        ("unordered.json", vec![logged(2, 0), logged(1, 100)]),
    ] {
        let path = sidecar(name, rows);
        let out = dir.path().join(format!("{name}.order"));
        assert!(
            !order(&input, &path, &out).status.success(),
            "{name} must fail"
        );
        assert!(!out.exists());
    }
}
