//! Synthetic CLI boundary tests. No archive inputs, native payloads or identities.
use bitbuffer::{BitWriteStream, LittleEndian};
use serde_json::Value;
use std::{fs, path::Path, process::Command};
use tf_demo_parser::demo::header::Header;

fn demo(path: &Path) {
    demo_with_generic(path, false)
}
fn demo_with_generic(path: &Path, healing: bool) {
    demo_with_coverage(path, healing, false)
}
fn demo_with_coverage(path: &Path, healing: bool, coverage: bool) {
    let mut bytes = Vec::new();
    let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
    out.write(&Header {
        demo_type: "HL2DEMO".into(),
        version: 3,
        protocol: 24,
        server: "synthetic".into(),
        nick: "synthetic".into(),
        map: "synthetic".into(),
        game: "tf".into(),
        duration: 10.0,
        ticks: 1000,
        frames: 1,
        signon: 0,
    })
    .unwrap();
    // Authoritative current userinfo arrives before any typed event. There are
    // intentionally no VoiceInit/VoiceData messages anywhere in this fixture.
    out.write_int(8u8, 8).unwrap();
    out.write(&99u32).unwrap();
    out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
        use tf_demo_parser::demo::data::userinfo::PlayerInfo;
        out.write(&1u8)?;
        out.write_string("userinfo", None)?;
        out.write(&2u16)?;
        for (slot, user, account) in [(0usize, 10u16, 11u32), (1, 20, 21)] {
            let info = PlayerInfo {
                name: "synthetic never speaks".into(),
                user_id: user.into(),
                steam_id: format!("[U:1:{account}]"),
                ..Default::default()
            };
            let mut data = Vec::new();
            {
                let mut stream = BitWriteStream::new(&mut data, LittleEndian);
                stream.write(&info)?;
            }
            out.write_string(&slot.to_string(), None)?;
            out.write_bool(true)?;
            out.write(&(data.len() as u16))?;
            out.write_bytes(&data)?;
        }
        out.write_bool(false)?;
        Ok(())
    })
    .unwrap();
    out.write_int(2u8, 8).unwrap();
    out.write(&100u32).unwrap();
    out.write_bytes(&[0; 84]).unwrap();
    out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
        out.write_int(30u8, 6)?;
        out.write_int(2u16 + u16::from(healing) + 2 * u16::from(coverage), 9)?;
        out.reserve_length::<bitbuffer::BitError, _>(20, |out| {
            for (id, name, fields) in [
                (
                    0u16,
                    "player_spawn",
                    vec![("userid", 4u8), ("team", 4), ("class", 4)],
                ),
                (
                    1,
                    "synthetic_custom_event",
                    vec![("unfamiliar_actor", 3), ("text", 1)],
                ),
            ] {
                out.write_int(id, 9)?;
                out.write_string(name, None)?;
                for (key, kind) in fields {
                    out.write_int(kind, 3)?;
                    out.write_string(key, None)?;
                }
                out.write_int(0u8, 3)?;
            }
            if healing {
                out.write_int(2u16, 9)?;
                out.write_string("player_healed", None)?;
                for key in ["patient", "healer", "amount"] {
                    out.write_int(4u8, 3)?;
                    out.write_string(key, None)?;
                }
                out.write_int(0u8, 3)?;
            }
            if coverage {
                for (id, name) in [
                    (3u16, "controlpoint_starttouch"),
                    (4, "controlpoint_endtouch"),
                ] {
                    out.write_int(id, 9)?;
                    out.write_string(name, None)?;
                    for key in ["player", "area"] {
                        out.write_int(4u8, 3)?;
                        out.write_string(key, None)?;
                    }
                    out.write_int(0u8, 3)?;
                }
            }
            Ok(())
        })?;
        Ok(())
    })
    .unwrap();
    // Separate packet: public-only maintained parser receives definitions first.
    out.write_int(2u8, 8).unwrap();
    out.write(&101u32).unwrap();
    out.write_bytes(&[0; 84]).unwrap();
    out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
        if coverage {
            // Two legal svc_UpdateStringTable deltas to known entry1. Both
            // omit unchanged userdata; one omits key, the other repeats it.
            for key in [None, Some("1")] {
                out.write_int(13u8, 6)?;
                out.write_int(0u8, 5)?; // table id0
                out.write_bool(false)?; // one changed entry
                out.reserve_length::<bitbuffer::BitError, _>(20, |out| {
                    out.write_bool(false)?;
                    out.write_int(1u8, 1)?; // max_entries=2 in full snapshot
                    out.write_bool(key.is_some())?;
                    if let Some(key) = key {
                        out.write_bool(false)?;
                        out.write_string(key, None)?;
                    }
                    out.write_bool(false)?;
                    Ok(())
                })?;
            }
        }
        out.write_int(25u8, 6)?;
        out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
            out.write_int(0u16, 9)?;
            for n in [10u16, 2, 5] {
                out.write(&n)?;
            }
            Ok(())
        })?;
        out.write_int(25u8, 6)?;
        out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
            out.write_int(1u16, 9)?;
            out.write(&123u32)?;
            out.write_string("UNSAFE CHAT 203.0.113.1", None)?;
            Ok(())
        })?;
        if healing {
            out.write_int(25u8, 6)?;
            out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                out.write_int(2u16, 9)?;
                for n in [10u16, 20, 5] {
                    out.write(&n)?;
                }
                Ok(())
            })?;
        }
        if coverage {
            for (id, player) in [(3u16, 2u16), (4, 10)] {
                out.write_int(25u8, 6)?;
                out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                    out.write_int(id, 9)?;
                    out.write(&player)?;
                    out.write(&0u16)?;
                    Ok(())
                })?;
            }
        }
        Ok(())
    })
    .unwrap();
    out.write_int(7u8, 8).unwrap();
    out.write_int(0u32, 24).unwrap();
    fs::write(path, bytes).unwrap();
}
fn command(input: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"));
    cmd.arg(input)
        .args(["--parser-revision", "synthetic-immutable-revision"]);
    cmd
}
#[test]
fn sparse_deltas_and_entity_touches_preserve_schema1_and_closed_packet() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("coverage.dem");
    demo_with_coverage(&input, true, true);
    let legacy = dir.path().join("schema1.json");
    let combined = dir.path().join("combined.json");
    let packet = dir.path().join("packet.json");
    let audit = dir.path().join("audit.jsonl");
    assert!(
        command(&input)
            .arg("--output")
            .arg(&legacy)
            .output()
            .unwrap()
            .status
            .success()
    );
    let output = command(&input)
        .arg("--output")
        .arg(&combined)
        .arg("--player-events-output")
        .arg(&packet)
        .args(["--player-events-generation", "43"])
        .arg("--private-native-audit")
        .arg(&audit)
        .output()
        .unwrap();
    assert!(output.status.success(), "synthetic coverage CLI failed");
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&legacy).unwrap(), fs::read(&combined).unwrap());
    // Optional independently built exact-base binary lets a bounded developer
    // run compare old/new schema1 bytes as well as independent extraction paths.
    if let Some(base_binary) = std::env::var_os("TF2_BASE_GAMEPLAY_BINARY") {
        let baseline = dir.path().join("base-schema1.json");
        assert!(
            Command::new(base_binary)
                .arg(&input)
                .args(["--parser-revision", "synthetic-immutable-revision"])
                .arg("--output")
                .arg(&baseline)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(fs::read(&baseline).unwrap(), fs::read(&legacy).unwrap());
    }
    let public: Value = serde_json::from_slice(&fs::read(&packet).unwrap()).unwrap();
    let events = public["events"].as_array().unwrap();
    assert_eq!(
        events.len(),
        2,
        "healing and one resolved entity touch only"
    );
    let touch = &events[1];
    assert_eq!(touch["source_ordinal"], 4);
    assert_eq!(
        touch["descriptor_sha256"],
        "59586b8c2f1ddd9bce99e253d972cd039615b8987bd7fbc425676b2819269f1e"
    );
    assert_eq!(
        touch["participants"],
        serde_json::json!([{"role":"subject","steam_id":"76561197960265749","identity_status":"corroborated"}])
    );
    let mut keys: Vec<_> = touch
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "demo_tick",
            "demo_time_ms",
            "descriptor_sha256",
            "event_id",
            "participants",
            "participants_complete",
            "source_ordinal",
            "time_basis"
        ]
    );
    assert!(
        events
            .iter()
            .all(|e| e["source_ordinal"] != 1 && e["source_ordinal"] != 5)
    );
    let lines: Vec<Value> = fs::read_to_string(&audit)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let rows: Vec<_> = lines
        .iter()
        .filter(|row| row["record"] == "event")
        .collect();
    assert_eq!(rows[4]["generic_reason"], "entity_authority_unavailable");
    assert_eq!(rows[3]["roles"][0]["userinfo_tick"], 99);
    assert_eq!(
        lines.last().unwrap()["identity_lifecycle_counts"]["sparse_noop"],
        2
    );
    for text in [public.to_string(), serde_json::to_string(&lines).unwrap()] {
        for banned in ["UNSAFE CHAT", "203.0.113.1", "synthetic never speaks"] {
            assert!(!text.contains(banned));
        }
    }
    assert!(!public.to_string().contains("identity_lifecycle"));
    assert!(!public.to_string().contains("identity_diagnostic"));
}
#[test]
fn public_schema1_is_byte_identical_with_separate_packet_and_private_audit() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("synthetic.dem");
    demo(&input);
    let first = dir.path().join("old.json");
    assert!(
        command(&input)
            .arg("--output")
            .arg(&first)
            .output()
            .unwrap()
            .status
            .success()
    );
    let second = dir.path().join("combined.json");
    let packet = dir.path().join("player-events.json");
    let audit = dir.path().join("audit.jsonl");
    let output = command(&input)
        .arg("--output")
        .arg(&second)
        .arg("--player-events-output")
        .arg(&packet)
        .args(["--player-events-generation", "42"])
        .arg("--private-native-audit")
        .arg(&audit)
        .output()
        .unwrap();
    assert!(output.status.success(), "synthetic extraction failed");
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(first).unwrap(), fs::read(second).unwrap());
    let raw = fs::read(&packet).unwrap();
    let parsed: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(parsed["source"]["generation"], 42);
    assert_eq!(
        parsed["source"]["extractor_revision"],
        "synthetic-immutable-revision"
    );
    assert!(parsed["events"].as_array().unwrap().is_empty());
    assert_eq!(parsed["census"].as_array().unwrap().len(), 2);
    assert!(!String::from_utf8(raw).unwrap().contains("UNSAFE CHAT"));
    let audit_text = fs::read_to_string(&audit).unwrap();
    assert!(!audit_text.contains("UNSAFE CHAT"));
    assert!(!audit_text.contains("203.0.113.1"));
    let lines: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.last().unwrap()["complete"], true);
    let counts = lines.last().unwrap()["counts"].as_object().unwrap();
    assert_eq!(
        counts
            .values()
            .map(|c| c["public_emitted"].as_u64().unwrap())
            .sum::<u64>(),
        1
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&audit).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&packet).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // New-file semantics preserve prior evidence on rerun.
    let previous = fs::read(&audit).unwrap();
    assert!(
        !command(&input)
            .arg("--private-native-audit")
            .arg(&audit)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(audit).unwrap(), previous);
}
#[test]
fn packet_requires_private_audit_and_caller_reserved_positive_safe_generation() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("synthetic.dem");
    demo(&input);
    let packet = dir.path().join("packet.json");
    let audit = dir.path().join("private.jsonl");
    for generation in ["0", "9007199254740992"] {
        assert!(
            !command(&input)
                .arg("--player-events-output")
                .arg(&packet)
                .args(["--player-events-generation", generation])
                .arg("--private-native-audit")
                .arg(&audit)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(!packet.exists());
        assert!(!audit.exists());
    }
    assert!(
        !command(&input)
            .arg("--player-events-output")
            .arg(&packet)
            .args(["--player-events-generation", "42"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !command(&input)
            .arg("--player-events-output")
            .arg(&packet)
            .arg("--private-native-audit")
            .arg(&audit)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!command(&input).output().unwrap().status.success());
}

#[test]
fn cli_emits_event_time_identities_for_never_speaks_roles() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("never-speaks.dem");
    demo_with_generic(&input, true);
    let packet = dir.path().join("packet.json");
    let audit = dir.path().join("audit.jsonl");
    let legacy = dir.path().join("gameplay.json");
    let output = command(&input)
        .arg("--output")
        .arg(&legacy)
        .arg("--player-events-output")
        .arg(&packet)
        .args(["--player-events-generation", "42"])
        .arg("--private-native-audit")
        .arg(&audit)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "synthetic never-speaks extraction failed"
    );
    assert!(output.stdout.is_empty());
    let packet: Value = serde_json::from_slice(&fs::read(packet).unwrap()).unwrap();
    assert_eq!(packet["events"].as_array().unwrap().len(), 1);
    assert_eq!(
        packet["events"][0]["participants"],
        serde_json::json!([
        {"role":"patient","steam_id":"76561197960265739","identity_status":"corroborated"},
        {"role":"healer","steam_id":"76561197960265749","identity_status":"corroborated"}])
    );
    let legacy: Value = serde_json::from_slice(&fs::read(legacy).unwrap()).unwrap();
    assert_eq!(
        legacy["events"][0]["actor"]["identity_status"],
        "corroborated"
    );
    assert_eq!(
        legacy["events"][0]["actor"]["steam_id"],
        "76561197960265739"
    );
    let audit = fs::read_to_string(audit).unwrap();
    assert!(audit.contains("current_userinfo_account_and_typed_event"));
    assert!(
        !serde_json::to_string(&packet["events"])
            .unwrap()
            .contains("identity_basis")
    );
}
