//! Every family producer reads a demo that ends without Stop the same way:
//! complete commands only, `truncated` finality and one shared
//! `last_certain_tick`, which `tf2-order` cross-checks with the voice manifest.
//! The source is synthetic (no real demo bytes or identities): a >96 KiB demo of
//! every fixed and length-prefixed command kind, cut where real truncated
//! downloads end, at 32 KiB multiples, plus every end-of-input state in the
//! table in `src/bin/shared/prefix.rs`.
use bitbuffer::{BitWrite, BitWriteStream, LittleEndian};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};
use tf_demo_parser::demo::{data::userinfo::PlayerInfo, header::Header};

const REVISION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The demo bytes and, for each command, its end offset and tick.
struct Demo {
    bytes: Vec<u8>,
    /// End of the demo header, where the first command starts.
    start: usize,
    commands: Vec<(usize, u32)>,
}

impl Demo {
    fn push(&mut self, tick: u32, frame: Vec<u8>) {
        self.bytes.extend(frame);
        self.commands.push((self.bytes.len(), tick));
    }
    /// Tick of the last whole non-Stop command ending at or before `cut`.
    fn certain(&self, cut: usize) -> Option<u32> {
        self.commands
            .iter()
            .take_while(|(end, _)| *end <= cut)
            .last()
            .map(|(_, tick)| *tick)
    }
}

fn message(kind: u8, tick: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![kind];
    f.extend(tick.to_le_bytes());
    f.extend([0; 84]);
    f.extend((payload.len() as u32).to_le_bytes());
    f.extend(payload);
    f
}

fn sized(kind: u8, tick: u32, extra: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut f = vec![kind];
    f.extend(tick.to_le_bytes());
    f.extend(extra);
    f.extend((payload.len() as u32).to_le_bytes());
    f.extend(payload);
    f
}

fn synthetic() -> Demo {
    let mut bytes = Vec::new();
    Header {
        demo_type: "HL2DEMO".into(),
        version: 3,
        protocol: 24,
        server: "synthetic server".into(),
        nick: "synthetic recorder".into(),
        map: "cp_synthetic".into(),
        game: "tf".into(),
        duration: 10.0,
        ticks: 1000,
        frames: 1,
        signon: 0,
    }
    .write(&mut BitWriteStream::new(&mut bytes, LittleEndian))
    .unwrap();
    let mut demo = Demo {
        start: bytes.len(),
        bytes,
        commands: Vec::new(),
    };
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
    demo.push(0, sized(8, 0, &[], &table));
    let mut tick = 10;
    for i in 0..180u32 {
        tick += 1;
        match i % 6 {
            0 => {
                let mut body = vec![1, 1];
                for s in ["TF_Chat_All", "synthetic sender", "synthetic text", "", ""] {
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
                demo.push(tick, message(2, tick, &network));
            }
            1 => {
                let mut f = vec![3];
                f.extend(tick.to_le_bytes());
                demo.push(tick, f);
            }
            2 => demo.push(tick, sized(4, tick, &[], b"wait\0")),
            3 => demo.push(tick, sized(5, tick, &7u32.to_le_bytes(), &[0; 4])),
            // Network payloads of NOP messages, sized so that cuts land in
            // headers and payloads alike.
            _ => {
                let size = 700 + (i as usize * 977) % 2500;
                demo.push(
                    tick,
                    message(if i % 2 == 0 { 1 } else { 2 }, tick, &vec![0; size]),
                );
            }
        }
    }
    tick += 1;
    demo.bytes.extend([7]);
    demo.bytes.extend(&tick.to_le_bytes()[..3]);
    demo
}

struct Run {
    ok: bool,
    stderr: String,
    output: Option<Value>,
}

fn run(mut cmd: Command, output: &Path) -> Run {
    let result = cmd.output().unwrap();
    let value = output
        .exists()
        .then(|| serde_json::from_slice(&fs::read(output).unwrap()).unwrap());
    Run {
        ok: result.status.success(),
        stderr: String::from_utf8_lossy(&result.stderr).into(),
        output: value,
    }
}

/// Runs gameplay (schema 2, conditions on), player events, chat, voice and
/// order on `bytes`, one after another.
fn families(dir: &Path, bytes: &[u8], allow: bool) -> Vec<(&'static str, Run)> {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).unwrap();
    let input = dir.join("source.dem");
    fs::write(&input, bytes).unwrap();
    let digest = format!("{:x}", Sha256::digest(bytes));
    let input = input.to_str().unwrap();
    let flag = |cmd: &mut Command| {
        if allow {
            cmd.arg("--allow-truncated");
        }
    };
    let mut out = Vec::new();
    let gameplay = dir.join("gameplay.json");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"));
    cmd.args([input, "--output"])
        .arg(&gameplay)
        .args(["--parser-revision", REVISION, "--expected-sha256", &digest])
        .arg("--include-condition-rises");
    flag(&mut cmd);
    out.push(("gameplay", run(cmd, &gameplay)));
    let native = dir.join("native.json");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"));
    cmd.args([
        input,
        "--parser-revision",
        REVISION,
        "--expected-sha256",
        &digest,
    ])
    .arg("--player-events-output")
    .arg(&native)
    .args(["--player-events-generation", "1", "--private-native-audit"])
    .arg(dir.join("audit.jsonl"));
    flag(&mut cmd);
    out.push(("native", run(cmd, &native)));
    let chat = dir.join("chat.json");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-chat"));
    cmd.args([input, "--output"]).arg(&chat).args([
        "--parser-revision",
        REVISION,
        "--expected-sha256",
        &digest,
    ]);
    flag(&mut cmd);
    out.push(("chat", run(cmd, &chat)));
    let voice = dir.join("voice");
    let manifest = voice.join("manifest.json");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-extract"));
    cmd.arg("--out").arg(&voice).arg(input);
    let voice_run = run(cmd, &manifest);
    let voice_ok = voice_run.ok;
    out.push(("voice", voice_run));
    let order = dir.join("order.json");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-order"));
    cmd.args([input, "--output"])
        .arg(&order)
        .args(["--expected-sha256", &digest]);
    if voice_ok {
        cmd.arg("--manifest").arg(&manifest);
    }
    for (name, path) in [
        ("--gameplay", &gameplay),
        ("--native", &native),
        ("--chat", &chat),
    ] {
        if path.exists() {
            cmd.arg(name).arg(path);
        }
    }
    flag(&mut cmd);
    out.push(("order", run(cmd, &order)));
    out
}

fn finality(family: &str, value: &Value) -> (String, Value) {
    let source = match family {
        "gameplay" | "native" => &value["source"],
        _ => value,
    };
    (
        source["completeness"].as_str().unwrap().to_owned(),
        source["last_certain_tick"].clone(),
    )
}

/// Each family producer either succeeds with this finality or fails with no
/// output file; the voice manifest marks every truncated input incomplete.
fn expect_prefix(dir: &Path, bytes: &[u8], tick: u32, label: &str) {
    for (family, r) in families(dir, bytes, true) {
        assert!(r.ok, "{label} {family}: {}", r.stderr);
        let value = r.output.unwrap();
        if family == "voice" {
            assert_eq!(value["source"]["incomplete"], true, "{label}");
            continue;
        }
        assert_eq!(
            finality(family, &value),
            ("truncated".into(), Value::from(tick)),
            "{label} {family}"
        );
    }
    for (family, r) in families(dir, bytes, false) {
        if family == "voice" {
            continue;
        }
        assert!(
            !r.ok && r.output.is_none(),
            "{label} {family} without opt-in"
        );
    }
}

fn expect_error(dir: &Path, bytes: &[u8], label: &str) {
    for (family, r) in families(dir, bytes, true) {
        if family == "voice" {
            continue;
        }
        assert!(!r.ok && r.output.is_none(), "{label} {family} must fail");
    }
}

#[test]
fn whole_demo_is_complete_for_every_family() {
    let tmp = tempfile::tempdir().unwrap();
    let demo = synthetic();
    assert!(demo.bytes.len() > 3 * 32 * 1024);
    for allow in [false, true] {
        for (family, r) in families(tmp.path(), &demo.bytes, allow) {
            assert!(r.ok, "{family}: {}", r.stderr);
            let value = r.output.unwrap();
            if family == "voice" {
                assert_eq!(value["source"]["incomplete"], false);
                continue;
            }
            assert_eq!(finality(family, &value), ("complete".into(), Value::Null));
            if family == "chat" {
                assert_eq!(value["entries"].as_array().unwrap().len(), 30);
            }
        }
    }
}

#[test]
fn cuts_at_download_block_multiples_keep_the_shared_certain_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let demo = synthetic();
    let stop = demo.bytes.len() - 4;
    let mut cuts: Vec<usize> = (1..)
        .map(|n| n * 32 * 1024)
        .take_while(|cut| *cut < stop)
        .collect();
    assert!(cuts.len() >= 3);
    // End of input at a command boundary (no Stop), and inside the Stop frame.
    cuts.extend([stop, stop + 2]);
    for cut in cuts {
        let tick = demo.certain(cut).unwrap();
        assert!(
            demo.commands.iter().all(|(end, _)| *end != cut) || cut == stop,
            "cut {cut} should land inside a command"
        );
        expect_prefix(tmp.path(), &demo.bytes[..cut], tick, &format!("cut {cut}"));
    }
}

#[test]
fn every_end_of_input_state_near_the_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let demo = synthetic();
    // Across the last two commands (a message and a NOP-payload signon):
    // at the boundary, one byte in, inside the tick, inside the meta, one byte
    // short of the length field, at the payload start, mid payload, and one
    // byte short of the end.
    let n = demo.commands.len();
    for k in [n - 2, n - 1] {
        let (start, end) = (demo.commands[k - 1].0, demo.commands[k].0);
        for cut in [
            start,
            start + 1,
            start + 3,
            start + 50,
            start + 92,
            start + 93,
            (start + end) / 2,
            end - 1,
        ] {
            let tick = demo.certain(cut).unwrap();
            expect_prefix(tmp.path(), &demo.bytes[..cut], tick, &format!("cut {cut}"));
        }
    }
}

#[test]
fn no_complete_command_and_malformed_commands_stay_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let demo = synthetic();
    let (first, _) = demo.commands[0];
    // Inside the first command and at the end of the header: no certain prefix.
    expect_error(tmp.path(), &demo.bytes[..first - 3], "inside first command");
    expect_error(tmp.path(), &demo.bytes[..demo.start], "header only");
    // A whole command whose payload is not a message stream, with more data
    // after it, is corruption even when truncation is allowed.
    let (middle, _) = demo.commands[20];
    let mut bytes = demo.bytes[..middle].to_vec();
    bytes.extend(message(2, 500, &[0xff; 8]));
    bytes.extend(&demo.bytes[middle..]);
    expect_error(tmp.path(), &bytes, "malformed then more data");
    // The same malformed command as the last bytes of the input.
    let mut bytes = demo.bytes[..middle].to_vec();
    bytes.extend(message(2, 500, &[0xff; 8]));
    expect_error(tmp.path(), &bytes, "malformed at the end");
    // An unknown command type is never a missing tail.
    let mut bytes = demo.bytes[..middle].to_vec();
    bytes.push(0x2a);
    expect_error(tmp.path(), &bytes, "unknown command type");
}

/// Sets the declared payload length of the sized command ending at
/// `commands[k]` to `length`, leaving every byte after it in place.
fn corrupt_length(demo: &Demo, k: usize, length: u32) -> Vec<u8> {
    let start = if k == 0 {
        demo.start
    } else {
        demo.commands[k - 1].0
    };
    let mut bytes = demo.bytes.clone();
    // Type and tick, then the 84-byte meta (Signon/Message) or the sequence
    // (UserCmd), then the u32 length.
    let at = start
        + 5
        + match bytes[start] {
            1 | 2 => 84,
            5 => 4,
            4 | 6 | 8 => 0,
            kind => panic!("command {k} has unsized kind {kind}"),
        };
    bytes[at..at + 4].copy_from_slice(&length.to_le_bytes());
    bytes
}

#[test]
fn an_overlong_declared_length_is_corruption_not_a_missing_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let demo = synthetic();
    // The first command (string tables) and, mid-file, a user command and a
    // message, each with a length that runs past the end of input and over
    // the bound while whole commands follow: every family fails instead of
    // keeping the prefix before it.
    for k in [0, 40, 42] {
        for length in [0x7fff_ffff, (4 << 20) + 1] {
            let bytes = corrupt_length(&demo, k, length);
            expect_error(tmp.path(), &bytes, &format!("command {k} length {length}"));
        }
    }
}
