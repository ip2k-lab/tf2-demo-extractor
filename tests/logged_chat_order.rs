//! Lines from a server log, placed in a synthetic demo whose signon packets
//! carry another clock, as real SourceTV demos do. No real chat or identities.
//! Every case goes through the program and is compared with the voice around it.
use bitbuffer::{BitWrite, BitWriteStream, LittleEndian};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};
use tf_demo_parser::demo::header::Header;

const SIGNON: u8 = 1;
const RECORDED: u8 = 2;
const SYNC: u8 = 3;

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// One command per item, each with one chat message on the wire, except a sync
/// command, which has only a tick.
fn demo(packets: &[(u8, u32)], stop: u32) -> Vec<u8> {
    let mut demo = Vec::new();
    Header {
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
    }
    .write(&mut BitWriteStream::new(&mut demo, LittleEndian))
    .unwrap();
    let mut body = vec![1u8, 1];
    for text in ["TF_Chat_All", "synthetic", "wire", "", ""] {
        body.extend_from_slice(text.as_bytes());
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
    for (kind, tick) in packets {
        demo.push(*kind);
        demo.extend(tick.to_le_bytes());
        if *kind == SYNC {
            continue;
        }
        demo.extend([0; 84]);
        demo.extend((network.len() as u32).to_le_bytes());
        demo.extend(&network);
    }
    demo.push(7);
    demo.extend(&stop.to_le_bytes()[..3]);
    demo
}

fn order(dir: &Path, bytes: &[u8], rows: &[(u64, u32)]) -> Value {
    let digest = hash(bytes);
    let entries: Vec<_> = rows
        .iter()
        .map(|(ordinal, tick)| {
            json!({"chat_id": hash(format!("{digest}:chat:hlstats_log:{ordinal}").as_bytes()),
                "source_ordinal": ordinal, "demo_tick": tick})
        })
        .collect();
    let (input, chat) = (dir.join("in.dem"), dir.join("chat.json"));
    let output = dir.join(format!(
        "{}.json",
        hash(format!("{digest}{rows:?}").as_bytes())
    ));
    fs::write(&input, bytes).unwrap();
    fs::write(
        &chat,
        json!({"demo_sha256": digest, "parser_revision": "synthetic", "completeness": "complete",
            "last_certain_tick": null, "entries": entries})
        .to_string(),
    )
    .unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_tf2-order"))
        .arg(&input)
        .arg("--chat")
        .arg(&chat)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    serde_json::from_slice(&fs::read(&output).unwrap()).unwrap()
}

/// The packet each row is placed in, by the row's log position, in written order.
fn placed(dir: &Path, packets: &[(u8, u32)], rows: &[(u64, u32)]) -> Vec<(u64, u64)> {
    let bytes = demo(packets, 100);
    let digest = hash(&bytes);
    let ids: Vec<_> = rows
        .iter()
        .map(|(n, _)| {
            (
                hash(format!("{digest}:chat:hlstats_log:{n}").as_bytes()),
                *n,
            )
        })
        .collect();
    let packet = order(dir, &bytes, rows);
    packet["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let n = ids.iter().find(|(id, _)| e["id"] == *id).unwrap().1;
            (n, e["coordinate"]["packet_index"].as_u64().unwrap())
        })
        .collect()
}

fn recording(signon: u32) -> Vec<(u8, u32)> {
    let mut packets = vec![(SIGNON, signon); 3];
    packets.extend([
        (RECORDED, 5),
        (RECORDED, 10),
        (RECORDED, 60),
        (RECORDED, 100),
    ]);
    packets
}

#[test]
fn server_ticks_in_the_signon_packets_do_not_move_logged_lines() {
    let dir = tempfile::tempdir().unwrap();
    // Below, inside and above the recording's own ticks, and the value of a
    // demo that starts before the server's first tick.
    for signon in [2, 50, 82_086, 1 << 31] {
        assert_eq!(
            placed(dir.path(), &recording(signon), &[(1, 7), (2, 30), (3, 70)]),
            [(1, 4), (2, 5), (3, 6)],
            "signon tick {signon}"
        );
    }
}

#[test]
fn a_wild_early_tick_after_signon_does_not_hold_logged_lines_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut packets = recording(50);
    packets.insert(4, (RECORDED, 90_000));
    assert_eq!(
        placed(dir.path(), &packets, &[(1, 12), (2, 70)]),
        [(1, 6), (2, 7)]
    );
}

#[test]
fn a_clock_that_starts_again_places_lines_on_the_clock_the_demo_ends_on() {
    let dir = tempfile::tempdir().unwrap();
    let mut packets = recording(50);
    packets.splice(3..3, [(RECORDED, 40), (RECORDED, 90)]);
    assert_eq!(
        placed(dir.path(), &packets, &[(1, 12), (2, 70)]),
        [(1, 7), (2, 8)]
    );
}

#[test]
fn lines_outside_the_messages_go_to_the_ends_of_the_recording() {
    let dir = tempfile::tempdir().unwrap();
    let mut packets = recording(50);
    *packets.last_mut().unwrap() = (SYNC, 100);
    // Before the first recorded message: after signon, ahead of all recorded.
    assert_eq!(
        placed(dir.path(), &packets, &[(1, 0), (2, 4), (3, 61), (4, 100)]),
        [(1, 3), (2, 3), (3, 6), (4, 6)]
    );
}

#[test]
fn lines_of_one_second_keep_the_order_of_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let rows: Vec<_> = (1..=12).map(|n| (n, 30)).collect();
    let expected: Vec<_> = (1..=12).map(|n| (n, 5)).collect();
    assert_eq!(placed(dir.path(), &recording(50), &rows), expected);
}
