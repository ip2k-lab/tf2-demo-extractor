//! Actual maintained-parser/CLI fixtures; generated actors and CRC-only wrappers.
//! No real demo, audio, manual labels or account observations are stored here.
use bitbuffer::{BitWriteStream, LittleEndian};
use serde_json::Value;
use std::{fs, process::Command};
use tf_demo_parser::demo::{data::userinfo::PlayerInfo, header::Header};

enum Step {
    Spawn(u32, u16, u16, u16), // tick, userid, team, class
    Voice(u32, u64),
    VoiceAt(u32, u8, u64),
    TeamFor(u32, u16),
    DisconnectFor(u32, u16),
    ConnectFor(u32, u16),
    Update(u32, u8, u16, u32), // tick, slot, userid, account
    Sparse(u32),
    Disconnect(u32),
    Team(u32),
    Reset(u32),
    ServerReset(u32),
    Empty(u32),
    SyncTick(u32),
}
const ACCOUNT: u64 = 76561197960265739; // synthetic [U:1:11]

fn info(user: u16, account: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    BitWriteStream::new(&mut bytes, LittleEndian)
        .write(&PlayerInfo {
            name: "ExamplePlayer".into(),
            user_id: user.into(),
            steam_id: format!("[U:1:{account}]"),
            ..Default::default()
        })
        .unwrap();
    bytes
}
fn snapshot(out: &mut BitWriteStream<LittleEndian>, tick: u32) {
    out.write_int(8u8, 8).unwrap();
    out.write(&tick).unwrap();
    out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
        out.write(&1u8)?;
        out.write_string("userinfo", None)?;
        out.write(&2u16)?;
        for (slot, user, account) in [(0, 10, 11), (1, 20, 21)] {
            out.write_string(&slot.to_string(), None)?;
            let data = info(user, account);
            out.write_bool(true)?;
            out.write(&(data.len() as u16))?;
            out.write_bytes(&data)?;
        }
        out.write_bool(false)?;
        Ok(())
    })
    .unwrap();
}
fn packet(
    out: &mut BitWriteStream<LittleEndian>,
    tick: u32,
    write: impl Fn(&mut BitWriteStream<LittleEndian>) -> Result<(), bitbuffer::BitError>,
) {
    packet_kind(out, 2, tick, write);
}
fn packet_kind(
    out: &mut BitWriteStream<LittleEndian>,
    kind: u8,
    tick: u32,
    write: impl Fn(&mut BitWriteStream<LittleEndian>) -> Result<(), bitbuffer::BitError>,
) {
    out.write_int(kind, 8).unwrap();
    out.write(&tick).unwrap();
    out.write_bytes(&[0; 84]).unwrap();
    out.reserve_byte_length(32, write).unwrap();
}
fn run(steps: &[Step], voice: bool, complete_definition: bool) -> Value {
    run_with_signon(steps, voice, complete_definition, false)
}
fn run_with_signon(
    steps: &[Step],
    voice: bool,
    complete_definition: bool,
    initial_sync: bool,
) -> Value {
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
    snapshot(&mut out, 1);
    packet_kind(&mut out, if initial_sync { 1 } else { 2 }, 2, |out| {
        out.write_int(30u8, 6)?;
        out.write_int(4u16, 9)?;
        out.reserve_length::<bitbuffer::BitError, _>(20, |out| {
            for (id, name, fields) in [
                (
                    0u16,
                    "player_spawn",
                    if complete_definition {
                        vec![("userid", 4u8), ("team", 4), ("class", 4)]
                    } else {
                        vec![("userid", 4), ("team", 4)]
                    },
                ),
                (1, "player_disconnect", vec![("userid", 4)]),
                (2, "player_team", vec![("userid", 4), ("team", 5)]),
                (3, "player_connect", vec![("userid", 4)]),
            ] {
                out.write_int(id, 9)?;
                out.write_string(name, None)?;
                for (key, kind) in fields {
                    out.write_int(kind, 3)?;
                    out.write_string(key, None)?;
                }
                out.write_int(0u8, 3)?;
            }
            Ok(())
        })?;
        out.write_int(14u8, 6)?;
        out.write_string("steam", None)?;
        out.write(&0u8)?;
        Ok(())
    });
    if initial_sync {
        out.write_int(3u8, 8).unwrap();
        out.write(&0u32).unwrap();
    }
    let initial = voice.then_some(Step::Voice(3, ACCOUNT));
    for step in initial.iter().chain(steps) {
        if let Step::Reset(tick) = step {
            snapshot(&mut out, *tick);
            continue;
        }
        if let Step::SyncTick(tick) = step {
            out.write_int(3u8, 8).unwrap();
            out.write(tick).unwrap();
            continue;
        }
        let tick = match step {
            Step::Spawn(t, ..)
            | Step::Voice(t, ..)
            | Step::VoiceAt(t, ..)
            | Step::TeamFor(t, ..)
            | Step::DisconnectFor(t, ..)
            | Step::ConnectFor(t, ..)
            | Step::Update(t, ..)
            | Step::Sparse(t)
            | Step::Disconnect(t)
            | Step::Team(t)
            | Step::Reset(t)
            | Step::ServerReset(t)
            | Step::Empty(t)
            | Step::SyncTick(t) => *t,
        };
        packet(&mut out, tick, |out| {
            match step {
                Step::Empty(_) => {}
                Step::ServerReset(_) => {
                    out.write_int(8u8, 6)?;
                    out.write(&24u16)?;
                    out.write(&2u32)?;
                    out.write_bool(true)?;
                    out.write_bool(true)?;
                    out.write(&0u32)?;
                    out.write(&1u16)?;
                    out.write_bytes(&[0; 16])?;
                    out.write(&0u8)?;
                    out.write(&2u8)?;
                    out.write(&0.01f32)?;
                    out.write_bytes(b"l")?;
                    for value in ["tf", "synthetic", "synthetic", "synthetic"] {
                        out.write_string(value, None)?;
                    }
                    out.write_bool(false)?;
                }
                Step::Voice(_, account) | Step::VoiceAt(_, _, account) => {
                    let mut data = account.to_le_bytes().to_vec();
                    let mut crc = 0xffff_ffffu32;
                    for byte in &data {
                        crc ^= u32::from(*byte);
                        for _ in 0..8 {
                            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
                        }
                    }
                    data.extend_from_slice(&(!crc).to_le_bytes());
                    out.write_int(15u8, 6)?;
                    out.write(&match step {
                        Step::VoiceAt(_, slot, _) => *slot,
                        _ => 0,
                    })?;
                    out.write(&0u8)?;
                    out.write(&((data.len() * 8) as u16))?;
                    out.write_bytes(&data)?;
                }
                Step::Update(_, slot, user, account) => {
                    out.write_int(13u8, 6)?;
                    out.write_int(0u8, 5)?;
                    out.write_bool(false)?;
                    out.reserve_length::<bitbuffer::BitError, _>(20, |out| {
                        out.write_bool(false)?;
                        out.write_int(*slot, 1)?;
                        out.write_bool(true)?;
                        out.write_bool(false)?;
                        out.write_string(&slot.to_string(), None)?;
                        let data = info(*user, *account);
                        out.write_bool(true)?;
                        out.write_int(data.len() as u16, 14)?;
                        out.write_bytes(&data)?;
                        Ok(())
                    })?;
                }
                Step::Sparse(_) => {
                    out.write_int(13u8, 6)?;
                    out.write_int(0u8, 5)?;
                    out.write_bool(false)?;
                    out.reserve_length::<bitbuffer::BitError, _>(20, |out| {
                        out.write_bool(true)?; // entry0
                        out.write_bool(false)?; // omitted key
                        out.write_bool(false)?; // omitted data
                        Ok(())
                    })?;
                }
                _ => {
                    out.write_int(25u8, 6)?;
                    out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                        match step {
                            Step::Spawn(_, user, team, class) => {
                                out.write_int(0u16, 9)?;
                                out.write(user)?;
                                out.write(team)?;
                                if complete_definition {
                                    out.write(class)?;
                                }
                            }
                            Step::Disconnect(_) | Step::DisconnectFor(_, _) => {
                                out.write_int(1u16, 9)?;
                                out.write(&match step {
                                    Step::DisconnectFor(_, user) => *user,
                                    _ => 10,
                                })?;
                            }
                            Step::ConnectFor(_, user) => {
                                out.write_int(3u16, 9)?;
                                out.write(user)?;
                            }
                            Step::Team(_) | Step::TeamFor(_, _) => {
                                out.write_int(2u16, 9)?;
                                out.write(&match step {
                                    Step::TeamFor(_, user) => *user,
                                    _ => 10,
                                })?;
                                out.write(&3u8)?;
                            }
                            _ => unreachable!(),
                        }
                        Ok(())
                    })?;
                }
            }
            Ok(())
        });
    }
    out.write_int(7u8, 8).unwrap();
    out.write(&1000u32).unwrap();
    drop(out);
    let dir = tempfile::tempdir().unwrap();
    let demo = dir.path().join("synthetic.dem");
    let output = dir.path().join("gameplay.json");
    let aggregate = dir.path().join("aggregate.json");
    fs::write(&demo, bytes).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"))
        .arg(demo)
        .arg("--output")
        .arg(&output)
        .arg("--parser-revision")
        .arg("synthetic-outfit-test")
        .arg("--outfit-aggregate-output")
        .arg(&aggregate)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value: Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
    let counters = fs::read_to_string(aggregate).unwrap();
    assert!(!counters.contains("ExamplePlayer"));
    assert!(!counters.contains(&ACCOUNT.to_string()));
    assert_eq!(
        serde_json::from_str::<Value>(&counters).unwrap()["spawns"],
        value["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "player_spawn")
            .count()
    );
    value
}
fn bases(value: &Value) -> Vec<&str> {
    value["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "player_spawn")
        .map(|e| e["actor_context_basis"].as_str().unwrap())
        .collect()
}

#[test]
fn recorded_spawns_change_only_basis_and_preserve_one_action_each() {
    let output = run(
        &[
            Step::Spawn(10, 10, 2, 1),
            Step::Spawn(20, 10, 2, 1),
            Step::Spawn(30, 10, 2, 8),
        ],
        true,
        true,
    );
    assert_eq!(
        bases(&output),
        ["game_event", "game_event", "consecutive_spawn_events"]
    );
    let rows = output["events"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["kind"], "player_spawn");
        assert_eq!(row["source_ordinal"], i + 1);
        assert_eq!(row["ordinal"], i);
        assert_eq!(row["actor"]["steam_id"], ACCOUNT.to_string());
        assert_eq!(row["actor"]["identity_status"], "corroborated");
        assert_eq!(row["evidence"]["event"], "player_spawn");
        use sha2::{Digest, Sha256};
        let expected_id = format!(
            "{:x}",
            Sha256::digest(
                format!(
                    "{}:{}:player_spawn",
                    output["source"]["sha256"].as_str().unwrap(),
                    i + 1
                )
                .as_bytes()
            )
        );
        assert_eq!(row["event_id"], expected_id);
    }
    assert_eq!(rows[2]["player_class"], "spy");
    if let Ok(path) = std::env::var("TF2_OUTFIT_SYNTHETIC_FIXTURE") {
        fs::write(path, serde_json::to_vec(&output).unwrap()).unwrap();
    }
}

#[test]
fn actual_parser_identity_definitions_and_lifetime_boundaries_gate_prose() {
    use Step::*;
    for middle in [
        vec![Disconnect(11), Update(12, 0, 10, 11), Voice(13, ACCOUNT)],
        vec![Update(11, 0, 10, 99), Voice(12, 76561197960265827)],
        vec![Update(11, 0, 99, 11), Voice(12, ACCOUNT)],
        vec![
            Update(11, 1, 10, 11),
            Update(12, 1, 20, 21),
            Update(13, 0, 10, 11),
            Voice(14, ACCOUNT),
        ],
        vec![Voice(11, 76561197960265827), Voice(12, ACCOUNT)],
        vec![Reset(11), Voice(12, ACCOUNT)],
        vec![ServerReset(11), Voice(12, ACCOUNT)],
        vec![Empty(5)],
        vec![Team(11)],
        vec![Spawn(11, 0, 2, 1)],
        vec![Spawn(11, u16::MAX, 2, 1)],
        vec![Spawn(11, 10, 0, 1)],
        vec![Spawn(11, 10, 2, 0)],
        vec![Spawn(11, 10, 3, 1)],
    ] {
        let mut steps = vec![Spawn(10, 10, 2, 1)];
        steps.extend(middle);
        steps.push(Spawn(20, 10, 2, 8));
        let value = run(&steps, true, true);
        assert!(bases(&value).iter().all(|b| *b == "game_event"));
    }
    let steps = [Spawn(10, 10, 2, 1), Spawn(20, 10, 2, 8)];
    assert_eq!(
        bases(&run(&steps, false, true)),
        ["game_event", "game_event"]
    );
    assert_eq!(
        bases(&run(&steps, true, false)),
        ["game_event", "game_event"]
    );
    assert_eq!(
        bases(&run(
            &[Spawn(10, 10, 2, 1), Spawn(5, 10, 2, 8), Spawn(20, 10, 2, 8)],
            true,
            true
        )),
        ["game_event"; 3]
    );
    assert_eq!(
        bases(&run(
            &[
                Spawn(10, 10, 2, 1),
                Spawn(20, 10, 2, 8),
                Spawn(20, 10, 2, 1),
                Spawn(20, 10, 2, 8),
                Spawn(30, 10, 2, 1)
            ],
            true,
            true
        )),
        ["game_event"; 5]
    );
    assert_eq!(
        bases(&run(
            &[
                Spawn(10, 10, 2, 1),
                Spawn(20, 10, 2, 8),
                Spawn(20, 99, 2, 1),
                Spawn(20, 10, 2, 8),
                Spawn(30, 10, 2, 1)
            ],
            true,
            true
        )),
        ["game_event"; 5]
    );
    assert_eq!(
        bases(&run(
            &[
                Spawn(10, 10, 2, 1),
                Spawn(20, 10, 2, 8),
                Spawn(20, 10, 0, 0),
                Spawn(30, 10, 2, 1)
            ],
            true,
            true
        )),
        ["game_event"; 4]
    );
    // A repeated authoritative tuple is a rename/update, not a new lifetime.
    assert_eq!(
        bases(&run(
            &[
                Spawn(10, 10, 2, 1),
                Update(11, 0, 10, 11),
                Spawn(20, 10, 2, 8)
            ],
            true,
            true
        )),
        ["game_event", "consecutive_spawn_events"]
    );
}

#[test]
fn reconnect_and_neutral_observations_decay_to_a_fresh_baseline() {
    use Step::*;
    for boundary in [
        vec![Disconnect(11), Update(12, 0, 10, 11), Voice(13, ACCOUNT)],
        vec![Spawn(11, 10, 0, 1)],
        vec![Spawn(11, 10, 2, 0)],
    ] {
        let neutral = matches!(boundary.first(), Some(Spawn(..)));
        let mut steps = vec![Spawn(10, 10, 2, 1)];
        steps.extend(boundary);
        steps.extend([
            Spawn(20, 10, 2, 8),
            Spawn(30, 10, 2, 8),
            Spawn(40, 10, 2, 1),
        ]);
        let output = run(&steps, true, true);
        let observed = bases(&output);
        let mut expected = vec!["game_event"; if neutral { 4 } else { 3 }];
        expected.push("consecutive_spawn_events");
        assert_eq!(observed, expected);
    }
}

#[test]
fn distinct_raw_users_and_native_authority_do_not_reset_another_actor() {
    use Step::*;
    for middle in [
        vec![Spawn(11, 99, 2, 1)],
        vec![Spawn(11, 20, 0, 0)],
        vec![TeamFor(11, 20)],
        vec![DisconnectFor(11, 20)],
        vec![ConnectFor(11, 20)],
        vec![Update(11, 1, 20, 99)],
        vec![VoiceAt(11, 1, 76561197960265827)],
        vec![Sparse(11), Update(12, 0, 10, 11), Voice(13, ACCOUNT)],
    ] {
        let mut steps = vec![Spawn(10, 10, 2, 1)];
        steps.extend(middle);
        steps.push(Spawn(20, 10, 2, 8));
        let output = run(&steps, true, true);
        assert_eq!(bases(&output).last(), Some(&"consecutive_spawn_events"));
        assert_eq!(
            output["events"].as_array().unwrap().last().unwrap()["actor"]["steam_id"],
            ACCOUNT.to_string()
        );
    }
    // Two known subjects can change in the same demo without poisoning one another.
    let output = run(
        &[
            VoiceAt(4, 1, 76561197960265749),
            Spawn(10, 10, 2, 1),
            Spawn(12, 20, 2, 1),
            Spawn(13, 20, 2, 8),
            Spawn(20, 10, 2, 8),
        ],
        true,
        true,
    );
    assert_eq!(
        bases(&output),
        [
            "game_event",
            "game_event",
            "consecutive_spawn_events",
            "consecutive_spawn_events"
        ]
    );
    // An unknown appearance of the actual subject still destroys its baseline.
    let output = run(
        &[
            Spawn(10, 10, 2, 1),
            Sparse(11),
            Spawn(12, 10, 2, 8),
            Update(13, 0, 10, 11),
            Voice(14, ACCOUNT),
            Spawn(20, 10, 2, 8),
        ],
        true,
        true,
    );
    assert_eq!(bases(&output), ["game_event"; 3]);
}

#[test]
fn sync_after_regular_packet_does_not_rebase_authority() {
    use Step::*;
    assert_eq!(
        bases(&run(
            &[SyncTick(0), Spawn(10, 10, 2, 1), Spawn(20, 10, 2, 8)],
            true,
            true
        )),
        ["game_event"; 2]
    );
    assert_eq!(
        bases(&run(
            &[Spawn(10, 10, 2, 1), SyncTick(0), Spawn(20, 10, 2, 8)],
            true,
            true
        )),
        ["game_event"; 2]
    );
}

#[test]
fn first_sync_after_signon_preserves_authority_for_live_spawns() {
    let value = run_with_signon(
        &[Step::Spawn(10, 10, 2, 1), Step::Spawn(20, 10, 2, 8)],
        true,
        true,
        true,
    );
    assert_eq!(bases(&value), ["game_event", "consecutive_spawn_events"]);
}
