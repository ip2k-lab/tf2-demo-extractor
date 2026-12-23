//! Complete synthetic demo exercises normal CLI recovery; no archive inputs.
use bitbuffer::{BitWriteStream, LittleEndian};
use serde_json::Value;
use std::{fs, process::Command};
use tf_demo_parser::demo::header::Header;

fn demo(capture: bool, missing_nul: bool) -> Vec<u8> {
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
    out.write_int(2u8, 8).unwrap();
    out.write(&100u32).unwrap();
    out.write_bytes(&[0; 84]).unwrap();
    out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
        out.write_int(30u8, 6)?;
        out.write_int(2u16, 9)?;
        out.reserve_length::<bitbuffer::BitError, _>(20, |out| {
            out.write_int(0u16, 9)?;
            out.write_string(
                if capture {
                    "teamplay_point_captured"
                } else {
                    "player_spawn"
                },
                None,
            )?;
            out.write_int(if missing_nul { 1u8 } else { 3u8 }, 3)?; // String without terminator or wrong Byte type
            out.write_string(if capture { "cappers" } else { "userid" }, None)?;
            out.write_int(0u8, 3)?;
            out.write_int(1u16, 9)?;
            out.write_string("teamplay_round_start", None)?;
            out.write_int(0u8, 3)?;
            Ok(())
        })?;
        Ok(())
    })
    .unwrap();
    out.write_int(2u8, 8).unwrap();
    out.write(&101u32).unwrap();
    out.write_bytes(&[0; 84]).unwrap();
    out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
        for (id, value) in [(0u16, Some(1u8)), (1u16, None)] {
            out.write_int(25u8, 6)?;
            out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                out.write_int(id, 9)?;
                if let Some(value) = value {
                    out.write_int(value, 8)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    })
    .unwrap();
    out.write_int(7u8, 8).unwrap();
    out.write_int(0u32, 24).unwrap();
    bytes
}
#[test]
fn malformed_capture_is_private_and_later_event_survives() {
    for (condition, missing_nul) in [(false, false), (true, false), (false, true), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("sample.dem");
        let output = dir.path().join("gameplay.json");
        fs::write(&input, demo(true, missing_nul)).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"));
        cmd.arg(&input)
            .args(["--parser-revision", &"a".repeat(64), "--output"])
            .arg(&output);
        if condition {
            cmd.arg("--include-condition-rises");
        }
        let run = cmd.output().unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        let side: Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
        let events = side["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["kind"], "teamplay_point_captured");
        assert_eq!(events[0]["capture_participant_status"], "unknown");
        assert_eq!(
            events[0]["capture_participant_reason"],
            "capture_wire_malformed"
        );
        assert_eq!(events[0]["source_ordinal"], 1);
        assert_eq!(events[1]["kind"], "teamplay_round_start");
        assert_eq!(events[1]["source_ordinal"], 2);
    }
}
#[test]
fn malformed_unrelated_event_is_not_recovered() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("sample.dem");
    let output = dir.path().join("gameplay.json");
    fs::write(&input, demo(false, false)).unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_tf2-gameplay"))
        .arg(&input)
        .args(["--parser-revision", &"a".repeat(64), "--output"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(!run.status.success());
    assert!(!output.exists());
}
