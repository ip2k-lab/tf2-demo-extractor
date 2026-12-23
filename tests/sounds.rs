//! svc_Sounds sidecar checks. The CLI fixture is synthetic; the corpus test
//! is ignored by default and runs over the public tf-demo-parser and stvtf
//! demos when `TF2_PUBLIC_DEMO_DIR` names a directory holding them (they are
//! not committed: they contain recorded player names).
use bitbuffer::{BitWrite, BitWriteStream, LittleEndian};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap, ffi::OsStr, fs, os::unix::ffi::OsStrExt, os::unix::fs::PermissionsExt,
    path::Path, process::Command,
};
use tf_demo_parser::demo::header::Header;
use tf2_extract::sound_scan;

/// (sha256, svc_Sounds messages, sounds) for every public fixture demo.
const PUBLIC: &[(&str, u64, u64)] = &[
    (
        "e8486ed96d188f625301b4faab5d59ea06a925b62ba2c2612d5866d25659d210",
        0,
        0,
    ), // stvtf/assets/tables_11138802.dem
    (
        "5162624d89c653c8553e39602adb63dd670575f35dc0a67a61a0184586ad0f04",
        2229,
        2956,
    ), // stvtf/tests/fixtures/ctf_ballin_sky.dem
    (
        "4bd29ab301cdd08a289751b2b5bb11a7ba3ea9fe0b907a3f696cb5fb58a2c7bd",
        6572,
        9068,
    ), // stvtf/tests/fixtures/ctf_turbine.dem
    (
        "e300a5f097f76d66114ac0384c1a1093419f2d96c2c5aeacb276dd7bed88c8a9",
        3057,
        5760,
    ), // stvtf/tests/fixtures/mvm_crossing.dem
    (
        "1f88c2f785307c66168b46aef212b8aafe34e2dccdc4eed47be9dec7b3d19abd",
        950,
        1116,
    ), // stvtf/tests/fixtures/pass_stadium.dem
    (
        "8252e3da743ac1309f255a9762e103f71abd4d0e39f575fab4896a234ce8f6a3",
        691,
        800,
    ), // stvtf/tests/fixtures/pd_watergate.dem
    (
        "efd498e98f32d9237ab08f0560092312c1c8f92789d8c58b24c0d5f971b5a7b3",
        4177,
        5464,
    ), // stvtf/tests/fixtures/pl_upward.dem
    (
        "c5ff14b515ae1b176f5f7bfba411d7af3c2dacfa13b20261a124626b0569cbcb",
        672,
        921,
    ), // stvtf/tests/fixtures/pov_koth_viaduct.dem
    (
        "3e6151e06062dd5631f6211010f51044102609e77bb5012b458203df4ca50cff",
        615,
        728,
    ), // stvtf/tests/fixtures/rd_asteroid.dem
    (
        "12ff565b0830505dd63a1a52f34df4ec1b0319ae79ec06d64cfe5f787b3de24d",
        525,
        624,
    ), // stvtf/tests/fixtures/sd_doomsday.dem
    (
        "e05e44cd241a1e4d0ddd8fd08da52358e724d968a239ba23a92bacdb62509332",
        0,
        0,
    ), // stvtf/tests/fixtures/tables_11138802.dem
    (
        "ef852fd49b7d75549843333fe6f7caf9a44a7ee148ae61bcf1aeec096edb56ce",
        307,
        363,
    ), // stvtf/tests/fixtures/tc_hydro.dem
    (
        "6217d1571cbf92280cca798a1d0edd62ddc557d10b0c1806a34e9f51c6c3034d",
        23686,
        32492,
    ), // tf-demo-parser/test_data/comp.dem
    (
        "d5269cc24cd6a125f6fc4700d54b309c197231015727de46724604afeaf72f3f",
        21339,
        27807,
    ), // tf-demo-parser/test_data/decal.dem
    (
        "67846f630a6c010ef76e1249fb1636714696ea42725a7f8a5689f26375680eed",
        16364,
        19853,
    ), // tf-demo-parser/test_data/emptysaytext.dem
    (
        "064e35d8f63b6ad2cc1ec1e1b0aeb9dd273ff303e8d79e2a078d10319d6b9d60",
        23947,
        29128,
    ), // tf-demo-parser/test_data/gully.dem
    (
        "22f615852b38ba982c4e70de50050ea2f300398f6e9896542ecd60e1a40d1d48",
        15142,
        18819,
    ), // tf-demo-parser/test_data/malformed_cvar.dem
    (
        "0436736fc5108751722385079d434f0dc41e922b2625a1bf37ac4b8af339234d",
        24621,
        30301,
    ), // tf-demo-parser/test_data/nousers.dem
    (
        "54437d5f7429cf54adc2c39794b1b0542b7356e5434edfd554a32216eaacc025",
        21261,
        32516,
    ), // tf-demo-parser/test_data/protocol23.dem
    (
        "6583109bdd2da22ceb8d1787507779b2089b60fc6be5e3b0c0af91c9aa9324f7",
        18188,
        25252,
    ), // tf-demo-parser/test_data/saytext2.dem
    (
        "de0d68eda2d56ffcb7889a3f652a9d024b5537ab04002a7e50ef5d9816a217c6",
        70,
        70,
    ), // tf-demo-parser/test_data/short-2024.dem
    (
        "3c5dead841d3af10b3fb13c850fb2af0ae1d1f1efcae37c2fba12688b2d00ce1",
        42,
        42,
    ), // tf-demo-parser/test_data/small.dem
    (
        "c0f194b79b338dbf04f409a58a393e57f7dcac4582a9e915efab17a0d63854f3",
        16139,
        22158,
    ), // tf-demo-parser/test_data/unicode-saytext.dem
];

/// Ignored by default so a missing corpus shows as skipped, never as a pass:
/// `TF2_PUBLIC_DEMO_DIR=<dir> cargo test --test sounds -- --ignored`.
#[test]
#[ignore = "needs TF2_PUBLIC_DEMO_DIR (public demos are not committed)"]
fn public_fixtures_decode_every_sound_message_exactly() {
    let root = std::env::var_os("TF2_PUBLIC_DEMO_DIR")
        .expect("TF2_PUBLIC_DEMO_DIR must name the public demo directory");
    let expected: BTreeMap<_, _> = PUBLIC.iter().map(|(h, m, s)| (*h, (*m, *s))).collect();
    let mut seen = BTreeMap::new();
    for entry in walkdir::WalkDir::new(root) {
        let entry = entry.unwrap();
        if entry.path().extension().is_none_or(|e| e != "dem") {
            continue;
        }
        let bytes = fs::read(entry.path()).unwrap();
        let hash = format!("{:x}", Sha256::digest(&bytes));
        let (mut failures, mut unnamed) = (0u64, 0u64);
        let (summary, _) = sound_scan::scan(&bytes, true, |tables, m| {
            match &m.sounds {
                Ok(sounds) => {
                    unnamed += sounds
                        .iter()
                        .filter(|s| !s.is_sentence && tables.sound_name(s).is_none())
                        .count() as u64
                }
                Err(_) => failures += 1,
            }
            Ok(())
        })
        .unwrap();
        assert_eq!((failures, unnamed), (0, 0), "{}", entry.path().display());
        seen.insert(hash, (summary.sound_messages, summary.sounds));
    }
    for (hash, counts) in &expected {
        assert_eq!(seen.get(*hash), Some(counts), "public fixture {hash}");
    }
    let total = expected
        .values()
        .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    assert_eq!(total, (200_594, 266_238));
}

fn write_bits(build: impl FnOnce(&mut BitWriteStream<LittleEndian>)) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    let bits = {
        let mut w = BitWriteStream::new(&mut bytes, LittleEndian);
        build(&mut w);
        w.bit_len()
    };
    (bytes, bits)
}

/// One sound: entity, precache index, x origin step; other fields inherit.
fn sound(w: &mut BitWriteStream<LittleEndian>, entity: u32, index: u32, x: i32) {
    w.write_bool(true).unwrap();
    w.write_bool(false).unwrap();
    w.write_int(entity, 11).unwrap();
    w.write_bool(true).unwrap();
    w.write_int(index, 14).unwrap();
    w.write_int(0u8, 2).unwrap(); // flags and channel unchanged
    w.write_int(0u8, 2).unwrap(); // not ambient, not a sentence
    w.write_bool(true).unwrap(); // same sequence
    w.write_int(0u8, 5).unwrap(); // volume, level, pitch, dsp, delay unchanged
    w.write_bool(true).unwrap();
    w.write_int(x as u32 & 0xfff, 12).unwrap();
    w.write_int(0u8, 3).unwrap(); // y, z, speaker unchanged
}

fn synthetic_demo(declared_second_count: u8) -> Vec<u8> {
    synthetic_demo_for(24, Some(declared_second_count))
}

/// A synthetic demo at `protocol`; `None` leaves out the network packet, so
/// the demo holds no svc_Sounds message at all.
fn synthetic_demo_for(protocol: u32, declared_second_count: Option<u8>) -> Vec<u8> {
    let header = Header {
        demo_type: "HL2DEMO".into(),
        version: 3,
        protocol,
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
    let (tables, _) = write_bits(|w| {
        w.write_int(2u8, 8).unwrap();
        for (name, entries) in [
            (
                "soundprecache",
                &[
                    "synthetic/zero.wav",
                    "synthetic/one.wav",
                    ")synthetic/two.wav",
                ][..],
            ),
            (
                "downloadables",
                &["maps/cp_synthetic.bsp", "sound/custom/synthetic.wav"][..],
            ),
        ] {
            w.write_bytes(name.as_bytes()).unwrap();
            w.write_bytes(b"\0").unwrap();
            w.write_int(entries.len() as u16, 16).unwrap();
            for entry in entries {
                w.write_bytes(entry.as_bytes()).unwrap();
                w.write_bytes(b"\0").unwrap();
                w.write_bool(false).unwrap();
            }
            w.write_bool(false).unwrap();
        }
    });
    demo.push(8);
    demo.extend_from_slice(&0u32.to_le_bytes());
    demo.extend_from_slice(&(tables.len() as u32).to_le_bytes());
    demo.extend_from_slice(&tables);
    let Some(declared_second_count) = declared_second_count else {
        demo.extend_from_slice(&[7, 100, 0, 0]);
        return demo;
    };
    let (one, one_bits) = write_bits(|w| sound(w, 7, 1, -3));
    let (two, two_bits) = write_bits(|w| {
        sound(w, 8, 2, 4);
        sound(w, 9, 1, 5);
    });
    let (network, _) = write_bits(|w| {
        w.write_int(17u8, 6).unwrap();
        w.write_bool(true).unwrap();
        w.write_int(one_bits as u8, 8).unwrap();
        w.write_bits(
            &bitbuffer::BitReadStream::new(bitbuffer::BitReadBuffer::new(&one, LittleEndian))
                .read_bits(one_bits)
                .unwrap(),
        )
        .unwrap();
        w.write_int(17u8, 6).unwrap();
        w.write_bool(false).unwrap();
        w.write_int(declared_second_count, 8).unwrap();
        w.write_int(two_bits as u16, 16).unwrap();
        w.write_bits(
            &bitbuffer::BitReadStream::new(bitbuffer::BitReadBuffer::new(&two, LittleEndian))
                .read_bits(two_bits)
                .unwrap(),
        )
        .unwrap();
    });
    demo.push(2);
    demo.extend_from_slice(&100u32.to_le_bytes());
    demo.extend_from_slice(&[0; 84]);
    demo.extend_from_slice(&(network.len() as u32).to_le_bytes());
    demo.extend_from_slice(&network);
    demo.extend_from_slice(&[7, 100, 0, 0]);
    demo
}

fn extract(input: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tf2-sounds"))
        .arg("extract")
        .arg(input)
        .arg("--output")
        .arg(output)
        .arg("--parser-revision")
        .arg("b".repeat(64))
        .output()
        .unwrap()
}

#[test]
fn extract_writes_private_ordered_sidecar_and_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("synthetic.dem");
    fs::write(&input, synthetic_demo(2)).unwrap();
    let output = dir.path().join("sounds.jsonl");
    let run = extract(&input, &output);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let rows: Vec<Value> = fs::read_to_string(&output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0]["format"], "tf2-private-sounds-v1");
    assert_eq!(rows[0]["source"]["protocol"], 24);
    let sounds: Vec<_> = rows[1..4]
        .iter()
        .map(|r| {
            (
                r["source_ordinal"].as_u64().unwrap(),
                r["coordinate"]["packet_index"].as_u64().unwrap(),
                r["coordinate"]["message_index"].as_u64().unwrap(),
                r["message_sound_index"].as_u64().unwrap(),
                r["entity_index"].as_u64().unwrap(),
                r["sound_name"].as_str().unwrap().to_string(),
                r["origin"][0].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        sounds,
        [
            (1, 2, 1, 1, 7, "synthetic/one.wav".into(), -24),
            (2, 2, 2, 1, 8, ")synthetic/two.wav".into(), 32),
            (3, 2, 2, 2, 9, "synthetic/one.wav".into(), 40),
        ]
    );
    assert_eq!(rows[1]["reliable"], true);
    assert_eq!(rows[2]["reliable"], false);
    assert_eq!(rows[4]["record"], "summary");
    assert_eq!(rows[4]["complete"], true);
    assert_eq!(rows[4]["sound_messages"], 2);
    assert_eq!(rows[4]["sounds"], 3);
    assert_eq!(rows[4]["unresolved_names"], 0);
    assert_eq!(
        rows[4]["downloadables"],
        serde_json::json!(["maps/cp_synthetic.bsp", "sound/custom/synthetic.wav"])
    );
    // Never replaces an existing output.
    let before = fs::read(&output).unwrap();
    assert!(!extract(&input, &output).status.success());
    assert_eq!(fs::read(&output).unwrap(), before);
    // A count that does not consume the payload exactly is fatal and leaves
    // no output or stage behind.
    for count in [1, 3] {
        fs::write(&input, synthetic_demo(count)).unwrap();
        let output = dir.path().join(format!("bad-{count}.jsonl"));
        let run = extract(&input, &output);
        assert!(!run.status.success());
        assert!(String::from_utf8_lossy(&run.stderr).contains("sound message 2/2"));
        assert!(!output.exists());
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn extract_rejects_unsupported_protocol_without_sound_messages() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("p14.dem");
    fs::write(&input, synthetic_demo_for(14, None)).unwrap();
    let output = dir.path().join("p14.jsonl");
    let run = extract(&input, &output);
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("unsupported network protocol 14"));
    assert!(!output.exists());
    // The same demo at a supported protocol is a complete, empty sidecar.
    fs::write(&input, synthetic_demo_for(24, None)).unwrap();
    let run = extract(&input, &output);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn census_counts_every_listed_demo_and_writes_only_aggregates() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.dem");
    fs::write(&good, synthetic_demo(2)).unwrap();
    let p14 = dir.path().join("p14.dem");
    fs::write(&p14, synthetic_demo_for(14, None)).unwrap();
    // A missing path, and a non-UTF-8 path (named only in the list: the
    // file system may refuse to create it) must both count as failures.
    let mut list = Vec::new();
    for path in [
        good.as_os_str(),
        dir.path().join("missing.dem").as_os_str(),
        dir.path()
            .join(OsStr::from_bytes(b"bad-\xff\xfe.dem"))
            .as_os_str(),
        p14.as_os_str(),
    ] {
        list.extend_from_slice(path.as_bytes());
        list.extend_from_slice(b"\r\n");
    }
    list.extend_from_slice(b"\n  \n");
    let list_path = dir.path().join("list.txt");
    fs::write(&list_path, list).unwrap();
    let out = dir.path().join("census");
    let run = Command::new(env!("CARGO_BIN_EXE_tf2-sounds"))
        .arg("census")
        .arg("--list")
        .arg(&list_path)
        .arg("--output-dir")
        .arg(&out)
        .arg("--threads")
        .arg("2")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let mut files: Vec<_> = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(
        files,
        ["census.json", "downloadables.jsonl", "sound-names.jsonl"]
    );
    for file in &files {
        let mode = fs::metadata(out.join(file)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{file}");
    }
    let census: Value =
        serde_json::from_slice(&fs::read(out.join("census.json")).unwrap()).unwrap();
    assert_eq!(census["demos_listed"], 4);
    assert_eq!(census["demos_scanned"], 1);
    assert_eq!(census["demos_failed"], 3);
    assert_eq!(census["sound_messages"], 2);
    assert_eq!(census["sounds"], 3);
    assert_eq!(census["sounds_with_special_dsp"], 0);
    let keys: Vec<_> = census.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "demo_failure_causes",
            "demos_failed",
            "demos_listed",
            "demos_scanned",
            "demos_truncated",
            "demos_with_message_failures",
            "format",
            "names_by_stock_class",
            "sentences",
            "sound_messages",
            "sound_messages_exact",
            "sound_messages_failed",
            "sounds",
            "sounds_with_delay",
            "sounds_with_speaker",
            "sounds_with_special_dsp",
            "stock_manifest",
            "stock_manifest_entries",
            "stock_manifest_sha256",
            "threads",
            "unique_downloadables",
            "unique_sound_names",
            "unresolved_sound_indexes",
        ]
    );
    // Failure causes are aggregate messages, never paths.
    let causes = census["demo_failure_causes"].as_object().unwrap();
    assert_eq!(causes.values().map(|v| v.as_u64().unwrap()).sum::<u64>(), 3);
    assert!(causes.keys().all(|k| !k.contains(".dem")));
    let names: Vec<Value> = fs::read_to_string(out.join("sound-names.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        names,
        [
            serde_json::json!({"name": "synthetic/one.wav", "count": 2, "demos": 1, "stock": "unknown"}),
            serde_json::json!({"name": ")synthetic/two.wav", "count": 1, "demos": 1, "stock": "unknown"}),
        ]
    );
}
