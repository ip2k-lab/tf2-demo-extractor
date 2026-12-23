//! Golden check of `--audio wav` output against the declared output revision.
//!
//! Products made from the audio (such as transcripts) should be keyed on
//! `tf2_extract::WAV_OUTPUT_REVISION`, not on the binary's bytes, so a rebuilt
//! extractor with unchanged output reprocesses nothing. This test is what keeps
//! that constant honest: it extracts a synthetic demo (generated here; its
//! "voice" is pseudo-random Opus payloads, not recorded audio) and digests every
//! WAV byte plus the transmission timeline speech recognition and alignment read.
//! Decoded samples depend on the libopus version and processor, so that digest is
//! compared only on the reference decoder, which CI uses. Every machine compares
//! `STRUCTURE`, the same summary without audio hashes and mix gain.
//!
//! `CHAIN` records each revision with the digest its output had. The first entry
//! is the 0.3.0 binary's sha256.
//! Every later revision is derived from its predecessor and its digest, so the
//! digest cannot change unless the revision (and with it the product key)
//! changes too. When output changes on purpose, append an entry with the new
//! digest and the revision this test prints on the reference decoder, and set
//! `WAV_OUTPUT_REVISION` to it. Update `STRUCTURE` too if it changed.
#![cfg(feature = "wav")]
use bitbuffer::{BitWrite, BitWriteStream, LittleEndian};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};
use tf_demo_parser::demo::{data::userinfo::PlayerInfo, header::Header};
use tf2_extract::steam_voice::wrap;

/// (output revision, golden digest), oldest first. Append only.
const CHAIN: &[(&str, &str)] = &[(
    // sha256 of the 0.3.0 tf2-extract binary. On this fixture 0.4.0 writes the
    // same WAV bytes, mix and transmission timeline as 0.3.0, and the same
    // manifest apart from build fields, except for one packet class: a
    // malformed packet right after a sequence step (see `speaker_three` and
    // the assertions in `wav_output_matches_declared_output_revision`). The
    // digest is 0.4.0's output.
    "345a4b340ef95e84e487ec07199859a3d8e735eb6a3c9bedc7675a1f25b5dea8",
    "7aa4983d3ac65c8bcbac667da4d3b7c1eacf9ab04c7bf968334feb6001d63968",
)];

const STEAM_BASE: u64 = 76_561_197_960_265_728;

fn hex(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Revision that follows `previous` when output digests to `digest`.
fn next_revision(previous: &str, digest: &str) -> String {
    hex(format!("tf2-extract-wav-output\n{previous}\n{digest}\n"))
}

/// Deterministic payload bytes behind a valid Opus TOC; libopus decodes any
/// framed payload.
fn payload(seed: u32, toc: u8, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    let mut v = vec![toc];
    for _ in 1..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        v.push((x >> 24) as u8);
    }
    v
}

/// A Steam voice body: optional rate, optional silence, then an Opus PLC block.
fn body(rate: bool, silence: u16, frames: &[(u16, Vec<u8>)], reset: bool) -> Vec<u8> {
    let mut block = Vec::new();
    for (seq, data) in frames {
        block.extend((data.len() as u16).to_le_bytes());
        block.extend(seq.to_le_bytes());
        block.extend(data);
    }
    if reset {
        block.extend(u16::MAX.to_le_bytes());
    }
    let mut v = Vec::new();
    if rate {
        v.push(11);
        v.extend(24_000u16.to_le_bytes());
    }
    if silence > 0 {
        v.push(0);
        v.extend(silence.to_le_bytes());
    }
    if !block.is_empty() {
        v.push(6);
        v.extend((block.len() as u16).to_le_bytes());
        v.extend(block);
    }
    v
}

fn bits(f: impl FnOnce(&mut BitWriteStream<LittleEndian>)) -> Vec<u8> {
    let mut out = Vec::new();
    f(&mut BitWriteStream::new(&mut out, LittleEndian));
    out
}

fn packet(demo: &mut Vec<u8>, tick: u32, network: &[u8]) {
    demo.push(2);
    demo.extend_from_slice(&tick.to_le_bytes());
    demo.extend_from_slice(&[0; 84]);
    demo.extend_from_slice(&(network.len() as u32).to_le_bytes());
    demo.extend_from_slice(network);
}

fn voice(demo: &mut Vec<u8>, tick: u32, client: u8, account: u64, body: &[u8]) {
    let data = wrap(STEAM_BASE + account, body);
    let network = bits(|w| {
        w.write_int(15u8, 6).unwrap();
        w.write_int(client, 8).unwrap();
        w.write_int(0u8, 8).unwrap();
        w.write_int((data.len() * 8) as u16, 16).unwrap();
        w.write_bytes(&data).unwrap();
    });
    packet(demo, tick, &network);
}

/// A demo header, a userinfo table for `people` (user id, name, account) in
/// client slots 0.., and the Steam voice codec announcement.
fn demo_start(people: &[(u16, &str, u64)]) -> Vec<u8> {
    let header = Header {
        demo_type: "HL2DEMO".into(),
        version: 3,
        protocol: 24,
        server: "synthetic server".into(),
        nick: "synthetic recorder".into(),
        map: "cp_synthetic".into(),
        game: "tf".into(),
        duration: 30.0,
        ticks: 2000,
        frames: 1,
        signon: 0,
    };
    let mut demo = Vec::new();
    header
        .write(&mut BitWriteStream::new(&mut demo, LittleEndian))
        .unwrap();
    let people: Vec<Vec<u8>> = people
        .iter()
        .map(|(user_id, name, account)| {
            bits(|w| {
                PlayerInfo {
                    name: (*name).into(),
                    user_id: (*user_id).into(),
                    steam_id: format!("[U:1:{account}]"),
                    ..Default::default()
                }
                .write(w)
                .unwrap()
            })
        })
        .collect();
    let table = bits(|w| {
        w.write_int(1u8, 8).unwrap();
        w.write_bytes(b"userinfo\0").unwrap();
        w.write_int(people.len() as u16, 16).unwrap();
        for (slot, person) in people.iter().enumerate() {
            w.write_bytes(format!("{slot}\0").as_bytes()).unwrap();
            w.write_int(1u8, 1).unwrap();
            w.write_int(person.len() as u16, 16).unwrap();
            w.write_bytes(person).unwrap();
        }
        w.write_int(0u8, 1).unwrap();
    });
    demo.push(8);
    demo.extend_from_slice(&0u32.to_le_bytes());
    demo.extend_from_slice(&(table.len() as u32).to_le_bytes());
    demo.extend_from_slice(&table);
    let init = bits(|w| {
        w.write_int(14u8, 6).unwrap();
        w.write_bytes(b"steam\0").unwrap();
        w.write_int(5u8, 8).unwrap();
    });
    packet(&mut demo, 10, &init);
    demo
}

/// Three corroborated speakers: overlapping lines, explicit silence, a decoder
/// reset, a sequence gap, every Opus framing code, malformed packets, and a
/// long shared gap that the compact mix caps.
fn synthetic_demo() -> Vec<u8> {
    let mut demo = demo_start(&[
        (11, "synthetic one", 101),
        (12, "synthetic two", 202),
        (13, "synthetic three", 303),
    ]);
    // (TOC, payload length): short SILK-only NB, MB and WB 20 ms frames. Longer
    // payloads would add a CELT redundancy frame. The PCM can still differ between
    // libopus builds: x86-64 and ARM builds of 1.6.1 disagree on one line.
    let kinds = [(0x08u8, 4usize), (0x28, 5), (0x48, 6)];
    let frames = |seed: u32, first_seq: u16, count: u16| -> Vec<(u16, Vec<u8>)> {
        (0..count)
            .map(|i| {
                let (toc, len) = kinds[(seed as usize + i as usize) % kinds.len()];
                (
                    first_seq.wrapping_add(i),
                    payload(seed * 100 + u32::from(i), toc, len),
                )
            })
            .collect()
    };
    // Speaker one: five packets of two 20 ms frames, a silence, then a reset.
    for p in 0..5u16 {
        let rate = p == 0;
        let silence = if p == 3 { 240 } else { 0 };
        let b = body(
            rate,
            silence,
            &frames(1 + u32::from(p), 100 + 2 * p, 2),
            p == 4,
        );
        voice(&mut demo, 20 + 3 * u32::from(p), 0, 101, &b);
    }
    // Speaker two overlaps speaker one, with a two-frame sequence gap.
    for p in 0..4u16 {
        let seq = 65_530u16.wrapping_add(2 * p + if p >= 2 { 2 } else { 0 });
        let b = body(p == 0, 0, &frames(11 + u32::from(p), seq, 2), false);
        voice(&mut demo, 26 + 3 * u32::from(p), 1, 202, &b);
    }
    // Speaker three: every Opus framing code, then malformed packets.
    for (p, b) in speaker_three().iter().enumerate() {
        voice(&mut demo, 600 + 3 * p as u32, 2, 303, b);
    }
    // Speaker one again after about 18 s of shared silence.
    for p in 0..3u16 {
        let b = body(p == 0, 0, &frames(21 + u32::from(p), 7 + 2 * p, 2), false);
        voice(&mut demo, 1250 + 3 * u32::from(p), 0, 101, &b);
    }
    demo.extend_from_slice(&[7, 0xD0, 0x07, 0]);
    demo
}

/// Concatenated frame payloads behind one TOC byte (frames short enough to
/// stay SILK-only, as above).
fn framed(seed: u32, toc: u8, head: &[u8], sizes: &[usize], padding: usize) -> Vec<u8> {
    let mut v = vec![toc];
    v.extend_from_slice(head);
    for (i, &n) in sizes.iter().enumerate() {
        v.extend_from_slice(&payload(seed * 10 + i as u32, toc, n + 1)[1..]);
    }
    v.extend(std::iter::repeat_n(0u8, padding));
    v
}

/// Speaker three's wrapper bodies: SILK frames in all four framing codes
/// (40 and 60 ms frames, two-frame CBR and VBR, code-3 CBR with padding and VBR
/// with padding), malformed packets, and a valid backwards sequence step.
///
/// The malformed packets after a sequence step are the class where 0.4.0's
/// strict framing differs from 0.3.0: 0.3.0 ran the sequence check before
/// libopus rejected the packet, so it marked `sequence_order_ambiguous`
/// (backwards) or counted the gap (forwards); 0.4.0 rejects the packet first.
fn speaker_three() -> Vec<Vec<u8>> {
    // SILK NB 40 ms and SILK MB 60 ms, code 0.
    let nb40 = framed(31, 0x10, &[], &[4], 0);
    let mb60 = framed(32, 0x38, &[], &[5], 0);
    // Code 1: two equal SILK NB 20 ms frames.
    let code1 = framed(33, 0x09, &[], &[4, 4], 0);
    // Code 2: two SILK MB 20 ms frames of 3 and 5 bytes.
    let code2 = framed(34, 0x2A, &[3], &[3, 5], 0);
    // Code 3 CBR, two SILK WB 20 ms frames, 3 bytes of padding.
    let code3_cbr = framed(35, 0x4B, &[0x40 | 2, 3], &[4, 4], 3);
    // Code 3 VBR, three SILK NB 20 ms frames of 3, 4 and 5 bytes, padding 2.
    let code3_vbr = framed(36, 0x0B, &[0x80 | 0x40 | 3, 2, 3, 4], &[3, 4, 5], 2);
    // Malformed: code 1 with an odd length, code 2 whose first frame overruns,
    // code 3 with no frames, and code 3 over 120 ms (3 x 60 ms).
    let odd = vec![0x09u8, 1];
    let overrun = vec![0x0Au8, 200, 1, 2];
    let empty3 = vec![0x0Bu8, 0];
    let long3 = framed(37, 0x1B, &[3], &[2, 2, 2], 0);
    let seqd = |frames: &[(u16, &Vec<u8>)]| -> Vec<(u16, Vec<u8>)> {
        frames.iter().map(|(s, d)| (*s, (*d).clone())).collect()
    };
    vec![
        body(true, 0, &seqd(&[(500, &nb40), (501, &mb60)]), false),
        body(false, 0, &seqd(&[(502, &code1), (503, &code2)]), false),
        body(
            false,
            0,
            &seqd(&[(504, &code3_cbr), (505, &code3_vbr)]),
            false,
        ),
        // Malformed after a backwards step, then valid audio. It comes before
        // any valid backwards step: the stream's ambiguity marker is sticky.
        body(false, 0, &seqd(&[(60_000, &odd), (506, &nb40)]), false),
        body(false, 0, &seqd(&[(507, &code1)]), false),
        // Malformed after a forward gap of nine, then valid audio.
        body(false, 0, &seqd(&[(517, &overrun), (518, &code2)]), false),
        // Malformed packets that no decoder accepts, each after a step.
        body(false, 0, &seqd(&[(300, &empty3), (519, &code3_cbr)]), false),
        body(false, 0, &seqd(&[(530, &long3), (520, &code3_vbr)]), false),
        // A valid packet that steps backwards, then one in order.
        body(false, 0, &seqd(&[(400, &code1), (401, &code2)]), false),
    ]
}

/// Digest of every WAV byte and every manifest field that
/// downstream tools read. Fields that describe the
/// build, not the output (`schema_version`, `extractor_version`, `audio_format`,
/// `dependencies`, `timing`, `source.original_path`), are left out.
fn output_digest(out: &Path) -> (String, Value) {
    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["audio_format"], "wav_pcm16");
    let file = |p: &Value| hex(fs::read(out.join(p.as_str().unwrap())).unwrap());
    let transmissions: Vec<Value> = manifest["transmissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            json!([
                t["id"],
                t["path"],
                t["start_ms"],
                t["end_ms"],
                t["samples"],
                t["sample_rate"],
                file(&t["path"]),
                t["steam_id"],
                t["handle"],
                t["identity_status"],
                t["timing_discontinuity_before"],
                t["timing_discontinuity_causes"]
            ])
        })
        .collect();
    let mix = &manifest["mix"];
    let summary = json!({
        "transmissions": transmissions,
        "mix": [mix["path"], file(&mix["path"]), mix["windows"], mix["gain"]],
        "status": manifest["status"],
        "counts": manifest["counts"],
        "unsupported": manifest["unsupported"],
        "round_intervals": manifest["round_intervals"],
        "speakers": manifest["speakers"],
        "source": [manifest["source"]["map"], manifest["source"]["sha256"]],
    });
    (hex(serde_json::to_vec(&summary).unwrap()), summary)
}

/// Hybrid and CELT frames, and SILK frames long enough to carry a CELT
/// redundancy frame. libopus decodes these with float code, so the PCM depends
/// on the library version and CPU; [`HYBRID_CELT`] is checked only on one
/// decoder (bookworm libopus 1.3.1, x86_64: the Dockerfile's
/// `cargo test --features wav`).
fn hybrid_celt_demo() -> Vec<u8> {
    let mut demo = demo_start(&[(11, "synthetic one", 101), (12, "synthetic two", 202)]);
    // (TOC, frame sizes, code-3 header): hybrid SWB/FB 10 and 20 ms, CELT NB,
    // WB, SWB and FB 2.5 to 20 ms, SILK WB 20 ms with redundancy.
    let kinds: [(u8, &[usize], &[u8]); 9] = [
        (0x60, &[40], &[]),
        (0x78, &[60], &[]),
        (0x81, &[30, 30], &[]),
        (0x93, &[20, 20, 20, 20], &[4]),
        (0xA8, &[50], &[]),
        (0xBB, &[10, 12, 14, 16], &[0x80 | 4, 10, 12, 14]),
        (0xE0, &[70], &[]),
        (0xF9, &[80, 80], &[]),
        (0x48, &[90], &[]),
    ];
    for speaker in 0..2u8 {
        for p in 0..6u16 {
            let frames: Vec<(u16, Vec<u8>)> = (0..3u16)
                .map(|i| {
                    let n = usize::from(speaker) * 5 + usize::from(p) * 3 + usize::from(i);
                    let (toc, sizes, head) = kinds[n % kinds.len()];
                    (10 * p + i, framed(n as u32 + 40, toc, head, sizes, 0))
                })
                .collect();
            let b = body(p == 0, if p == 2 { 480 } else { 0 }, &frames, p == 3);
            let account = 101 * (u64::from(speaker) + 1);
            voice(
                &mut demo,
                20 + 7 * u32::from(p) + 2 * u32::from(speaker),
                speaker,
                account,
                &b,
            );
        }
    }
    demo.extend_from_slice(&[7, 0xD0, 0x07, 0]);
    demo
}

/// (output revision, digest of [`hybrid_celt_demo`]'s output on bookworm libopus
/// 1.3.1, x86_64). Every revision in `CHAIN` needs an entry; compute it with the
/// extractor Dockerfile's build stage.
const HYBRID_CELT: &[(&str, &str)] = &[(
    "345a4b340ef95e84e487ec07199859a3d8e735eb6a3c9bedc7675a1f25b5dea8",
    "26868e4ce3fbe269e6aad08f502ea5ee45fcb68b55a22492110fd0fea6d0a34a",
)];
const REFERENCE_LIBOPUS: &str = "libopus 1.3.1";

/// Extracts `demo` with `--audio wav` and digests the output.
fn extract(demo: Vec<u8>) -> (String, Value) {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("synthetic.dem");
    fs::write(&input, demo).unwrap();
    let out = dir.path().join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_tf2-extract"))
        .args(["--audio", "wav", "--out"])
        .arg(&out)
        .arg(&input)
        .status()
        .unwrap();
    assert!(status.success());
    output_digest(&out)
}

/// The decoder whose exact samples the digests in this file record.
fn is_reference_decoder() -> bool {
    let reference = opus::version() == REFERENCE_LIBOPUS && cfg!(target_arch = "x86_64");
    assert!(
        reference || std::env::var_os("REQUIRE_REFERENCE_DECODER").is_none(),
        "REQUIRE_REFERENCE_DECODER is set, but this is {} on {}",
        opus::version(),
        std::env::consts::ARCH
    );
    reference
}

/// Digest of the summary of [`synthetic_demo`] without the values
/// that depend on decoded samples: audio hashes and the mix gain.
const STRUCTURE: &str = "ca76434ab0fcb42867b9c328a4995802539b7e6bbe52526463a259238cb1de60";

fn structure_digest(summary: &Value) -> String {
    let mut summary = summary.clone();
    for line in summary["transmissions"].as_array_mut().unwrap() {
        line[6] = Value::Null;
    }
    summary["mix"][1] = Value::Null;
    summary["mix"][3] = Value::Null;
    hex(serde_json::to_vec(&summary).unwrap())
}

#[test]
fn wav_output_matches_declared_output_revision() {
    assert_eq!(
        CHAIN[0],
        (
            "345a4b340ef95e84e487ec07199859a3d8e735eb6a3c9bedc7675a1f25b5dea8",
            "7aa4983d3ac65c8bcbac667da4d3b7c1eacf9ab04c7bf968334feb6001d63968"
        ),
        "the first entry is fixed: existing products are keyed on the revision, \
         and the digest is 0.4.0's output, checked against 0.3.0 (libopus 1.3.1)"
    );
    for pair in CHAIN.windows(2) {
        assert_eq!(
            pair[1].0,
            next_revision(pair[0].0, pair[1].1),
            "CHAIN entry is not derived"
        );
    }
    let (revision, golden) = *CHAIN.last().unwrap();
    assert_eq!(
        tf2_extract::WAV_OUTPUT_REVISION,
        revision,
        "the constant must be CHAIN's last revision"
    );

    let (digest, summary) = extract(synthetic_demo());
    let lines = summary["transmissions"].as_array().unwrap();
    assert!(
        lines.len() >= 8,
        "the synthetic demo must yield several lines, got {}",
        lines.len()
    );
    // The one known difference from 0.3.0 under this revision (see CHAIN): a
    // malformed packet after a backwards sequence step is rejected before the
    // sequence check, so the lines after it are not marked
    // `sequence_order_ambiguous`, and a malformed packet after a forward gap
    // does not count the gap. 0.3.0 wrote 2 and 11 here.
    assert_eq!(summary["counts"]["ambiguous_sequence_transitions"], 1);
    assert_eq!(summary["counts"]["missing_sequence_frames"], 2);
    assert_eq!(lines[4][10], "missing_sequence_unknown_duration");
    // Decoded samples can differ between libopus versions and CPUs, so only the
    // reference decoder must match byte for byte. Everything else must match
    // everywhere.
    assert_eq!(
        structure_digest(&summary),
        STRUCTURE,
        "WAV timeline or manifest changed under output revision {revision} ({}).\n\
         If the change is intended, update STRUCTURE, then CHAIN as the module docs say.\n\
         Summary: {summary}",
        opus::version(),
    );
    if is_reference_decoder() {
        assert_eq!(
            digest,
            golden,
            "WAV output changed under output revision {revision} ({}).\n\
             If the change is intended, append (\"{}\", \"{digest}\") to CHAIN and set \
             WAV_OUTPUT_REVISION to that revision: anything keyed on it is then reprocessed.\n\
             Summary: {summary}",
            opus::version(),
            next_revision(revision, &digest),
        );
    } else {
        eprintln!(
            "audio bytes not compared: {} on {} is not the reference decoder",
            opus::version(),
            std::env::consts::ARCH
        );
    }
}

#[test]
fn hybrid_and_celt_output_matches_on_the_reference_decoder() {
    let revision = tf2_extract::WAV_OUTPUT_REVISION;
    let golden = HYBRID_CELT
        .iter()
        .find(|(r, _)| *r == revision)
        .unwrap_or_else(|| panic!("HYBRID_CELT has no entry for output revision {revision}"))
        .1;
    if !is_reference_decoder() {
        eprintln!(
            "skipped: {} on {} is not the reference decoder",
            opus::version(),
            std::env::consts::ARCH
        );
        return;
    }
    let (digest, summary) = extract(hybrid_celt_demo());
    assert_eq!(
        digest, golden,
        "hybrid/CELT output changed under output revision {revision}.\nSummary: {summary}"
    );
}

#[test]
fn cli_reports_the_declared_output_revision() {
    let out = Command::new(env!("CARGO_BIN_EXE_tf2-extract"))
        .arg("--output-revision")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("{}\n", tf2_extract::WAV_OUTPUT_REVISION)
    );
}

/// Writes both fixtures into the directory `$WAV_GOLDEN_DEMOS`, to compare
/// another build's `--audio wav` output with this one (as was done against
/// 0.3.0): `WAV_GOLDEN_DEMOS=/dir cargo test --features wav --test
/// wav_output_golden -- --ignored`.
#[test]
#[ignore = "writes the fixtures for a manual cross-build comparison"]
fn write_synthetic_demos() {
    let dir = Path::new(&std::env::var_os("WAV_GOLDEN_DEMOS").expect("set WAV_GOLDEN_DEMOS"))
        .to_path_buf();
    fs::write(dir.join("synthetic.dem"), synthetic_demo()).unwrap();
    fs::write(dir.join("hybrid_celt.dem"), hybrid_celt_demo()).unwrap();
}
