//! End-to-end voice output on public demos, which are not committed.
//!
//! Set `TF2_PUBLIC_VOICE_DEMOS` to a `:`-separated list of public fixture
//! demos with Steam voice, e.g. tf-demo-parser's `test_data/nousers.dem` and
//! stvtf's `tests/fixtures/ctf_turbine.dem`. Without it the test is a no-op.
//! With the `wav` feature it also checks that decoding the Ogg/Opus output in
//! `Mode::Original` reproduces the WAV output sample for sample, except for
//! warm starts, whose codec history is deliberately not in the file.
use serde_json::Value;
use std::{path::Path, process::Command};
use tf2_extract::ogg_opus;

fn extract(demo: &Path, out: &Path, wav: bool) -> Value {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tf2-extract"));
    if wav {
        c.args(["--audio", "wav"]);
    }
    let status = c.arg("--out").arg(out).arg(demo).status().unwrap();
    assert!(status.success());
    serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap()
}

#[test]
fn public_demos_round_trip_through_ogg_opus() {
    let Some(list) = std::env::var_os("TF2_PUBLIC_VOICE_DEMOS") else {
        eprintln!("TF2_PUBLIC_VOICE_DEMOS unset; skipping");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut transmissions = 0;
    for (i, demo) in std::env::split_paths(&list).enumerate() {
        let ogg_out = dir.path().join(format!("ogg-{i}"));
        let ogg = extract(&demo, &ogg_out, false);
        assert_eq!(ogg["schema_version"], 2);
        assert_eq!(ogg["audio_format"], "ogg_opus");
        assert!(ogg["mix"].is_null());
        for t in ogg["transmissions"].as_array().unwrap() {
            transmissions += 1;
            let path = t["path"].as_str().unwrap();
            assert!(path.ends_with(".opus"));
            let bytes = std::fs::read(ogg_out.join(path)).unwrap();
            let links = ogg_opus::demux(&bytes).unwrap();
            assert_eq!(links.len(), 1, "one continuous link");
            assert_eq!(links[0].pre_skip, 0);
            assert_eq!(links[0].final_granule, 2 * t["samples"].as_u64().unwrap());
        }
        #[cfg(feature = "wav")]
        {
            use tf2_extract::ogg_decode::{Mode, decode};
            let wav_out = dir.path().join(format!("wav-{i}"));
            let wav = extract(&demo, &wav_out, true);
            assert_eq!(wav["audio_format"], "wav_pcm16");
            let (ot, wt) = (
                ogg["transmissions"].as_array().unwrap(),
                wav["transmissions"].as_array().unwrap(),
            );
            assert_eq!(ot.len(), wt.len());
            for (o, w) in ot.iter().zip(wt) {
                assert_eq!(o["native"], w["native"]);
                let bytes = std::fs::read(ogg_out.join(o["path"].as_str().unwrap())).unwrap();
                let reference: Vec<i16> =
                    hound::WavReader::open(wav_out.join(w["path"].as_str().unwrap()))
                        .unwrap()
                        .samples::<i16>()
                        .map(Result::unwrap)
                        .collect();
                let resets: Vec<u64> = o["ogg"]["resets"]
                    .as_array()
                    .map(|a| a.iter().map(|v| v.as_u64().unwrap()).collect())
                    .unwrap_or_default();
                let (pcm, _) = decode(&bytes, Mode::Original, &resets).unwrap();
                assert_eq!(pcm.len(), reference.len());
                // A warm start was decoded with history the file does not carry.
                if o["ogg"]["warm_start"] != true {
                    assert!(pcm == reference, "Ogg/Opus decode differs from WAV");
                }
            }
        }
    }
    assert!(transmissions > 0, "fixtures contained no voice");
}
