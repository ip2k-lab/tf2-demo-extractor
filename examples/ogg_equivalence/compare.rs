//! The comparison itself; needs the `wav` feature (libopus).
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, path::Path};
use tf2_extract::ogg_decode;

fn manifests(root: &Path) -> Result<BTreeMap<String, (std::path::PathBuf, Value)>> {
    let mut out = BTreeMap::new();
    for e in walkdir::WalkDir::new(root) {
        let e = e?;
        if e.file_name() == "manifest.json" {
            let v: Value = serde_json::from_slice(&fs::read(e.path())?)?;
            let sha = v["source"]["sha256"].as_str().context("sha")?.to_string();
            out.insert(sha, (e.path().parent().unwrap().to_owned(), v));
        }
    }
    Ok(out)
}
fn wav(path: &Path) -> Result<Vec<i16>> {
    let mut r = hound::WavReader::open(path)?;
    if r.spec().sample_rate != 24_000 || r.spec().channels != 1 {
        bail!("unexpected WAV format");
    }
    Ok(r.samples::<i16>().collect::<Result<_, _>>()?)
}

#[derive(Default)]
struct Tally {
    identical: u64,
    packets_exact: u64,
    transmissions_packets_exact: u64,
    packets_diff: BTreeMap<&'static str, u64>,
    samples_diff: BTreeMap<&'static str, u64>,
    /// (reference energy, error energy) over differing packets.
    energy: BTreeMap<&'static str, (f64, f64)>,
    max_abs_error: BTreeMap<&'static str, i32>,
    silence_samples: u64,
    silence_nonzero: u64,
    /// Latest packet index (from the start of its transmission) that differed
    /// under a cold-decoded warm start: how long the transient lasts.
    warm_start_last_differing_packet: usize,
}
impl Tally {
    fn json(&self) -> Value {
        json!({
            "transmissions_identical": self.identical,
            "transmissions_all_packets_exact_at_timeline_position": self.transmissions_packets_exact,
            "packets_exact": self.packets_exact,
            "packets_differing_by_cause": self.packets_diff,
            "samples_differing_by_cause": self.samples_diff,
            "differing_packets_snr_db_by_cause": self.energy.iter().map(|(k, (r, e))| (*k, (10.0 * (r / e).log10() * 10.0).round() / 10.0)).collect::<BTreeMap<_, _>>(),
            "max_abs_sample_error_by_cause": self.max_abs_error,
            "silence_samples": self.silence_samples,
            "silence_samples_nonzero": self.silence_nonzero,
            "warm_start_last_differing_packet_index": self.warm_start_last_differing_packet,
        })
    }
}

pub fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        bail!("usage: ogg_equivalence OGG_ROOT WAV_ROOT");
    }
    let ogg = manifests(Path::new(&args[0]))?;
    let wavs = manifests(Path::new(&args[1]))?;
    let mut totals: BTreeMap<&str, u64> = BTreeMap::new();
    let mut add = |k: &'static str, n: u64| *totals.entry(k).or_default() += n;
    let mut max_offset = 0;
    let mut modes = [
        (ogg_decode::Mode::Player, Tally::default()),
        (ogg_decode::Mode::Original, Tally::default()),
    ];
    for (sha, (odir, om)) in &ogg {
        let Some((wdir, wm)) = wavs.get(sha) else {
            bail!("WAV output missing for a demo");
        };
        add("demos", 1);
        if om["audio_format"] != "ogg_opus" || wm["audio_format"] != "wav_pcm16" {
            bail!("expected OGG_ROOT then WAV_ROOT");
        }
        let (ot, wt) = (
            om["transmissions"].as_array().unwrap(),
            wm["transmissions"].as_array().unwrap(),
        );
        let strip = |v: &Value| {
            let mut v = v.clone();
            let o = v.as_object_mut().unwrap();
            o.remove("path");
            o.remove("ogg");
            v
        };
        if ot.len() != wt.len() || ot.iter().zip(wt).any(|(a, b)| strip(a) != strip(b)) {
            add("structure_mismatch_demos", 1);
            continue;
        }
        for (o, w) in ot.iter().zip(wt) {
            add("transmissions", 1);
            let bytes = fs::read(odir.join(o["path"].as_str().unwrap()))?;
            add("ogg_bytes", bytes.len() as u64);
            let wpath = wdir.join(w["path"].as_str().unwrap());
            add("wav_bytes", fs::metadata(&wpath)?.len());
            let reference = wav(&wpath)?;
            let r = &o["ogg"];
            let warm = r["warm_start"].as_bool().unwrap_or(false);
            let resets: Vec<u64> = r["resets"]
                .as_array()
                .map(|a| a.iter().map(|v| v.as_u64().unwrap()).collect())
                .unwrap_or_default();
            add("transmissions_warm_start", warm as u64);
            add("sender_resets", resets.len() as u64);
            add(
                "silence_samples_written",
                r["silence_samples"].as_u64().unwrap(),
            );
            add(
                "transmissions_with_silence",
                (r["silence_samples"].as_u64().unwrap() > 0) as u64,
            );
            max_offset = max_offset.max(r["max_offset_samples"].as_u64().unwrap());
            let frames: Vec<(usize, usize)> = w["native"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|n| {
                    Some((
                        n.get("sample_start")?.as_u64()? as usize,
                        n.get("frame_samples")?.as_u64()? as usize,
                    ))
                })
                .collect();
            for (mode, m) in &mut modes {
                let (pcm, spans) = ogg_decode::decode(&bytes, *mode, &resets)?;
                if pcm.len() != reference.len() {
                    bail!("Ogg playback duration differs from WAV");
                }
                m.identical += (pcm == reference) as u64;
                let audio: Vec<_> = spans
                    .iter()
                    .filter(|s| s.start.is_some() && !s.silence)
                    .collect();
                if audio.len() != frames.len() {
                    bail!("packet count differs from manifest frames");
                }
                let mut all_exact = true;
                for (k, (span, &(ws, n))) in audio.iter().zip(&frames).enumerate() {
                    let start = span.start.unwrap();
                    // End trimming may shorten the final packet by < 2.5 ms.
                    let kept = span.samples.min(n);
                    let ours = &pcm[start..start + kept];
                    let theirs = &reference[ws..ws + kept];
                    if ours == theirs {
                        m.packets_exact += 1;
                        continue;
                    }
                    all_exact = false;
                    let player = *mode == ogg_decode::Mode::Player;
                    let cause = if player && span.after_silence {
                        "after_silence_player"
                    } else if player && span.after_reset {
                        "after_reset_player"
                    } else if warm && !span.after_reset {
                        // The file has no pre-roll: the first packets decode cold.
                        m.warm_start_last_differing_packet =
                            m.warm_start_last_differing_packet.max(k);
                        "warm_start_cold_decode"
                    } else {
                        "unexplained"
                    };
                    *m.packets_diff.entry(cause).or_default() += 1;
                    let e = m.energy.entry(cause).or_default();
                    let mut diff = 0;
                    let mut worst = 0;
                    for (a, b) in ours.iter().zip(theirs) {
                        e.0 += f64::from(*b).powi(2);
                        e.1 += (f64::from(*a) - f64::from(*b)).powi(2);
                        diff += (a != b) as u64;
                        worst = worst.max((i32::from(*a) - i32::from(*b)).abs());
                    }
                    *m.samples_diff.entry(cause).or_default() += diff;
                    let slot = m.max_abs_error.entry(cause).or_default();
                    *slot = (*slot).max(worst);
                }
                m.transmissions_packets_exact += all_exact as u64;
                for s in spans.iter().filter(|s| s.silence && s.start.is_some()) {
                    let at = s.start.unwrap();
                    m.silence_samples += s.samples as u64;
                    m.silence_nonzero +=
                        pcm[at..at + s.samples].iter().filter(|&&v| v != 0).count() as u64;
                }
            }
        }
    }
    let mut report = json!(totals);
    report["max_packet_offset_samples"] = json!(max_offset);
    report["decode_player"] = modes[0].1.json();
    report["decode_original"] = modes[1].1.json();
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
