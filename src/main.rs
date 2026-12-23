use anyhow::{Context, Result};
use clap::Parser;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};
use tf2_extract::{AudioFormat, Options, collect_inputs, extract};
#[derive(Clone, Copy, clap::ValueEnum)]
enum Audio {
    /// Source Opus packets in Ogg/Opus files; no decoding, no mix.
    Ogg,
    /// Decoded 16-bit PCM WAVs and the compact mix (built with `--features wav`).
    #[cfg(feature = "wav")]
    Wav,
}
/// Extract each player's voice chat from TF2 demos, one audio file per transmission.
#[derive(Parser)]
struct Args {
    /// Demo files, or folders containing them.
    #[arg(value_name = "DEMO_OR_FOLDER")]
    inputs: Vec<PathBuf>,
    /// Text file with one demo path per line.
    #[arg(long)]
    list: Option<PathBuf>,
    /// Also search subfolders.
    #[arg(long)]
    recursive: bool,
    /// New output folder. It must not exist yet.
    #[arg(long, required_unless_present = "output_revision")]
    out: Option<PathBuf>,
    /// Silence, in ms, that ends one transmission and starts the next.
    #[arg(long, default_value_t = 250)]
    line_gap_ms: u64,
    /// Longest silence, in ms, kept in the combined mix (WAV output only).
    #[arg(long, default_value_t = 3000)]
    compact_gap_ms: u64,
    /// Refuse demos larger than this many MiB.
    #[arg(long, default_value_t = 512)]
    max_demo_mib: u64,
    /// Skip voice past this many seconds, both into the demo and in total (at
    /// most 86400).
    #[arg(long, default_value_t = 7200)]
    max_audio_seconds: u64,
    /// Audio format to write.
    #[arg(long, value_enum, default_value = "ogg")]
    audio: Audio,
    /// Print the revision of the `--audio wav` output and exit. It changes only
    /// when that output changes (needs the `wav` feature).
    #[arg(long, exclusive = true)]
    output_revision: bool,
}
fn main() -> Result<()> {
    let a = Args::parse();
    if a.output_revision {
        #[cfg(feature = "wav")]
        {
            println!("{}", tf2_extract::WAV_OUTPUT_REVISION);
            return Ok(());
        }
        #[cfg(not(feature = "wav"))]
        anyhow::bail!("built without the wav feature: no WAV output revision");
    }
    let out = a.out.expect("clap requires --out");
    let inputs = collect_inputs(&a.inputs, a.list.as_deref(), a.recursive)?;
    let opts = Options {
        gap_ms: a.line_gap_ms,
        compact_gap_ms: a.compact_gap_ms,
        max_demo_bytes: a
            .max_demo_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("size limit overflow"))?,
        max_audio_seconds: a.max_audio_seconds,
        audio: match a.audio {
            Audio::Ogg => AudioFormat::OggOpus,
            #[cfg(feature = "wav")]
            Audio::Wav => AudioFormat::Wav,
        },
    };
    if opts.max_audio_seconds == 0
        || opts.max_audio_seconds > 86400
        || opts.gap_ms > 60000
        || opts.compact_gap_ms > 60000
    {
        anyhow::bail!("limits outside supported bounds");
    }
    let batch = inputs.len() > 1;
    if batch {
        if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir(&out).context("could not reserve new batch output directory")?;
    }
    let mut index = Vec::new();
    let mut failures = 0;
    for (i, input) in inputs.iter().enumerate() {
        let out = if batch {
            let hash = Sha256::digest(input.as_os_str().as_encoded_bytes());
            out.join(format!("demo-{:x}", hash)[..21].to_owned())
        } else {
            out.clone()
        };
        match extract(input, &out, opts.clone()) {
            Ok(m) => {
                println!(
                    "input {}: {} transmissions; {} unsupported categories; {}",
                    i + 1,
                    m.transmissions.len(),
                    m.unsupported.len(),
                    m.status
                );
                index.push(serde_json::json!({"ordinal":i+1,"manifest":out.join("manifest.json"),"status":m.status}));
            }
            Err(_) => {
                failures += 1;
                eprintln!(
                    "input {}: extraction failed (unsupported/corrupt input or output conflict)",
                    i + 1
                );
                index.push(serde_json::json!({"ordinal":i+1,"status":"failed"}));
            }
        }
    }
    if batch {
        fs::write(out.join("batch.json"), serde_json::to_vec_pretty(&index)?)?;
    }
    if failures > 0 {
        anyhow::bail!("{failures} input(s) failed");
    }
    Ok(())
}
