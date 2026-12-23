//! svc_Sounds sidecar and aggregate sound census.
//!
//! `extract` writes one demo's decoded sounds as create-only 0600 JSONL
//! (`schema/private-sounds-v1.schema.json`). `census` scans many demos in
//! parallel and writes only aggregates: per-name counts, the union of
//! `downloadables` paths, and decode totals. Neither mode prints demo paths.

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ffi::OsStr,
    fs,
    io::{BufWriter, Write},
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
};
use tf2_extract::{
    sound_scan::{self, Tables},
    sounds::{Layout, ORIGIN_SCALE, SoundInfo},
};

const FORMAT: &str = "tf2-private-sounds-v1";
const MAX_THREADS: usize = 24;

/// Extract the game sounds a TF2 demo played.
#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write every sound in one demo to a new JSONL file.
    Extract {
        /// Demo file.
        input: PathBuf,
        /// New output file. It must not exist yet.
        #[arg(long)]
        output: PathBuf,
        /// SHA-256 of the parser build, copied into the output so results can be
        /// traced. Defaults to this program's own.
        #[arg(long)]
        parser_revision: Option<String>,
        /// Stop unless the demo has this SHA-256.
        #[arg(long)]
        expected_sha256: Option<String>,
        /// Accept an input that ends without a stop command or inside its
        /// final command; the summary records the last complete tick.
        #[arg(long)]
        allow_truncated: bool,
    },
    /// Count sound names and downloadable files across many demos.
    Census {
        /// Newline-delimited absolute demo paths.
        #[arg(long)]
        list: PathBuf,
        /// New output folder. It must not exist yet.
        #[arg(long)]
        output_dir: PathBuf,
        /// Lowercase stock sound paths relative to `sound/`, one per line.
        /// Without it every name is classified `unknown`.
        #[arg(long)]
        stock_manifest: Option<PathBuf>,
        /// Demos to read at once.
        #[arg(long, default_value_t = 4)]
        threads: usize,
    },
}

fn own_sha256() -> Result<String> {
    let executable = std::env::current_exe().context("resolve this program's path")?;
    Ok(format!("{:x}", Sha256::digest(fs::read(executable)?)))
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Extract {
            input,
            output,
            parser_revision,
            expected_sha256,
            allow_truncated,
        } => extract(
            &input,
            &output,
            &match parser_revision {
                Some(revision) => revision,
                None => own_sha256()?,
            },
            expected_sha256.as_deref(),
            allow_truncated,
        ),
        Command::Census {
            list,
            output_dir,
            stock_manifest,
            threads,
        } => census(&list, &output_dir, stock_manifest.as_deref(), threads),
    }
}

/// Writes through a private same-directory stage and publishes with a hard
/// link, so an existing output is never replaced and a failed run leaves no
/// file at `output`.
struct Staged {
    stage: PathBuf,
    output: PathBuf,
    file: BufWriter<fs::File>,
}

impl Staged {
    fn create(output: &Path) -> Result<Self> {
        ensure!(!output.exists(), "output already exists");
        let name = output.file_name().context("output needs a file name")?;
        let stage = output.with_file_name(format!(
            ".{}.stage-{}",
            name.to_string_lossy(),
            std::process::id()
        ));
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)
            .context("create private stage")?;
        Ok(Staged {
            stage,
            output: output.to_path_buf(),
            file: BufWriter::new(file),
        })
    }

    fn line(&mut self, value: &Value) -> Result<()> {
        serde_json::to_writer(&mut self.file, value)?;
        self.file.write_all(b"\n")?;
        Ok(())
    }

    fn publish(mut self) -> Result<()> {
        self.file.flush()?;
        self.file.get_ref().sync_all()?;
        // Drop removes the stage name; the published link remains.
        fs::hard_link(&self.stage, &self.output).context("publish output")
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.stage);
    }
}

fn sound_row(
    ordinal: u64,
    position: usize,
    m: &sound_scan::SoundMessage,
    sound: &SoundInfo,
    tables: &Tables,
) -> Value {
    let c = &m.coordinate;
    json!({
        "record": "sound",
        "source_ordinal": ordinal,
        "demo_tick": c.demo_tick,
        "coordinate": {
            "packet_index": c.packet_index,
            "message_index": c.message_index,
            "packet_start_bit": c.packet_start_bit,
            "packet_end_bit": c.packet_end_bit,
        },
        "message_start_bit": c.message_start_bit,
        "message_end_bit": c.message_end_bit,
        "reliable": m.envelope.reliable,
        "message_sound_count": m.envelope.count,
        "message_sound_index": position,
        "entity_index": sound.entity_index,
        "sound_index": sound.sound_index,
        "sound_name": tables.sound_name(sound),
        "is_sentence": sound.is_sentence,
        "flags": sound.flags,
        "flag_names": sound.flag_names(),
        "channel": sound.channel,
        "is_ambient": sound.is_ambient,
        "sequence": sound.sequence,
        "volume_raw": sound.volume_raw,
        "soundlevel_db": sound.soundlevel,
        "pitch": sound.pitch,
        "special_dsp": sound.special_dsp,
        "delay_raw": sound.delay_raw,
        "delay_ms": sound.delay_ms(),
        "origin": sound.origin(),
        "speaker_entity": sound.speaker_entity,
    })
}

fn extract(
    input: &Path,
    output: &Path,
    revision: &str,
    expected: Option<&str>,
    allow_truncated: bool,
) -> Result<()> {
    ensure!(
        revision.len() == 64
            && revision
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "parser revision must be a lowercase SHA-256"
    );
    let bytes = fs::read(input).context("read demo")?;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    if expected.is_some_and(|e| e != hash) {
        bail!("demo hash mismatch");
    }
    let (protocol, map) = sound_scan::demo_identity(&bytes)?;
    // Checked up front: a demo without svc_Sounds never reaches the decoder.
    Layout::for_protocol(protocol)?;
    let mut out = Staged::create(output)?;
    out.line(&json!({
        "record": "header",
        "format": FORMAT,
        "source": {"sha256": hash, "parser_revision": revision, "map": map, "protocol": protocol},
        "origin_unit": ORIGIN_SCALE,
    }))?;
    let (mut ordinal, mut unresolved) = (0u64, 0u64);
    let (summary, tables) = sound_scan::scan(&bytes, allow_truncated, |tables, m| {
        let c = &m.coordinate;
        let sounds = m.sounds.as_ref().map_err(|e| {
            anyhow::anyhow!("sound message {}/{}: {e}", c.packet_index, c.message_index)
        })?;
        for (position, sound) in sounds.iter().enumerate() {
            ordinal += 1;
            unresolved += u64::from(!sound.is_sentence && tables.sound_name(sound).is_none());
            out.line(&sound_row(ordinal, position + 1, m, sound, tables))?;
        }
        Ok(())
    })?;
    out.line(&json!({
        "record": "summary",
        "complete": summary.truncated_after_tick.is_none(),
        "last_certain_tick": summary.truncated_after_tick,
        "outer_commands": summary.outer_commands,
        "sound_messages": summary.sound_messages,
        "reliable_messages": summary.reliable_messages,
        "sounds": summary.sounds,
        "unresolved_names": unresolved,
        "soundprecache_entries": tables.soundprecache.iter().flatten().count(),
        "downloadables": tables.downloadable_paths().collect::<Vec<_>>(),
    }))?;
    out.publish()
}

/// Strips Source sound-name prefix characters and a redundant `sound/`
/// directory, and normalizes separators and case, for comparison with a VPK
/// listing.
fn normalize(name: &str) -> String {
    let name = name
        .trim_start_matches([
            '*', '?', '!', '#', '>', '<', '^', '@', ')', '(', '}', '$', '~', '&', '`', '+',
        ])
        .replace('\\', "/")
        .to_ascii_lowercase();
    match name.strip_prefix("sound/") {
        Some(rest) => rest.to_string(),
        None => name,
    }
}

/// True when the name, or its `.wav`/`.mp3` counterpart that the engine
/// falls back to, is in the stock listing.
fn in_stock(stock: &HashSet<String>, name: &str) -> bool {
    let name = normalize(name);
    let swapped = match (name.strip_suffix(".wav"), name.strip_suffix(".mp3")) {
        (Some(stem), _) => Some(format!("{stem}.mp3")),
        (_, Some(stem)) => Some(format!("{stem}.wav")),
        _ => None,
    };
    stock.contains(&name) || swapped.is_some_and(|s| stock.contains(&s))
}

#[derive(Default)]
struct DemoTotals {
    messages: u64,
    failed_messages: u64,
    sounds: u64,
    sentences: u64,
    unresolved: u64,
    /// Sounds carrying a non-default delay, speaker or DSP value.
    rare: [u64; 3],
    truncated: bool,
    names: HashMap<String, u64>,
    downloadables: BTreeSet<String>,
}

fn census_one(path: &Path) -> Result<DemoTotals> {
    let bytes = fs::read(path).context("read demo")?;
    Layout::for_protocol(sound_scan::demo_identity(&bytes)?.0)?;
    let mut t = DemoTotals::default();
    let (summary, tables) = sound_scan::scan(&bytes, true, |tables, m| {
        t.messages += 1;
        match &m.sounds {
            Err(_) => t.failed_messages += 1,
            Ok(sounds) => {
                for sound in sounds {
                    t.sounds += 1;
                    t.rare[0] += u64::from(sound.delay_ms() != 0);
                    t.rare[1] += u64::from(sound.speaker_entity != -1);
                    t.rare[2] += u64::from(sound.special_dsp != 0);
                    if sound.is_sentence {
                        t.sentences += 1;
                    } else if let Some(name) = tables.sound_name(sound) {
                        *t.names.entry(name.to_string()).or_default() += 1;
                    } else {
                        t.unresolved += 1;
                    }
                }
            }
        }
        Ok(())
    })?;
    t.truncated = summary.truncated_after_tick.is_some();
    t.downloadables = tables.downloadable_paths().map(str::to_string).collect();
    Ok(t)
}

fn census(list: &Path, dir: &Path, manifest: Option<&Path>, threads: usize) -> Result<()> {
    ensure!(
        (1..=MAX_THREADS).contains(&threads),
        "threads must be 1..={MAX_THREADS}"
    );
    // Paths are raw bytes: a non-UTF-8 path is scanned (or counted as a
    // failure), never dropped, so listed always equals scanned plus failed.
    let demos: Vec<PathBuf> = fs::read(list)
        .context("read demo list")?
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.trim_ascii().is_empty())
        .map(|l| PathBuf::from(OsStr::from_bytes(l)))
        .collect();
    let manifest_bytes = manifest
        .map(fs::read)
        .transpose()
        .context("read stock manifest")?;
    let manifest_sha256 = manifest_bytes
        .as_ref()
        .map(|b| format!("{:x}", Sha256::digest(b)));
    let stock: Option<HashSet<String>> = manifest_bytes.map(|bytes| {
        String::from_utf8_lossy(&bytes)
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .collect()
    });
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .context("create new output directory")?;
    }
    let next = AtomicUsize::new(0);
    let (send, receive) = mpsc::channel();
    let send = Mutex::new(send);
    let mut names: HashMap<String, (u64, u64)> = HashMap::new();
    let mut downloads: BTreeMap<String, u64> = BTreeMap::new();
    let mut errors: BTreeMap<String, u64> = BTreeMap::new();
    let (mut ok, mut truncated, mut messages, mut failed, mut sounds) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut sentences, mut unresolved, mut demos_with_failures) = (0u64, 0u64, 0u64);
    let mut rare = [0u64; 3];
    std::thread::scope(|scope| {
        for _ in 0..threads.min(demos.len().max(1)) {
            let send = send.lock().unwrap().clone();
            let (next, demos) = (&next, &demos);
            scope.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = demos.get(i) else { break };
                    if send.send(census_one(path)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(send.into_inner().unwrap());
        for result in receive {
            match result {
                Err(e) => *errors.entry(e.root_cause().to_string()).or_default() += 1,
                Ok(t) => {
                    ok += 1;
                    truncated += u64::from(t.truncated);
                    messages += t.messages;
                    failed += t.failed_messages;
                    demos_with_failures += u64::from(t.failed_messages > 0);
                    sounds += t.sounds;
                    sentences += t.sentences;
                    unresolved += t.unresolved;
                    for (total, count) in rare.iter_mut().zip(t.rare) {
                        *total += count;
                    }
                    for (name, count) in t.names {
                        let entry = names.entry(name).or_default();
                        entry.0 += count;
                        entry.1 += 1;
                    }
                    for path in t.downloadables {
                        *downloads.entry(path).or_default() += 1;
                    }
                }
            }
        }
    });
    let create = |name: &str| -> Result<BufWriter<fs::File>> {
        Ok(BufWriter::new(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(name))?,
        ))
    };
    let class = |name: &str| match &stock {
        None => "unknown",
        Some(set) if in_stock(set, name) => "stock",
        Some(_) => "not_stock",
    };
    let mut rows: Vec<_> = names.iter().collect();
    rows.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(b.0)));
    let mut by_class: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    let mut out = create("sound-names.jsonl")?;
    for (name, (count, demos)) in &rows {
        let c = class(name);
        let e = by_class.entry(c).or_default();
        e.0 += 1;
        e.1 += count;
        serde_json::to_writer(
            &mut out,
            &json!({"name": name, "count": count, "demos": demos, "stock": c}),
        )?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    let mut out = create("downloadables.jsonl")?;
    for (path, demos) in &downloads {
        serde_json::to_writer(&mut out, &json!({"path": path, "demos": demos}))?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    let totals = json!({
        "format": "tf2-private-sound-census-v1",
        "demos_listed": demos.len(),
        "demos_scanned": ok,
        "demos_failed": errors.values().sum::<u64>(),
        "demo_failure_causes": errors,
        "demos_truncated": truncated,
        "demos_with_message_failures": demos_with_failures,
        "sound_messages": messages,
        "sound_messages_exact": messages - failed,
        "sound_messages_failed": failed,
        "sounds": sounds,
        "sentences": sentences,
        "unresolved_sound_indexes": unresolved,
        "sounds_with_delay": rare[0],
        "sounds_with_speaker": rare[1],
        "sounds_with_special_dsp": rare[2],
        "unique_sound_names": names.len(),
        "names_by_stock_class": by_class.iter().map(|(k, (n, c))| (k.to_string(), json!({"names": n, "plays": c}))).collect::<BTreeMap<_, _>>(),
        "stock_manifest": if stock.is_some() { "supplied" } else { "unavailable" },
        "stock_manifest_sha256": manifest_sha256,
        "stock_manifest_entries": stock.as_ref().map(HashSet::len),
        "unique_downloadables": downloads.len(),
        "threads": threads,
    });
    let mut out = create("census.json")?;
    serde_json::to_writer_pretty(&mut out, &totals)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{in_stock, normalize};
    use std::collections::HashSet;

    #[test]
    fn normalize_strips_sound_characters() {
        assert_eq!(normalize(")Weapons\\Foo.WAV"), "weapons/foo.wav");
        assert_eq!(normalize("^#mvm/a.mp3"), "mvm/a.mp3");
        assert_eq!(normalize("sound/buttons/b.wav"), "buttons/b.wav");
    }

    #[test]
    fn stock_lookup_accepts_engine_extension_fallback() {
        let stock: HashSet<String> = ["vo/a.mp3", "ui/b.wav"].map(String::from).into();
        assert!(in_stock(&stock, "vo/A.wav"));
        assert!(in_stock(&stock, ")ui\\b.wav"));
        assert!(!in_stock(&stock, "custom/c.wav"));
        assert!(!in_stock(&stock, "ui/b.ogg"));
    }
}
