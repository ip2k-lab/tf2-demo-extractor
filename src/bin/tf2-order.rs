//! Build source-order witnesses from a demo and its independently
//! produced family sidecars. This tool does not decode or rewrite audio.
#[path = "shared/prefix.rs"]
mod prefix;
#[allow(dead_code)] // tf2-chat uses the rest of this module.
#[path = "chat/wire.rs"]
mod wire;

use anyhow::{Context, Result, ensure};
use bitbuffer::BitRead;
use clap::Parser;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use tf_demo_parser::{
    Demo,
    demo::{
        gameevent_gen::GameEvent,
        header::Header,
        message::{Message, MessageType},
        packet::{Packet, message::MessagePacket},
        parser::{DemoHandler, MessageHandler},
    },
};

/// Record the exact order in which a demo's voice, chat and events appear.
#[derive(Parser)]
struct Args {
    /// Demo file.
    input: PathBuf,
    /// New output file. It must not exist yet.
    #[arg(long)]
    output: PathBuf,
    /// Stop unless the demo has this SHA-256.
    #[arg(long)]
    expected_sha256: Option<String>,
    /// manifest.json from `tf2-extract`.
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Output of `tf2-gameplay --include-condition-rises --output`.
    #[arg(long)]
    gameplay: Option<PathBuf>,
    /// Output of `tf2-gameplay --player-events-output`.
    #[arg(long)]
    native: Option<PathBuf>,
    /// Output of `tf2-chat --output`.
    #[arg(long)]
    chat: Option<PathBuf>,
    /// Accept a demo that was cut off (for example by a server crash) and use everything up to the last complete command.
    #[arg(long)]
    allow_truncated: bool,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
struct Coordinate {
    packet_index: u64,
    message_index: u32,
    demo_tick: u32,
    packet_start_bit: u64,
    packet_end_bit: u64,
}
#[derive(Default)]
struct Scan {
    packet: u64,
    message: u32,
    packet_start_bit: u64,
    packet_end_bit: u64,
    all: Vec<Coordinate>,
    /// How many of `all` came from the signon packets that open the demo.
    signon: usize,
    game: Vec<Coordinate>,
    chat: Vec<Coordinate>,
    voice: BTreeSet<(u64, u32)>,
    entities: BTreeSet<(u64, u32)>,
}
impl Scan {
    fn message(&mut self, m: &Message, tick: u32) {
        self.message += 1;
        let c = Coordinate {
            packet_index: self.packet,
            message_index: self.message,
            demo_tick: tick,
            packet_start_bit: self.packet_start_bit,
            packet_end_bit: self.packet_end_bit,
        };
        self.all.push(c);
        if matches!(m, Message::GameEvent(_)) {
            self.game.push(c);
        }
        if matches!(m, Message::GameEvent(e) if matches!(e.event, GameEvent::PlayerSay(_)))
            || matches!(m, Message::UserMessage(u) if matches!(u.message_type(),3|4))
        {
            self.chat.push(c);
        }
        if matches!(m, Message::VoiceData(_)) {
            self.voice.insert((c.packet_index, c.message_index));
        }
        if matches!(m, Message::PacketEntities(_)) {
            self.entities.insert((c.packet_index, c.message_index));
        }
    }
}

#[derive(Clone)]
struct Analyzer;
impl MessageHandler for Analyzer {
    type Output = ();
    fn does_handle(_: MessageType) -> bool {
        true
    }
    fn into_output(self, _: &tf_demo_parser::ParserState) {}
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn read_json(path: &Path, demo: &str, field: &[&str]) -> Result<(Value, String)> {
    let data = fs::read(path)?;
    ensure!(
        data.len() <= 64 * 1024 * 1024,
        "input sidecar exceeds limit"
    );
    let value: Value = serde_json::from_slice(&data)?;
    let mut source = &value;
    for key in field {
        source = source.get(*key).context("missing source identity")?;
    }
    ensure!(source.as_str() == Some(demo), "sidecar demo hash mismatch");
    Ok((value, hash(&data)))
}
fn lookup(rows: &[Coordinate], n: u64) -> Result<Coordinate> {
    let i = usize::try_from(n.checked_sub(1).context("zero source ordinal")?)?;
    rows.get(i).copied().context("unmatched source ordinal")
}
/// The demo clock, for rows that have a tick but no message of their own.
///
/// Signon packets are left out: they hold the server state at the start of the
/// recording and carry the tick of the server's own clock, which can be any
/// value. The recording's ticks start again near zero with the first packet
/// after them. For every recorded message this keeps the lowest tick from there
/// to the end of the demo, so a message with a wild high tick, or a clock that
/// starts again, holds nothing back.
struct Clock {
    signon: usize,
    lowest_ahead: Vec<u32>,
}
impl Clock {
    fn new(all: &[Coordinate], signon: usize) -> Self {
        let mut lowest_ahead: Vec<u32> = all[signon..].iter().map(|c| c.demo_tick).collect();
        for i in (1..lowest_ahead.len()).rev() {
            lowest_ahead[i - 1] = lowest_ahead[i - 1].min(lowest_ahead[i]);
        }
        Self {
            signon,
            lowest_ahead,
        }
    }
    /// Index in `all` of the last recorded message at or before `tick`. Before
    /// the first one, it is the last signon message, or else the first message.
    fn last_at(&self, tick: u32) -> usize {
        let recorded = self.lowest_ahead.partition_point(|low| *low <= tick);
        (self.signon + recorded).saturating_sub(1)
    }
}
fn array<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>> {
    v.get(key)
        .and_then(Value::as_array)
        .with_context(|| format!("missing {key} array"))
}
fn id<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .context("missing stable ID")
}
fn number(v: &Value, key: &str) -> Result<u64> {
    v.get(key)
        .and_then(Value::as_u64)
        .with_context(|| format!("missing {key}"))
}
struct Staged(PathBuf);
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn publish(path: &Path, value: &Value) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .context("output must name a file")?
        .to_string_lossy();
    let stage = Staged(parent.join(format!(".{name}.{}.stage", std::process::id())));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stage.0)?;
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::hard_link(&stage.0, path).context("publish without overwriting output")?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
#[derive(Serialize)]
struct Entry {
    family: &'static str,
    id: String,
    coordinate: Coordinate,
    frame_index: Option<u64>,
    basis: &'static str,
    source_event_order: u64,
    tie_ordinal: u64,
    /// Zero for a row that has its own message. Otherwise the row's position in
    /// its log: such rows follow the message they are placed at, in log order.
    #[serde(skip)]
    log_sequence: u64,
}
fn add(
    out: &mut Vec<Entry>,
    family: &'static str,
    id: &str,
    c: Coordinate,
    frame: Option<u64>,
    basis: &'static str,
) {
    out.push(Entry {
        family,
        id: id.to_owned(),
        coordinate: c,
        frame_index: frame,
        basis,
        source_event_order: 0,
        tie_ordinal: 0,
        log_sequence: 0,
    });
}
fn finalize(entries: &mut Vec<Entry>) -> Result<()> {
    ensure!(entries.len() <= 5_000_000, "entry limit");
    entries.sort_by(|a, b| {
        (
            a.coordinate.packet_index,
            a.coordinate.message_index,
            a.log_sequence,
            a.frame_index.unwrap_or(0),
            a.family,
            &a.id,
        )
            .cmp(&(
                b.coordinate.packet_index,
                b.coordinate.message_index,
                b.log_sequence,
                b.frame_index.unwrap_or(0),
                b.family,
                &b.id,
            ))
    });
    let mut ids = BTreeSet::new();
    let mut previous = None;
    let mut tie = 0u64;
    for (i, e) in entries.iter_mut().enumerate() {
        ensure!(
            ids.insert((e.family, e.id.clone())),
            "duplicate source identity"
        );
        e.source_event_order = (i + 1) as u64;
        let message = (e.coordinate.packet_index, e.coordinate.message_index);
        if previous == Some(message) {
            tie += 1;
        } else {
            tie = 1;
            previous = Some(message);
        }
        e.tie_ordinal = tie;
    }
    Ok(())
}
fn main() -> Result<()> {
    let args = Args::parse();
    let bytes = fs::read(&args.input)?;
    ensure!(bytes.len() <= 512 * 1024 * 1024, "demo exceeds limit");
    let demo_hash = hash(&bytes);
    #[cfg(target_os = "linux")]
    let executable = PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let executable = std::env::current_exe()?;
    let order_extractor_sha256 = hash(&fs::read(executable)?);
    ensure!(
        args.expected_sha256
            .as_ref()
            .is_none_or(|expected| expected == &demo_hash),
        "expected demo hash mismatch"
    );
    let demo = Demo::new(&bytes);
    let mut stream = demo.get_stream();
    let header = Header::read(&mut stream)?;
    ensure!(
        header.demo_type == "HL2DEMO" && header.version == 3 && header.protocol == 24,
        "unsupported demo format"
    );
    let mut scan = Scan::default();
    let mut handler = DemoHandler::parse_all_with_analyser(Analyzer);
    handler.handle_header(&header);
    let mut last_tick = None;
    let mut truncated = false;
    let mut in_signon = true;
    loop {
        if args.allow_truncated && prefix::ends_before_frame(&stream)? {
            ensure!(
                last_tick.is_some(),
                "no complete command before truncated payload"
            );
            truncated = true;
            break;
        }
        let packet_start_bit = stream.pos() as u64;
        let (packet, _) = wire::next_packet(&mut stream, &handler.state_handler)?;
        let packet_end_bit = stream.pos() as u64;
        let stop = matches!(packet, Packet::Stop(_));
        let tick = u32::from(packet.tick());
        scan.packet += 1;
        scan.message = 0;
        scan.packet_start_bit = packet_start_bit;
        scan.packet_end_bit = packet_end_bit;
        in_signon &= !matches!(packet, Packet::Message(_));
        match packet {
            Packet::Message(packet) | Packet::Signon(packet) => {
                for message in packet.messages {
                    scan.message(&message, tick);
                    ensure!(scan.all.len() <= 5_000_000, "message limit exceeded");
                    handler.handle_packet(Packet::Message(MessagePacket {
                        tick: packet.tick,
                        meta: packet.meta.clone(),
                        messages: vec![message],
                    }))?;
                }
                if in_signon {
                    scan.signon = scan.all.len();
                }
            }
            packet => handler.handle_packet(packet)?,
        }
        if stop {
            break;
        }
        last_tick = Some(tick);
    }
    drop(handler);
    let mut entries = Vec::new();
    let mut inputs = serde_json::Map::new();
    if let Some(path) = args.manifest {
        let (v, digest) = read_json(&path, &demo_hash, &["source", "sha256"])?;
        ensure!(
            v["source"]["incomplete"].as_bool() == Some(truncated),
            "voice completeness mismatch"
        );
        let rows = array(&v, "transmissions")?;
        for (index, row) in rows.iter().enumerate() {
            ensure!(
                id(row, "id")? == format!("t{:06}", index + 1),
                "voice source ID mismatch"
            );
            let anchor = array(row, "native")?
                .iter()
                .find(|n| n["frame_samples"].as_u64().unwrap_or(0) > 0)
                .context("voice transmission has no positive frame")?;
            let packet = number(anchor, "packet_index")?;
            let message = u32::try_from(number(anchor, "message_index")?)?;
            ensure!(
                scan.voice.contains(&(packet, message)),
                "voice coordinate is not a voice message"
            );
            let c = Coordinate {
                packet_index: packet,
                message_index: message,
                demo_tick: u32::try_from(number(anchor, "demo_tick")?)?,
                packet_start_bit: number(anchor, "packet_start_bit")?,
                packet_end_bit: number(anchor, "packet_end_bit")?,
            };
            let index = scan
                .all
                .binary_search_by_key(&(packet, message), |actual| {
                    (actual.packet_index, actual.message_index)
                })
                .map_err(|_| anyhow::anyhow!("unmatched voice coordinate"))?;
            ensure!(scan.all[index] == c, "voice tick/coordinate mismatch");
            add(
                &mut entries,
                "voice",
                id(row, "id")?,
                c,
                Some(number(anchor, "frame_index")?),
                "packet_arrival_not_speech_onset",
            );
        }
        inputs.insert(
            "voice".into(),
            json!({"sha256":digest,"count":rows.len(),"revision":id(&v,"extractor_version")?}),
        );
    }
    if let Some(path) = args.gameplay {
        let (v, digest) = read_json(&path, &demo_hash, &["source", "sha256"])?;
        check_gameplay_finality(&v["source"], truncated, last_tick)?;
        ensure!(
            v["schema_version"].as_u64() == Some(2),
            "current gameplay schema 2 required"
        );
        let rows = array(&v, "events")?;
        for row in rows {
            let message_ordinal = number(&row["evidence"], "native_message_ordinal")?;
            let c = lookup(&scan.all, message_ordinal)?;
            ensure!(
                row["demo_tick"].as_u64() == Some(u64::from(c.demo_tick)),
                "gameplay tick mismatch"
            );
            let kind = id(row, "kind")?;
            let material = match scan
                .game
                .binary_search_by_key(&(c.packet_index, c.message_index), |g| {
                    (g.packet_index, g.message_index)
                }) {
                Ok(i) => format!("{demo_hash}:{}:{kind}", i + 1),
                Err(_) => {
                    ensure!(
                        scan.entities.contains(&(c.packet_index, c.message_index)),
                        "derived gameplay source is not packet entities"
                    );
                    let entity = number(&row["evidence"], "entity_index")?;
                    let serial = number(&row["evidence"], "serial_number")?;
                    format!(
                        "{demo_hash}:{message_ordinal}:{entity}:{serial}:{kind}:condition_rise_v1"
                    )
                }
            };
            let stable_id = id(row, "event_id")?;
            ensure!(
                stable_id == hash(material.as_bytes()),
                "gameplay source ID mismatch"
            );
            add(
                &mut entries,
                "gameplay",
                stable_id,
                c,
                None,
                "native_message_or_derived_observation",
            );
        }
        inputs.insert(
            "gameplay".into(),
            json!({"sha256":digest,"count":rows.len(),"revision":id(&v["source"],"parser_revision")?}),
        );
    }
    for (family, path, key, rows) in [
        ("native", args.native, "events", &scan.game),
        ("chat", args.chat, "entries", &scan.chat),
    ] {
        if let Some(path) = path {
            let field: &[&str] = if family == "native" {
                &["source", "sha256"]
            } else {
                &["demo_sha256"]
            };
            let (v, digest) = read_json(&path, &demo_hash, field)?;
            let source = if family == "native" { &v["source"] } else { &v };
            ensure!(
                source["completeness"].as_str()
                    == Some(if truncated { "truncated" } else { "complete" }),
                "sidecar completeness mismatch"
            );
            if truncated {
                ensure!(
                    source["last_certain_tick"].as_u64() == last_tick.map(u64::from),
                    "prefix tick mismatch"
                );
            }
            let items = array(&v, key)?;
            // A chat sidecar from a server-log source (`hlstats_log`) names its
            // kind in every chat ID. Its rows have no wire message: each is
            // placed after the last recorded message at or before its estimated
            // tick, and rows placed at one message keep the order of the log.
            let logged = |row: &Value| -> Result<bool> {
                let ordinal = number(row, "source_ordinal")?;
                Ok(family == "chat"
                    && id(row, "chat_id")?
                        == hash(format!("{demo_hash}:chat:hlstats_log:{ordinal}").as_bytes()))
            };
            let kinds = items
                .iter()
                .map(logged)
                .collect::<Result<BTreeSet<bool>>>()?;
            ensure!(kinds.len() <= 1, "mixed chat source kinds");
            if kinds.contains(&true) {
                let clock = Clock::new(&scan.all, scan.signon);
                let mut previous = 0;
                for row in items {
                    let ordinal = number(row, "source_ordinal")?;
                    ensure!(ordinal > previous, "chat ordinal order");
                    previous = ordinal;
                    let tick = u32::try_from(number(row, "demo_tick")?)?;
                    ensure!(
                        last_tick.is_none_or(|last| tick <= last),
                        "logged chat beyond the recorded demo"
                    );
                    let c = *scan
                        .all
                        .get(clock.last_at(tick))
                        .context("logged chat in an empty demo")?;
                    add(
                        &mut entries,
                        family,
                        id(row, "chat_id")?,
                        c,
                        None,
                        "server_log_wall_clock_estimate",
                    );
                    entries.last_mut().expect("the row just added").log_sequence = ordinal;
                }
            }
            for row in items.iter().filter(|_| !kinds.contains(&true)) {
                let ordinal = number(row, "source_ordinal")?;
                let c = lookup(rows, ordinal)?;
                ensure!(
                    row["demo_tick"].as_u64() == Some(u64::from(c.demo_tick)),
                    "sidecar tick mismatch"
                );
                let stable_id = id(
                    row,
                    if family == "native" {
                        "event_id"
                    } else {
                        "chat_id"
                    },
                )?;
                let material = if family == "native" {
                    let descriptor = id(row, "descriptor_sha256")?;
                    format!("{demo_hash}:{ordinal}:player_event_v1:{descriptor}")
                } else {
                    format!("{demo_hash}:chat:{ordinal}")
                };
                ensure!(stable_id == hash(material.as_bytes()), "source ID mismatch");
                add(&mut entries, family, stable_id, c, None, "native_message");
            }
            let revision = id(
                source,
                if family == "native" {
                    "extractor_revision"
                } else {
                    "parser_revision"
                },
            )?;
            inputs.insert(
                family.into(),
                json!({"sha256":digest,"count":items.len(),"revision":revision}),
            );
        }
    }
    finalize(&mut entries)?;
    for family in ["voice", "gameplay", "native", "chat"] {
        inputs.entry(family).or_insert(json!({"missing":true}));
    }
    publish(
        &args.output,
        &json!({"schema_version":1,"demo_sha256":demo_hash,"order_extractor_sha256":order_extractor_sha256,"completeness":if truncated {"truncated"} else {"complete"},"last_certain_tick":if truncated {last_tick} else {None},"order_basis":"parsed_command_message_frame_then_deterministic_family_id_v1","coordinate_basis":"one_based_outer_command_and_non_nop_message_vector","same_message_tie_basis":"deterministic_frame_then_family_and_id_not_physical_chronology","inputs":inputs,"entries":entries}),
    )?;
    Ok(())
}

fn check_gameplay_finality(source: &Value, truncated: bool, last_tick: Option<u32>) -> Result<()> {
    ensure!(
        source["completeness"].as_str() == Some(if truncated { "truncated" } else { "complete" }),
        "gameplay completeness mismatch"
    );
    ensure!(
        if truncated {
            last_tick.is_some() && source["last_certain_tick"].as_u64() == last_tick.map(u64::from)
        } else {
            source.get("last_certain_tick").is_some_and(Value::is_null)
        },
        "gameplay prefix tick mismatch"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gameplay_finality_requires_exact_prefix_and_explicit_null_on_complete() {
        assert!(
            check_gameplay_finality(
                &json!({"completeness":"truncated","last_certain_tick":42}),
                true,
                Some(42)
            )
            .is_ok()
        );
        assert!(
            check_gameplay_finality(
                &json!({"completeness":"complete","last_certain_tick":null}),
                false,
                None
            )
            .is_ok()
        );
        for value in [
            json!({}),
            json!({"completeness":"complete"}),
            json!({"completeness":"complete","last_certain_tick":"invalid"}),
            json!({"completeness":"truncated","last_certain_tick":41}),
            json!({"completeness":"complete","last_certain_tick":42}),
        ] {
            assert!(check_gameplay_finality(&value, true, Some(42)).is_err());
        }
        assert!(check_gameplay_finality(&json!({"completeness":"complete"}), false, None).is_err());
        assert!(
            check_gameplay_finality(
                &json!({"completeness":"complete","last_certain_tick":"invalid"}),
                false,
                None
            )
            .is_err()
        );
        assert!(
            check_gameplay_finality(
                &json!({"completeness":"truncated","last_certain_tick":null}),
                true,
                None
            )
            .is_err()
        );
    }
    #[test]
    fn positive_chat_envelope_counts_without_nop_as_a_message() {
        use bitbuffer::{BitReadBuffer, BitReadStream, BitWriteStream, LittleEndian};
        let mut payload = vec![1u8, 1u8];
        for text in ["TF_Chat_All", "synthetic", "hello", "", ""] {
            payload.extend_from_slice(text.as_bytes());
            payload.push(0);
        }
        let mut network = Vec::new();
        {
            let mut writer = BitWriteStream::new(&mut network, LittleEndian);
            writer.write_int(0u8, 6).unwrap(); // net_NOP: excluded from parsed vector
            writer.write_int(23u8, 6).unwrap(); // UserMessage
            writer.write_int(4u8, 8).unwrap(); // SayText2
            writer.write_int((payload.len() * 8) as u16, 11).unwrap();
            writer.write_bytes(&payload).unwrap();
        }
        let mut bytes = vec![2];
        bytes.extend_from_slice(&42u32.to_le_bytes());
        bytes.extend_from_slice(&[0; 84]);
        bytes.extend_from_slice(&(network.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&network);
        let parser = tf_demo_parser::ParserState::new(24, |_| true, false);
        let mut stream = BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian));
        let (packet, _) = wire::next_packet(&mut stream, &parser).unwrap();
        let Packet::Message(packet) = packet else {
            panic!("message packet expected")
        };
        let mut scan = Scan {
            packet: 1,
            ..Default::default()
        };
        for message in &packet.messages {
            scan.message(message, 42);
        }
        assert_eq!(scan.all.len(), 1);
        assert_eq!(scan.chat.len(), 1);
        assert_eq!(lookup(&scan.chat, 1).unwrap().message_index, 1);
    }
    #[test]
    fn player_say_is_counted_in_both_native_and_chat_ordinal_domains() {
        use tf_demo_parser::demo::{
            gameevent_gen::PlayerSayEvent, message::gameevent::GameEventMessage,
        };
        let event = GameEvent::PlayerSay(PlayerSayEvent {
            user_id: 11,
            text: "synthetic".into(),
        });
        let message = Message::GameEvent(GameEventMessage {
            event_type_id: serde_json::from_value(json!(0)).unwrap(),
            event_type: event.event_type(),
            event,
        });
        let mut scan = Scan {
            packet: 9,
            ..Default::default()
        };
        scan.message(&message, 42);
        assert_eq!(
            lookup(&scan.game, 1).unwrap(),
            Coordinate {
                packet_index: 9,
                message_index: 1,
                demo_tick: 42,
                packet_start_bit: 0,
                packet_end_bit: 0,
            }
        );
        assert_eq!(
            lookup(&scan.chat, 1).unwrap(),
            lookup(&scan.game, 1).unwrap()
        );
        assert!(lookup(&scan.chat, 2).is_err());
    }
    #[test]
    fn sealed_output_does_not_overwrite_existing_witness() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("order.json");
        publish(&path, &json!({"version":1})).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(publish(&path, &json!({"version":2})).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
    #[test]
    fn same_tick_mixed_families_follow_message_not_family_or_tick() {
        let c = |packet, message| Coordinate {
            packet_index: packet,
            message_index: message,
            demo_tick: 42,
            packet_start_bit: packet * 100,
            packet_end_bit: packet * 100 + 80,
        };
        let mut e = Vec::new();
        add(&mut e, "voice", "t1", c(2, 3), Some(0), "arrival");
        add(&mut e, "native", "n1", c(2, 2), None, "event");
        add(&mut e, "gameplay", "g1", c(2, 2), None, "event");
        add(&mut e, "chat", "c1", c(1, 9), None, "chat");
        finalize(&mut e).unwrap();
        assert_eq!(
            e.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            ["c1", "g1", "n1", "t1"]
        );
        assert_eq!(
            e.iter().map(|x| x.source_event_order).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        assert_eq!(
            e.iter().map(|x| x.tie_ordinal).collect::<Vec<_>>(),
            [1, 1, 2, 1]
        );
    }
    fn ticks(ticks: &[u32]) -> Vec<Coordinate> {
        (1..)
            .zip(ticks)
            .map(|(packet, tick)| Coordinate {
                packet_index: packet,
                message_index: 1,
                demo_tick: *tick,
                packet_start_bit: packet * 100,
                packet_end_bit: packet * 100 + 80,
            })
            .collect()
    }
    #[test]
    fn clock_ignores_signon_ticks_of_any_value() {
        for signon in [0, 2, 25, 82_086, 1 << 31, u32::MAX] {
            let all = ticks(&[signon, signon, signon, 5, 10, 15, 20]);
            let clock = Clock::new(&all, 3);
            let at: Vec<_> = [3, 5, 9, 10, 19, 20, 400].map(|t| clock.last_at(t)).into();
            assert_eq!(at, [2, 3, 3, 4, 5, 6, 6], "signon tick {signon}");
        }
    }
    #[test]
    fn clock_passes_over_a_wild_early_tick_after_signon() {
        let clock = Clock::new(&ticks(&[9, 5, 90_000, 10, 15, 20]), 1);
        assert_eq!(
            [5, 9, 10, 14, 20].map(|t| clock.last_at(t)),
            [1, 1, 3, 3, 5]
        );
    }
    #[test]
    fn clock_that_starts_again_is_the_one_the_demo_ends_on() {
        let clock = Clock::new(&ticks(&[500, 10, 20, 30, 2, 12, 22, 32]), 1);
        assert_eq!(
            [2, 11, 12, 25, 32].map(|t| clock.last_at(t)),
            [4, 4, 5, 6, 7]
        );
    }
    #[test]
    fn clock_without_signon_or_messages_stays_in_bounds() {
        assert_eq!(Clock::new(&ticks(&[5, 10]), 0).last_at(1), 0);
        assert_eq!(Clock::new(&[], 0).last_at(1), 0);
        assert_eq!(Clock::new(&ticks(&[7, 7]), 2).last_at(1), 1);
    }
    #[test]
    fn logged_rows_follow_their_message_in_log_order_and_move_nothing_else() {
        let c = ticks(&[5])[0];
        let mut e = Vec::new();
        for (id, sequence) in [("a", 3), ("b", 1), ("c", 2)] {
            add(&mut e, "chat", id, c, None, "log");
            e.last_mut().unwrap().log_sequence = sequence;
        }
        add(&mut e, "voice", "v", c, Some(4), "arrival");
        add(&mut e, "native", "n", c, None, "event");
        add(&mut e, "chat", "wire", c, None, "chat");
        finalize(&mut e).unwrap();
        assert_eq!(
            e.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            ["wire", "n", "v", "b", "c", "a"]
        );
        assert!(!serde_json::to_string(&e).unwrap().contains("log_sequence"));
    }
    #[test]
    fn duplicate_family_id_rejected_even_at_distinct_positions() {
        let mut e = Vec::new();
        for packet in [1, 2] {
            add(
                &mut e,
                "chat",
                "same",
                Coordinate {
                    packet_index: packet,
                    message_index: 1,
                    demo_tick: 0,
                    packet_start_bit: packet * 100,
                    packet_end_bit: packet * 100 + 80,
                },
                None,
                "chat",
            );
        }
        assert!(finalize(&mut e).is_err());
    }
}
