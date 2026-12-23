//! Voice extraction from TF2 demos. Packet ticks anchor a per-speaker decoded-sample FIFO.
use anyhow::{Context, Result, bail};
use bitbuffer::BitRead;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    rc::Rc,
};
#[cfg(feature = "wav")]
pub mod ogg_decode;
pub mod ogg_opus;
pub mod opus_packet;
pub mod sound_scan;
pub mod sounds;
pub mod steam_voice;
mod voice_stream;
use steam_voice::SteamVoice;
use tf_demo_parser::demo::{
    data::{DemoTick, UserInfo},
    gameevent_gen::GameEvent,
    header::Header,
    message::{Message, MessageType},
    packet::stringtable::StringTableEntry,
    parser::{DemoHandler, MessageHandler, RawPacketStream},
};
use tf_demo_parser::{Demo, ParserState};
use voice_stream::{Chunk, VoiceStream};

pub const RATE: u32 = voice_stream::RATE;
/// Declared revision of `--audio wav` output: the decoded PCM WAVs, the mix and
/// every manifest field that downstream tools read. Key derived products (such as
/// transcripts) on this instead of the binary's sha256, so a rebuild with
/// unchanged output reprocesses nothing. Change it whenever that output changes;
/// the golden test in `tests/wav_output_golden.rs` fails until it is, and says
/// how. The value is an opaque identifier. Ogg/Opus output and build fields
/// (versions, `audio_format`, `dependencies`, `timing`) are not covered.
pub const WAV_OUTPUT_REVISION: &str =
    "345a4b340ef95e84e487ec07199859a3d8e735eb6a3c9bedc7675a1f25b5dea8";
/// Per-transmission audio container.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AudioFormat {
    /// Source Opus packets in Ogg (RFC 7845); no decoding and no mix.
    #[default]
    OggOpus,
    /// 16-bit PCM decoded through libopus, plus the compact mix.
    #[cfg(feature = "wav")]
    Wav,
}
impl AudioFormat {
    pub fn name(self) -> &'static str {
        match self {
            Self::OggOpus => "ogg_opus",
            #[cfg(feature = "wav")]
            Self::Wav => "wav_pcm16",
        }
    }
    fn decodes(self) -> bool {
        self != Self::OggOpus
    }
}
#[derive(Clone, Debug)]
pub struct Options {
    pub gap_ms: u64,
    pub compact_gap_ms: u64,
    pub max_demo_bytes: u64,
    pub max_audio_seconds: u64,
    pub audio: AudioFormat,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            gap_ms: 250,
            compact_gap_ms: 3000,
            max_demo_bytes: 512 * 1024 * 1024,
            max_audio_seconds: 7200,
            audio: AudioFormat::default(),
        }
    }
}
#[derive(Clone, Default, Debug, Serialize)]
pub struct Native {
    pub packet_index: u64,
    pub demo_tick: u32,
    pub message_index: u32,
    pub packet_start_bit: u64,
    pub packet_end_bit: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_start: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_samples: Option<usize>,
}
#[derive(Clone, Debug)]
struct Identity {
    user_id: u16,
    steam: Option<u64>,
    handle: String,
    epoch: u64,
}
#[derive(Default)]
struct Identities {
    active: BTreeMap<usize, Identity>,
    table_slots: BTreeMap<usize, usize>,
    slot_epochs: BTreeMap<usize, u64>,
    first_names: BTreeMap<u64, String>,
    aliases: BTreeMap<u64, BTreeSet<String>>,
    epoch: u64,
    transitions: u64,
    disconnects: u64,
}
pub fn individual_steam64(s: &str) -> Option<u64> {
    let n = s
        .strip_prefix("[U:1:")?
        .strip_suffix(']')?
        .parse::<u32>()
        .ok()?;
    if n == 0 {
        return None;
    }
    Some((1 << 56) | (1 << 52) | (1 << 32) | u64::from(n))
}
impl Identities {
    fn update(&mut self, index: usize, slot: usize, value: Option<(u16, Option<u64>, String)>) {
        if let Some(old) = self.table_slots.remove(&index) {
            if old != slot || value.is_none() {
                if self.active.remove(&old).is_some() {
                    self.transitions += 1;
                    self.epoch += 1;
                    self.slot_epochs.insert(old, self.epoch);
                }
            }
        }
        let Some((user_id, steam, handle)) = value else {
            return;
        };
        if let Some(id) = steam {
            self.aliases.entry(id).or_default().insert(handle.clone());
            self.first_names.entry(id).or_insert_with(|| handle.clone());
        }
        let changed = self
            .active
            .get(&slot)
            .is_none_or(|old| old.user_id != user_id || old.steam != steam);
        if changed {
            if self.active.contains_key(&slot) {
                self.transitions += 1;
            }
            self.epoch += 1;
        }
        let epoch = if changed {
            self.epoch
        } else {
            self.active[&slot].epoch
        };
        self.slot_epochs.insert(slot, epoch);
        self.active.insert(
            slot,
            Identity {
                user_id,
                steam,
                handle,
                epoch,
            },
        );
        self.table_slots.insert(index, slot);
    }
    fn disconnect(&mut self, user: u16) {
        let cleared: Vec<_> = self
            .active
            .iter()
            .filter_map(|(slot, i)| (i.user_id == user).then_some(*slot))
            .collect();
        for slot in cleared {
            self.epoch += 1;
            self.slot_epochs.insert(slot, self.epoch);
        }
        let before = self.active.len();
        self.active.retain(|_, i| i.user_id != user);
        let n = before - self.active.len();
        self.disconnects += n as u64;
        self.transitions += n as u64;
    }
    fn resolve(&self, slot: usize, wrapper: u64) -> (String, Option<String>, String, String) {
        match self.active.get(&slot) {
            Some(i) if i.steam == Some(wrapper) => (
                format!("{slot}:{}:{wrapper}", i.epoch),
                Some(wrapper.to_string()),
                self.first_names.get(&wrapper).unwrap_or(&i.handle).clone(),
                "corroborated".into(),
            ),
            Some(i) => (
                format!("{slot}:{}:{wrapper}", i.epoch),
                None,
                "unresolved".into(),
                if i.steam.is_some() {
                    "conflicting"
                } else {
                    "unparseable"
                }
                .into(),
            ),
            None => (
                format!(
                    "{slot}:{}:{wrapper}",
                    self.slot_epochs.get(&slot).copied().unwrap_or(0)
                ),
                None,
                "unresolved".into(),
                "unresolved".into(),
            ),
        }
    }
}
#[derive(Clone, Debug)]
struct Line {
    start: u64,
    len: u64,
    /// Opus packets, zero spans and resets in timeline order.
    chunks: Vec<Chunk>,
    /// Decoded PCM (WAV output only).
    pcm: Vec<i16>,
    /// The first packet was decoded with codec history from an earlier line.
    warm_start: bool,
    steam: Option<String>,
    handle: String,
    status: String,
    speaker_dir: String,
    gap_before: bool,
    ambiguous: bool,
    native: Vec<Native>,
}
impl Line {
    fn end(&self) -> u64 {
        self.start + self.len
    }
    fn pad(&mut self, n: u64, decoding: bool) {
        if n == 0 {
            return;
        }
        self.len += n;
        if decoding {
            self.pcm.resize(self.len as usize, 0);
        }
        match self.chunks.last_mut() {
            Some(Chunk::Zeros(z)) => *z += n as usize,
            _ => self.chunks.push(Chunk::Zeros(n as usize)),
        }
    }
    fn append(&mut self, segment: voice_stream::Segment) {
        self.len += segment.samples as u64;
        self.pcm.extend(segment.pcm);
        for chunk in segment.chunks {
            match chunk {
                Chunk::Zeros(n) => match self.chunks.last_mut() {
                    Some(Chunk::Zeros(z)) => *z += n,
                    _ => self.chunks.push(Chunk::Zeros(n)),
                },
                Chunk::Reset if self.chunks.last() == Some(&Chunk::Reset) => {}
                chunk => self.chunks.push(chunk),
            }
        }
    }
}
struct Stream {
    decoder: VoiceStream,
    cursor: u64,
    line: Option<Line>,
}
impl Stream {
    fn new(audio: AudioFormat) -> Result<Self> {
        Ok(Self {
            decoder: VoiceStream::new(audio.decodes())?,
            cursor: 0,
            line: None,
        })
    }
}
#[derive(Serialize)]
pub struct Transmission {
    pub id: String,
    pub path: String,
    pub steam_id: Option<String>,
    pub handle: String,
    pub start_ms: f64,
    pub end_ms: f64,
    pub ordinal: usize,
    pub sample_rate: u32,
    pub samples: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ogg: Option<OggReceipt>,
    pub identity_status: String,
    pub speaker_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timing_discontinuity_before: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub timing_discontinuity_causes: Vec<String>,
    pub native: Vec<Native>,
}
/// How an Ogg/Opus transmission maps onto the 24 kHz timeline.
#[derive(Clone, Debug, Serialize)]
pub struct OggReceipt {
    /// Samples of CELT silence packets written for timeline zeros, after
    /// 2.5 ms quantization.
    pub silence_samples: u64,
    /// Largest distance between a packet's Ogg position and its timeline
    /// position. Silence is quantized to 2.5 ms (60 samples): at most 30
    /// samples, or 59 (early) where a span rounds down because the zeros
    /// still to come could not absorb a lead, so the end trim never cuts a
    /// source packet.
    pub max_offset_samples: u64,
    /// Output positions (24 kHz samples from the start of the file, each at a
    /// packet boundary) where the sender reset its codec. The file is one
    /// continuous stream, so players decode on with the old state; a decoder
    /// that should match the original starts afresh at each position.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resets: Vec<u64>,
    /// The first packet was originally decoded with codec state from an
    /// earlier transmission of the same stream. That history is not in the
    /// file (it could be a different, withdrawn clip), so decoders start cold
    /// and the first packets may differ slightly from the original decode.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub warm_start: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct Window {
    pub original_start_ms: f64,
    pub original_end_ms: f64,
    pub compact_start_ms: f64,
    pub compact_end_ms: f64,
}
#[derive(Serialize)]
pub struct Mix {
    pub path: String,
    pub windows: Vec<Window>,
    pub samples: usize,
    pub sample_rate: u32,
    pub gain: f64,
    pub overlap_samples: usize,
}
#[derive(Serialize)]
pub struct Source {
    pub sha256: String,
    pub bytes: usize,
    pub original_path: String,
    pub map: String,
    pub demo_protocol: u32,
    pub network_protocol: u32,
    pub duration_ms: f64,
    pub interval_per_tick: f64,
    pub packet_count: u64,
    pub incomplete: bool,
}
#[derive(Serialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub extractor_version: String,
    /// `ogg_opus` or `wav_pcm16`; applies to every transmission path.
    pub audio_format: String,
    pub dependencies: BTreeMap<String, String>,
    pub source: Source,
    pub timing: String,
    pub status: String,
    pub counts: BTreeMap<String, u64>,
    pub unsupported: BTreeMap<String, u64>,
    pub rounds: Vec<serde_json::Value>,
    pub round_intervals: Vec<serde_json::Value>,
    pub speakers: Vec<serde_json::Value>,
    pub transmissions: Vec<Transmission>,
    /// The compact mix needs decoded PCM; absent for Ogg/Opus output.
    pub mix: Option<Mix>,
}
struct State {
    ids: Identities,
    streams: BTreeMap<String, Stream>,
    timing_uncertain: BTreeSet<u64>,
    timing_ambiguous: BTreeSet<u64>,
    timing_uncertain_slots: BTreeSet<usize>,
    lines: Vec<Line>,
    counts: BTreeMap<String, u64>,
    unsupported: BTreeMap<String, u64>,
    rounds: Vec<serde_json::Value>,
    native: Native,
    voice_ordinals: VecDeque<u32>,
    interval: f64,
    codec: String,
    total_samples: u64,
    opts: Options,
}
fn timeline_fits(
    cursor: u64,
    arrival: u64,
    segment_samples: impl IntoIterator<Item = usize>,
    limit: u64,
) -> bool {
    let mut cursor = cursor;
    for samples in segment_samples {
        let Some(end) = cursor.max(arrival).checked_add(samples as u64) else {
            return false;
        };
        if end > limit {
            return false;
        }
        cursor = end;
    }
    true
}
fn timing_uncertain_after_gap(uncertain: &mut BTreeSet<u64>, speaker: u64, gap: bool) -> bool {
    if gap {
        uncertain.insert(speaker);
    }
    uncertain.contains(&speaker)
}
impl State {
    fn retire_streams(&mut self) {
        for (_, mut stream) in std::mem::take(&mut self.streams) {
            if let Some(line) = stream.line.take() {
                self.lines.push(line);
            }
        }
    }
    fn count(&mut self, name: &str) {
        *self.counts.entry(name.into()).or_default() += 1;
    }
    fn reject_slot(&mut self, slot: usize, name: &str) {
        // The transport slot is known even when wrapper contents are corrupt.
        // Retire every stream on this slot, never another slot's codec state.
        let prefix = format!("{slot}:");
        let keys: Vec<_> = self
            .streams
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .cloned()
            .collect();
        for key in keys {
            if let Some(speaker) = key.rsplit(':').next().and_then(|value| value.parse().ok()) {
                self.timing_uncertain.insert(speaker);
            }
            if let Some(mut stream) = self.streams.remove(&key) {
                if let Some(line) = stream.line.take() {
                    self.lines.push(line);
                }
            }
        }
        self.timing_uncertain_slots.insert(slot);
        *self.unsupported.entry(name.into()).or_default() += 1;
    }
    fn reject_known_stream(&mut self, key: &str, speaker: u64, name: &str) {
        if let Some(mut failed) = self.streams.remove(key) {
            if let Some(line) = failed.line.take() {
                self.lines.push(line);
            }
        }
        self.timing_uncertain.insert(speaker);
        *self.unsupported.entry(name.into()).or_default() += 1;
    }
    fn voice(
        &mut self,
        v: &tf_demo_parser::demo::message::voice::VoiceDataMessage,
        tick: DemoTick,
    ) {
        self.count("voice_messages");
        if self.codec != "steam" {
            self.reject_slot(v.client as usize, "unsupported_voice_codec");
            return;
        }
        if v.length % 8 != 0 {
            self.reject_slot(v.client as usize, "non_byte_aligned_voice");
            return;
        }
        let mut stream = v.data.clone();
        let Ok(data) = stream.read_bytes(v.length as usize / 8) else {
            self.reject_slot(v.client as usize, "payload_read_error");
            return;
        };
        if data.len() < 12 {
            self.reject_slot(v.client as usize, "short_steam_wrapper");
            return;
        }
        let Ok(voice) = SteamVoice::parse(&data) else {
            self.reject_slot(v.client as usize, "crc_mismatch");
            return;
        };
        self.count("crc_valid");
        if self.timing_uncertain_slots.contains(&(v.client as usize)) {
            self.timing_uncertain.insert(voice.steam_id);
        }
        let (key, steam, handle, status) = self.ids.resolve(v.client as usize, voice.steam_id);
        self.count(&format!("identity_{status}"));
        let arrival = (u32::from(tick) as f64 * self.interval * RATE as f64).round();
        if !arrival.is_finite()
            || arrival < 0.0
            || arrival > self.opts.max_audio_seconds as f64 * RATE as f64
        {
            self.reject_known_stream(&key, voice.steam_id, "timeline_limit");
            return;
        }
        if !self.streams.contains_key(&key) {
            match Stream::new(self.opts.audio) {
                Ok(stream) => {
                    self.streams.insert(key.clone(), stream);
                }
                Err(_) => {
                    self.reject_known_stream(&key, voice.steam_id, "decoder_error");
                    return;
                }
            }
        }
        let s = self.streams.get_mut(&key).unwrap();
        let decoded =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.decoder.decode(&voice)));
        let decoded = match decoded {
            Ok(Ok(decoded)) => decoded,
            _ => {
                self.reject_known_stream(&key, voice.steam_id, "decoder_error");
                return;
            }
        };
        let total: usize = decoded.segments.iter().map(|segment| segment.samples).sum();
        if self.total_samples + total as u64 > self.opts.max_audio_seconds * u64::from(RATE) {
            self.reject_known_stream(&key, voice.steam_id, "decoded_audio_limit");
            return;
        }
        if !timeline_fits(
            self.streams.get(&key).unwrap().cursor,
            arrival as u64,
            decoded.segments.iter().map(|segment| segment.samples),
            self.opts.max_audio_seconds * u64::from(RATE),
        ) {
            self.reject_known_stream(&key, voice.steam_id, "timeline_limit");
            return;
        }
        self.total_samples += total as u64;
        if decoded.gaps > 0 {
            *self
                .counts
                .entry("missing_sequence_frames".into())
                .or_default() += decoded.gaps;
            *self
                .unsupported
                .entry("sequence_gap_unknown_duration".into())
                .or_default() += 1;
        }
        if decoded.invalid > 0 {
            *self
                .counts
                .entry("invalid_voice_observations".into())
                .or_default() += decoded.invalid;
            *self
                .unsupported
                .entry("invalid_or_unsupported_voice_data".into())
                .or_default() += 1;
        }
        if decoded.ambiguous > 0 {
            *self
                .counts
                .entry("ambiguous_sequence_transitions".into())
                .or_default() += decoded.ambiguous;
            *self
                .unsupported
                .entry("sequence_order_ambiguous".into())
                .or_default() += 1;
        }
        let mut saw_audio = false;
        let decoding = self.opts.audio.decodes();
        for mut segment in decoded.segments {
            let n = segment.samples;
            if segment.ambiguous {
                self.timing_ambiguous.insert(voice.steam_id);
            }
            let ambiguous = self.timing_ambiguous.contains(&voice.steam_id);
            let timing_uncertain = timing_uncertain_after_gap(
                &mut self.timing_uncertain,
                voice.steam_id,
                segment.missing,
            );
            let s = self.streams.get_mut(&key).unwrap();
            if segment.gap_before {
                if let Some(line) = s.line.take() {
                    self.lines.push(line);
                }
            }
            let start = (arrival as u64).max(s.cursor);
            if !segment.has_audio || n == 0 {
                if let Some(line) = s.line.as_mut() {
                    if start.saturating_sub(line.end()) <= self.opts.gap_ms * u64::from(RATE) / 1000
                    {
                        line.pad(start.saturating_sub(line.end()), decoding);
                        line.append(segment);
                        line.native.push(self.native.clone());
                    }
                }
                s.cursor = start + n as u64;
                continue;
            }
            saw_audio = true;
            let gap = self.opts.gap_ms * u64::from(RATE) / 1000;
            if s.line
                .as_ref()
                .is_some_and(|l| start.saturating_sub(l.end()) > gap)
            {
                self.lines.push(s.line.take().unwrap());
            }
            if s.line.is_none() {
                let warm_start = !segment.frames[0].fresh;
                s.line = Some(Line {
                    start,
                    len: 0,
                    chunks: Vec::new(),
                    pcm: Vec::new(),
                    warm_start,
                    steam: steam.clone(),
                    handle: handle.clone(),
                    status: status.clone(),
                    speaker_dir: speaker_directory(steam.as_deref(), &handle, &key),
                    gap_before: timing_uncertain,
                    ambiguous,
                    native: Vec::new(),
                });
            }
            let l = s.line.as_mut().unwrap();
            l.pad(start.saturating_sub(l.end()), decoding);
            let offset = l.len as usize;
            let frames = std::mem::take(&mut segment.frames);
            l.append(segment);
            for frame in frames {
                let mut native = self.native.clone();
                native.frame_index = Some(frame.index);
                native.sample_start = Some(offset + frame.sample_start);
                native.frame_samples = Some(frame.samples);
                l.native.push(native);
            }
            s.cursor = start + n as u64;
        }
        self.count(if saw_audio {
            "decoded_voice_messages"
        } else {
            "no_audio_messages"
        });
    }
}
#[derive(Clone)]
struct Analyzer(Rc<RefCell<State>>);
impl MessageHandler for Analyzer {
    type Output = ();
    fn does_handle(_: MessageType) -> bool {
        true
    }
    fn handle_message(&mut self, m: &Message, tick: DemoTick, _: &ParserState) {
        let mut s = self.0.borrow_mut();
        s.native.demo_tick = u32::from(tick);
        s.native.message_index += 1;
        match m {
            Message::ServerInfo(v) => {
                if v.interval_per_tick.is_finite() && v.interval_per_tick > 0.0 {
                    s.interval = v.interval_per_tick as f64;
                }
            }
            Message::VoiceInit(v) => {
                s.retire_streams();
                s.codec = v.codec.clone();
            }
            Message::VoiceData(v) => {
                s.native.message_index = s.voice_ordinals.pop_front().unwrap_or(0);
                s.voice(v, tick)
            }
            Message::GameEvent(v) => match &v.event {
                GameEvent::PlayerDisconnect(e) => s.ids.disconnect(e.user_id),
                GameEvent::TeamPlayRoundStart(_) => {
                    s.count("event_round_start");
                    let ms = u32::from(tick) as f64 * s.interval * 1000.0;
                    s.rounds.push(serde_json::json!({"kind":"round_start","demo_tick":u32::from(tick),"time_ms":ms}));
                }
                GameEvent::TeamPlayRoundActive(_) => {
                    s.count("event_round_active");
                    let ms = u32::from(tick) as f64 * s.interval * 1000.0;
                    s.rounds.push(serde_json::json!({"kind":"round_active","demo_tick":u32::from(tick),"time_ms":ms}));
                }
                GameEvent::TeamPlayRoundWin(e) => {
                    s.count("event_round_win");
                    let ms = u32::from(tick) as f64 * s.interval * 1000.0;
                    s.rounds.push(serde_json::json!({"kind":"round_win","demo_tick":u32::from(tick),"time_ms":ms,"team":e.team}));
                }
                _ => {}
            },
            _ => {}
        }
    }
    fn handle_string_entry(
        &mut self,
        table: &str,
        index: usize,
        e: &StringTableEntry,
        _: &ParserState,
    ) {
        if table != "userinfo" {
            return;
        }
        let mut s = self.0.borrow_mut();
        s.count("userinfo_callbacks");
        let slot = e
            .text
            .as_ref()
            .and_then(|t| t.parse::<usize>().ok())
            .unwrap_or(index);
        let value = match UserInfo::parse_from_string_table(
            index as u16,
            e.text.as_ref().map(|t| t.as_ref()),
            e.extra_data.as_ref().map(|d| d.data.clone()),
        ) {
            Ok(Some(i)) => {
                s.count("userinfo_populated");
                Some((
                    u16::from(i.player_info.user_id),
                    individual_steam64(&i.player_info.steam_id),
                    i.player_info.name,
                ))
            }
            _ => None,
        };
        s.ids.update(index, slot, value);
    }
    fn into_output(self, _: &ParserState) {}
}
pub fn safe_handle(handle: &str) -> String {
    let mut s = String::new();
    for c in handle.chars() {
        if s.len() >= 48 {
            break;
        }
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if !s.is_empty() && !s.ends_with('-') {
            s.push('-');
        }
    }
    let s = s.trim_matches('-');
    if s.is_empty() {
        "speaker".into()
    } else {
        s.into()
    }
}
fn speaker_directory(steam: Option<&str>, handle: &str, key: &str) -> String {
    match steam {
        Some(id) => format!("{id}--{}", safe_handle(handle)),
        None => {
            let digest = format!("{:x}", Sha256::digest(key.as_bytes()));
            let mut parts = key.split(':');
            format!(
                "unresolved-slot-{}-epoch-{}--{}",
                parts.next().unwrap_or("0"),
                parts.next().unwrap_or("0"),
                &digest[..8]
            )
        }
    }
}
fn round_intervals(events: &[serde_json::Value], duration_ms: f64) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut current: Option<(f64, String)> = None;
    for event in events {
        let kind = event["kind"].as_str().unwrap_or("");
        let t = event["time_ms"].as_f64().unwrap_or(0.0);
        match kind {
            "round_start" => {
                if let Some((start, start_kind)) = current.take() {
                    out.push(serde_json::json!({"ordinal":out.len()+1,"start_ms":start,"end_ms":t,"start_kind":start_kind,"end_kind":"next_round_start","complete_boundaries":false}));
                }
                current = Some((t, kind.into()));
            }
            "round_active" => {
                current = Some((t, kind.into()));
            }
            "round_win" => {
                let (start, start_kind) = current
                    .take()
                    .unwrap_or((0.0, "missing_start_demo_origin".into()));
                let complete = start_kind != "missing_start_demo_origin";
                out.push(serde_json::json!({"ordinal":out.len()+1,"start_ms":start,"end_ms":t,"start_kind":start_kind,"end_kind":"round_win","complete_boundaries":complete}));
            }
            _ => {}
        }
    }
    if let Some((start, start_kind)) = current {
        out.push(serde_json::json!({"ordinal":out.len()+1,"start_ms":start,"end_ms":duration_ms,"start_kind":start_kind,"end_kind":"demo_end","complete_boundaries":false}));
    }
    out
}
fn ms(samples: u64) -> f64 {
    samples as f64 * 1000.0 / RATE as f64
}
/// Mux one transmission's packets into a single-link Ogg/Opus stream without
/// decoding.
///
/// Zero spans become CELT silence packets, quantized to 2.5 ms; the rounding
/// is carried forward so no packet drifts more than 30 samples from its
/// timeline position. Rounding goes down instead of to nearest when the lead
/// it would create exceeds the zeros still to come, so the end trim always
/// lands on silence, never on source audio.
/// Sender resets are recorded as output positions, not written. The final
/// granule trims the file to the exact timeline length.
fn ogg_line(line: &Line, serial: u32) -> (Vec<u8>, OggReceipt) {
    const QUANTUM: u64 = 60; // 2.5 ms at 24 kHz
    let to_granules = u64::from(ogg_opus::GRANULE_RATE / RATE);
    let mut w = ogg_opus::OggOpusWriter::new(serial, RATE);
    let (mut timeline, mut written, mut silence, mut max_offset) = (0u64, 0u64, 0u64, 0u64);
    let mut resets = Vec::new();
    let mut reset = false;
    // Zeros still to come after each chunk: the most lead the stream may take
    // on there and still end on silence rather than trimming a source packet.
    let mut zeros_after = vec![0u64; line.chunks.len()];
    let mut acc = 0u64;
    for (i, chunk) in line.chunks.iter().enumerate().rev() {
        zeros_after[i] = acc;
        if let Chunk::Zeros(n) = chunk {
            acc += *n as u64;
        }
    }
    let write_silence = |w: &mut ogg_opus::OggOpusWriter, n: u64, silence: &mut u64| {
        for packet in opus_packet::silence_packets((n * 10_000 / u64::from(RATE)) as u32) {
            let samples = opus_packet::samples(&packet, RATE).unwrap() as u64;
            w.packet(&packet, samples * to_granules);
        }
        *silence += n;
    };
    for (i, chunk) in line.chunks.iter().enumerate() {
        match chunk {
            Chunk::Zeros(n) => timeline += *n as u64,
            Chunk::Reset => reset = true,
            Chunk::Opus { packet, samples } => {
                if std::mem::take(&mut reset) {
                    resets.push(written);
                }
                if timeline > written {
                    let due = timeline - written;
                    let mut n = (due + QUANTUM / 2) / QUANTUM * QUANTUM;
                    if n > due && n - due > zeros_after[i] {
                        n -= QUANTUM;
                    }
                    if n > 0 {
                        write_silence(&mut w, n, &mut silence);
                        written += n;
                    }
                }
                max_offset = max_offset.max(timeline.abs_diff(written));
                w.packet(packet, *samples as u64 * to_granules);
                timeline += *samples as u64;
                written += *samples as u64;
            }
        }
    }
    if timeline > written {
        let n = (timeline - written).div_ceil(QUANTUM) * QUANTUM;
        write_silence(&mut w, n, &mut silence);
        written += n;
    }
    debug_assert_eq!(timeline, line.len);
    debug_assert!(written - timeline < QUANTUM || written == timeline);
    let bytes = w.finish((written - timeline) * to_granules);
    (
        bytes,
        OggReceipt {
            silence_samples: silence,
            max_offset_samples: max_offset,
            resets,
            warm_start: line.warm_start,
        },
    )
}
#[cfg(feature = "wav")]
fn write_wav(path: &Path, pcm: &[i16]) -> Result<()> {
    let spec = hound::WavSpec {
        channels: 1,
        sample_rate: RATE,
        bits_per_sample: 16,
        sample_format: hound::SampleFormat::Int,
    };
    let mut w = hound::WavWriter::create(path, spec)?;
    for &v in pcm {
        w.write_sample(v)?;
    }
    w.finalize()?;
    Ok(())
}
/// Union occupied spans; preserve every relative position within a window and remove shared gaps.
#[cfg(feature = "wav")]
fn compact(lines: &[Line], keep_gap: u64) -> (Vec<i16>, Vec<Window>, f64, usize) {
    let mut spans: Vec<(u64, u64)> = lines.iter().map(|l| (l.start, l.end())).collect();
    spans.sort_unstable();
    let mut union: Vec<(u64, u64)> = Vec::new();
    for (a, b) in spans {
        if let Some(last) = union.last_mut() {
            if a <= last.1 {
                last.1 = last.1.max(b);
                continue;
            }
        }
        union.push((a, b));
    }
    let mut offsets = Vec::new();
    let mut total = 0u64;
    let mut windows = Vec::new();
    for (i, &(a, b)) in union.iter().enumerate() {
        if i > 0 {
            total += keep_gap.min(a - union[i - 1].1);
        }
        offsets.push((a, b, total));
        windows.push(Window {
            original_start_ms: ms(a),
            original_end_ms: ms(b),
            compact_start_ms: ms(total),
            compact_end_ms: ms(total + b - a),
        });
        total += b - a;
    }
    let mut mixed = vec![0i64; total as usize];
    let mut coverage = vec![0u16; total as usize];
    for l in lines {
        for &(a, b, out) in &offsets {
            let from = l.start.max(a);
            let to = l.end().min(b);
            if from >= to {
                continue;
            }
            for t in from..to {
                let pos = (out + t - a) as usize;
                mixed[pos] += i64::from(l.pcm[(t - l.start) as usize]);
                coverage[pos] = coverage[pos].saturating_add(1);
            }
        }
    }
    let peak = mixed.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
    let gain = if peak > i16::MAX as u64 {
        i16::MAX as f64 / peak as f64
    } else {
        1.0
    };
    let pcm = mixed
        .into_iter()
        .map(|v| {
            (v as f64 * gain)
                .round()
                .clamp(i16::MIN as f64, i16::MAX as f64) as i16
        })
        .collect();
    (
        pcm,
        windows,
        gain,
        coverage.iter().filter(|&&n| n > 1).count(),
    )
}
pub fn extract(input: &Path, output: &Path, opts: Options) -> Result<Manifest> {
    let size = fs::metadata(input)?.len();
    if size > opts.max_demo_bytes {
        bail!("input exceeds configured size limit");
    }
    if output.exists() {
        bail!("output already exists; use a new output directory");
    }
    let bytes = fs::read(input)?;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let d = Demo::new(&bytes);
    let mut raw = d.get_stream();
    let header = Header::read(&mut raw).context("invalid demo header")?;
    if header.demo_type != "HL2DEMO" || header.version != 3 || header.protocol != 24 {
        bail!("unsupported demo format; requires HL2DEMO version3 network24");
    }
    let fallback = header.duration as f64 / header.ticks.max(1) as f64;
    let state = Rc::new(RefCell::new(State {
        ids: Identities::default(),
        streams: BTreeMap::new(),
        timing_uncertain: BTreeSet::new(),
        timing_ambiguous: BTreeSet::new(),
        timing_uncertain_slots: BTreeSet::new(),
        lines: Vec::new(),
        counts: BTreeMap::new(),
        unsupported: BTreeMap::new(),
        rounds: Vec::new(),
        native: Native::default(),
        voice_ordinals: VecDeque::new(),
        interval: fallback,
        codec: String::new(),
        total_samples: 0,
        opts: opts.clone(),
    }));
    let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
    handler.handle_header(&header);
    let mut packets = RawPacketStream::new(raw);
    let mut packet_count = 0;
    loop {
        let start = packets.pos();
        let Some(packet) = packets
            .next(&handler.state_handler)
            .context("unsupported or corrupt demo packet")?
        else {
            break;
        };
        packet_count += 1;
        {
            let mut s = state.borrow_mut();
            s.voice_ordinals = match &packet {
                tf_demo_parser::demo::packet::Packet::Message(p)
                | tf_demo_parser::demo::packet::Packet::Signon(p) => p
                    .messages
                    .iter()
                    .enumerate()
                    .filter_map(|(i, m)| matches!(m, Message::VoiceData(_)).then_some(i as u32 + 1))
                    .collect(),
                _ => VecDeque::new(),
            };
            s.native = Native {
                packet_index: packet_count,
                demo_tick: u32::from(packet.tick()),
                message_index: 0,
                packet_start_bit: start as u64,
                packet_end_bit: packets.pos() as u64,
                ..Native::default()
            };
        }
        handler.handle_packet(packet)?;
    }
    drop(handler);
    let mut s = Rc::try_unwrap(state)
        .map_err(|_| anyhow::anyhow!("internal state still borrowed"))?
        .into_inner();
    for stream in s.streams.values_mut() {
        if let Some(line) = stream.line.take() {
            s.lines.push(line);
        }
    }
    s.lines.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.native[0].packet_index.cmp(&b.native[0].packet_index))
            .then_with(|| a.native[0].message_index.cmp(&b.native[0].message_index))
    });
    s.counts
        .insert("slot_transitions".into(), s.ids.transitions);
    s.counts
        .insert("disconnect_mapping_clears".into(), s.ids.disconnects);

    let mut transmissions = Vec::new();
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(output)?;
    let mut output_guard = OutputGuard {
        path: output.to_owned(),
        committed: false,
    };
    let result = (|| -> Result<Option<Mix>> {
        for (i, line) in s.lines.iter().enumerate() {
            let id = format!("t{:06}", i + 1);
            let extension = match opts.audio {
                AudioFormat::OggOpus => "opus",
                #[cfg(feature = "wav")]
                AudioFormat::Wav => "wav",
            };
            let path = format!("speakers/{}/{:06}.{extension}", line.speaker_dir, i + 1);
            fs::create_dir_all(output.join(&path).parent().unwrap())?;
            let ogg = match opts.audio {
                AudioFormat::OggOpus => {
                    let serial = Sha256::digest(format!("{hash}:{id}").as_bytes());
                    let serial = u32::from_le_bytes(serial[..4].try_into().unwrap());
                    let (bytes, receipt) = ogg_line(line, serial);
                    fs::write(output.join(&path), bytes)?;
                    Some(receipt)
                }
                #[cfg(feature = "wav")]
                AudioFormat::Wav => {
                    write_wav(&output.join(&path), &line.pcm)?;
                    None
                }
            };
            transmissions.push(Transmission {
                id,
                path,
                steam_id: line.steam.clone(),
                handle: line.handle.clone(),
                start_ms: ms(line.start),
                end_ms: ms(line.end()),
                ordinal: i + 1,
                sample_rate: RATE,
                samples: line.len as usize,
                ogg,
                identity_status: line.status.clone(),
                speaker_key: line.speaker_dir.clone(),
                timing_discontinuity_before: if line.ambiguous {
                    Some("sequence_order_ambiguous".into())
                } else {
                    line.gap_before
                        .then(|| "missing_sequence_unknown_duration".into())
                },
                timing_discontinuity_causes: [
                    line.gap_before
                        .then_some("missing_sequence_unknown_duration"),
                    line.ambiguous.then_some("sequence_order_ambiguous"),
                ]
                .into_iter()
                .flatten()
                .map(str::to_string)
                .collect(),
                native: line.native.clone(),
            });
        }
        #[cfg(feature = "wav")]
        if opts.audio == AudioFormat::Wav {
            let (mixed, windows, gain, overlap) =
                compact(&s.lines, opts.compact_gap_ms * u64::from(RATE) / 1000);
            write_wav(&output.join("mix.compact.wav"), &mixed)?;
            return Ok(Some(Mix {
                path: "mix.compact.wav".into(),
                windows,
                samples: mixed.len(),
                sample_rate: RATE,
                gain,
                overlap_samples: overlap,
            }));
        }
        Ok(None)
    })();
    let mix = match result {
        Ok(mix) => mix,
        Err(e) => {
            let _ = fs::remove_dir_all(output);
            return Err(e);
        }
    };
    #[cfg_attr(not(feature = "wav"), allow(unused_mut))]
    let mut dependencies = BTreeMap::from([("tf-demo-parser".to_string(), "0.7.2".to_string())]);
    #[cfg(feature = "wav")]
    if opts.audio == AudioFormat::Wav {
        dependencies.insert("opus".into(), "0.3.1".into());
    }
    let manifest = Manifest {
        schema_version: 2,
        extractor_version: env!("CARGO_PKG_VERSION").into(),
        audio_format: opts.audio.name().into(),
        dependencies,
        source: Source {
            map: header.map.clone(),
            sha256: hash,
            bytes: bytes.len(),
            original_path: input.canonicalize()?.to_string_lossy().into(),
            demo_protocol: header.version,
            network_protocol: header.protocol,
            duration_ms: header.duration as f64 * 1000.0,
            interval_per_tick: s.interval,
            packet_count,
            incomplete: packets.incomplete,
        },
        timing: "demo_tick_arrival_fifo_24k; queued audio starts at max(arrival_tick_sample, previous_decoded_end); common gaps compacted with reversible windows".into(),
        status: if packets.incomplete || !s.unsupported.is_empty() {
            "partial"
        } else {
            "complete"
        }
        .into(),
        counts: s.counts,
        unsupported: s.unsupported,
        round_intervals: round_intervals(&s.rounds, header.duration as f64 * 1000.0),
        speakers: s
            .ids
            .first_names
            .iter()
            .map(|(id, name)| serde_json::json!({"steam_id":id.to_string(),"first_seen_handle":name,"aliases":s.ids.aliases.get(id).cloned().unwrap_or_default()}))
            .collect(),
        rounds: s.rounds,
        transmissions,
        mix,
    };
    fs::write(
        output.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    output_guard.committed = true;
    Ok(manifest)
}
struct OutputGuard {
    path: PathBuf,
    committed: bool,
}
impl Drop for OutputGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
/// Direct file, path-list and deterministic folder batch collection.
pub fn collect_inputs(
    inputs: &[PathBuf],
    list: Option<&Path>,
    recursive: bool,
) -> Result<Vec<PathBuf>> {
    let mut roots = inputs.to_vec();
    if let Some(list) = list {
        for line in fs::read_to_string(list)?.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let p = PathBuf::from(line);
            roots.push(if p.is_absolute() {
                p
            } else {
                list.parent().unwrap_or(Path::new(".")).join(p)
            });
        }
    }
    let mut result = BTreeSet::new();
    for root in roots {
        if root.is_dir() {
            let walker = walkdir::WalkDir::new(&root)
                .follow_links(false)
                .max_depth(if recursive { usize::MAX } else { 1 });
            for e in walker {
                let e = e?;
                if e.file_type().is_file()
                    && e.path()
                        .extension()
                        .is_some_and(|x| x.eq_ignore_ascii_case("dem"))
                {
                    result.insert(e.path().canonicalize()?);
                }
            }
        } else if root.is_file() {
            result.insert(root.canonicalize()?);
        } else {
            bail!("input path does not exist");
        }
    }
    if result.is_empty() {
        bail!("no input demos found");
    }
    Ok(result.into_iter().collect())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn line(start: u64, pcm: Vec<i16>) -> Line {
        Line {
            start,
            len: pcm.len() as u64,
            chunks: vec![Chunk::Zeros(pcm.len())],
            pcm,
            warm_start: false,
            steam: None,
            handle: "synthetic".into(),
            status: "unresolved".into(),
            speaker_dir: "unresolved-synthetic".into(),
            gap_before: false,
            ambiguous: false,
            native: vec![Native::default()],
        }
    }
    #[test]
    fn identity_lifecycle_and_first_name() {
        let mut i = Identities::default();
        i.update(0, 0, Some((7, Some(99), "first".into())));
        i.update(0, 0, Some((7, Some(99), "later".into())));
        assert_eq!(i.resolve(0, 99).2, "first");
        assert_eq!(i.resolve(0, 88).3, "conflicting");
        let before = i.resolve(0, 99).0;
        i.update(0, 0, Some((8, Some(99), "again".into())));
        assert_ne!(before, i.resolve(0, 99).0);
        i.disconnect(8);
        assert_eq!(i.resolve(0, 99).3, "unresolved");
        assert_eq!(i.transitions, 2);
    }
    #[cfg(feature = "wav")]
    #[test]
    fn compact_preserves_overlap_and_maps_shared_gaps() {
        let a = line(100, vec![100; 10]);
        let b = line(105, vec![200; 10]);
        let c = line(200, vec![400; 5]);
        let (p, w, g, o) = compact(&[a, b, c], 2);
        assert_eq!(p.len(), 22);
        assert_eq!(&p[5..10], &[300; 5]);
        assert_eq!(p[17], 400);
        assert_eq!(o, 5);
        assert_eq!(g, 1.0);
        assert_eq!(w.len(), 2);
        assert_eq!(w[1].original_start_ms, ms(200));
        assert_eq!(w[1].compact_start_ms, ms(17));
    }
    #[cfg(feature = "wav")]
    #[test]
    fn compact_prevents_clipping() {
        let (p, _, g, _) = compact(&[line(0, vec![30000; 3]), line(0, vec![30000; 3])], 0);
        assert!(g < 1.0);
        assert!(p.iter().all(|&v| v == 32767));
    }
    #[cfg(feature = "wav")]
    #[test]
    fn compact_preserves_short_gap_and_caps_long_gap() {
        let (p, w, _, _) = compact(
            &[
                line(10, vec![1; 5]),
                line(18, vec![2; 5]),
                line(40, vec![3; 5]),
            ],
            7,
        );
        assert_eq!(p.len(), 25);
        assert_eq!(&p[5..8], &[0; 3]);
        assert_eq!(&p[13..20], &[0; 7]);
        assert_eq!(w[2].compact_start_ms, ms(20));
    }
    #[test]
    fn unresolved_speakers_are_separated_after_slot_lifecycle() {
        let mut i = Identities::default();
        let initial = i.resolve(2, 99).0;
        i.update(2, 2, Some((7, Some(99), "first".into())));
        i.disconnect(7);
        let disconnected = i.resolve(2, 99).0;
        assert_ne!(initial, disconnected);
        i.update(2, 2, Some((8, Some(99), "second".into())));
        i.update(2, 2, None);
        assert_ne!(disconnected, i.resolve(2, 99).0);
        let dirs: BTreeSet<_> = [initial, disconnected, i.resolve(2, 99).0]
            .iter()
            .map(|k| speaker_directory(None, "unresolved", k))
            .collect();
        assert_eq!(dirs.len(), 3);
    }
    #[test]
    fn safe_paths_and_aliases_are_demo_scoped() {
        assert_eq!(safe_handle("../../ A/Name "), "a-name");
        assert_eq!(safe_handle("☃"), "speaker");
        assert!(safe_handle(&"a".repeat(100)).len() <= 48);
        let mut one = Identities::default();
        one.update(0, 0, Some((1, Some(99), "first".into())));
        one.update(0, 0, Some((1, Some(99), "later".into())));
        assert_eq!(one.aliases[&99].len(), 2);
        let mut two = Identities::default();
        two.update(0, 0, Some((1, Some(99), "new-demo".into())));
        assert_eq!(two.resolve(0, 99).2, "new-demo");
    }
    #[test]
    fn timing_uncertainty_persists_for_speaker_across_segments() {
        let mut uncertain = BTreeSet::new();
        assert!(!timing_uncertain_after_gap(&mut uncertain, 7, false));
        assert!(timing_uncertain_after_gap(&mut uncertain, 7, true));
        assert!(timing_uncertain_after_gap(&mut uncertain, 7, false));
        assert!(!timing_uncertain_after_gap(&mut uncertain, 8, false));
    }
    #[test]
    fn discontinuity_retires_decoder_and_keeps_finished_line() {
        let mut s = State {
            ids: Identities::default(),
            streams: BTreeMap::new(),
            timing_uncertain: BTreeSet::new(),
            timing_ambiguous: BTreeSet::new(),
            timing_uncertain_slots: BTreeSet::new(),
            lines: Vec::new(),
            counts: BTreeMap::new(),
            unsupported: BTreeMap::new(),
            rounds: Vec::new(),
            native: Native::default(),
            voice_ordinals: VecDeque::new(),
            interval: 0.015,
            codec: "steam".into(),
            total_samples: 0,
            opts: Options::default(),
        };
        let mut stream = Stream::new(AudioFormat::default()).unwrap();
        stream.line = Some(line(100, vec![1; 10]));
        stream.cursor = 110;
        s.streams.insert("1:2:7".into(), stream);
        s.reject_slot(1, "timeline_limit");
        assert!(s.streams.is_empty());
        assert_eq!(s.lines.len(), 1);
        assert_eq!(s.unsupported["timeline_limit"], 1);
        assert!(!s.streams.contains_key("1:2:7"));
        s.retire_streams();
        assert!(s.streams.is_empty());
    }
    #[test]
    fn rejected_known_stream_does_not_retire_other_speakers() {
        let mut state = State {
            streams: BTreeMap::new(),
            lines: Vec::new(),
            timing_uncertain: BTreeSet::new(),
            timing_ambiguous: BTreeSet::new(),
            timing_uncertain_slots: BTreeSet::new(),
            ids: Identities::default(),
            counts: BTreeMap::new(),
            unsupported: BTreeMap::new(),
            rounds: Vec::new(),
            native: Native::default(),
            voice_ordinals: VecDeque::new(),
            interval: 0.015,
            codec: "steam".into(),
            total_samples: 0,
            opts: Options::default(),
        };
        state
            .streams
            .insert("a".into(), Stream::new(AudioFormat::default()).unwrap());
        state
            .streams
            .insert("b".into(), Stream::new(AudioFormat::default()).unwrap());
        state.reject_known_stream("a", 7, "decoder_error");
        assert!(!state.streams.contains_key("a"));
        assert!(state.streams.contains_key("b"));
        assert!(state.timing_uncertain.contains(&7));
        assert_eq!(state.unsupported["decoder_error"], 1);
        state
            .streams
            .insert("1:2:7".into(), Stream::new(AudioFormat::default()).unwrap());
        state.streams.insert(
            "10:2:8".into(),
            Stream::new(AudioFormat::default()).unwrap(),
        );
        state.reject_slot(1, "crc_mismatch");
        assert!(!state.streams.contains_key("1:2:7"));
        assert!(state.streams.contains_key("10:2:8"));
        assert!(state.timing_uncertain_slots.contains(&1));
        assert!(state.timing_uncertain.contains(&7));
        assert!(!state.timing_uncertain.contains(&8));
    }
    #[test]
    fn round_origins_preserve_missing_boundaries() {
        let missing = round_intervals(
            &[serde_json::json!({"kind":"round_win","time_ms":20.0})],
            30.0,
        );
        assert_eq!(missing[0]["start_kind"], "missing_start_demo_origin");
        assert_eq!(missing[0]["complete_boundaries"], false);
        let normal = round_intervals(
            &[
                serde_json::json!({"kind":"round_start","time_ms":2.0}),
                serde_json::json!({"kind":"round_active","time_ms":5.0}),
                serde_json::json!({"kind":"round_win","time_ms":20.0}),
                serde_json::json!({"kind":"round_start","time_ms":22.0}),
            ],
            30.0,
        );
        assert_eq!(normal[0]["start_ms"], 5.0);
        assert_eq!(normal[0]["complete_boundaries"], true);
        assert_eq!(normal[1]["end_kind"], "demo_end");
        assert_eq!(normal[1]["complete_boundaries"], false);
    }
    #[test]
    fn whole_wrapper_timeline_is_preflighted() {
        let segments = [10, 11];
        assert!(timeline_fits(0, 0, segments, 21));
        assert!(!timeline_fits(0, 0, segments, 20));
        assert!(!timeline_fits(u64::MAX, 0, segments, u64::MAX));
    }
    const F20: &[u8] = &[0x08, 1, 2];
    fn opus() -> Chunk {
        Chunk::Opus {
            packet: F20.to_vec(),
            samples: 480,
        }
    }
    /// Demux an ogg_line result: one link, exact length, and the end trim
    /// (if any) inside a final silence packet.
    fn ogg_checked(l: &Line) -> (ogg_opus::DemuxedLink, OggReceipt) {
        let (bytes, receipt) = ogg_line(l, 9);
        let mut links = ogg_opus::demux(&bytes).unwrap();
        assert_eq!(links.len(), 1, "one continuous link");
        let link = links.pop().unwrap();
        assert_eq!(link.pre_skip, 0);
        assert_eq!(link.final_granule, 2 * l.len);
        let total: u64 = link
            .packets
            .iter()
            .map(|p| opus_packet::samples(p, 48_000).unwrap() as u64)
            .sum();
        if total != link.final_granule {
            assert!(opus_packet::is_silence(link.packets.last().unwrap()));
        }
        (link, receipt)
    }
    #[test]
    fn ogg_line_writes_silence_and_records_resets_in_one_link() {
        let mut l = line(0, Vec::new());
        l.chunks = vec![
            opus(),
            Chunk::Zeros(100), // rounds to 120
            opus(),
            Chunk::Zeros(70), // carried offset +20: rounds to 60
            Chunk::Reset,
            opus(),
            Chunk::Zeros(30), // 20 short at the end: one 60-sample packet, trimmed
        ];
        l.len = 480 * 3 + 200;
        let (link, receipt) = ogg_checked(&l);
        assert_eq!(receipt.silence_samples, 120 + 60 + 60);
        assert_eq!(receipt.max_offset_samples, 20);
        // The reset is where the third packet's silence starts, after 480 + 120 + 480.
        assert_eq!(receipt.resets, vec![1080]);
        let silence: Vec<_> = link
            .packets
            .iter()
            .map(|p| opus_packet::is_silence(p))
            .collect();
        assert_eq!(silence, [false, true, false, true, false, true]);
        assert_eq!(link.packets[1], [0xE8, 0xFF, 0xFE]); // 5 ms
        assert_eq!(link.packets[4], F20);
    }
    #[test]
    fn ogg_line_resets_collapse_and_a_trailing_reset_is_dropped() {
        let mut l = line(0, Vec::new());
        l.chunks = vec![
            opus(),
            Chunk::Reset,
            Chunk::Zeros(750),
            opus(),
            Chunk::Reset,
        ];
        l.len = 480 * 2 + 750;
        let (_, receipt) = ogg_checked(&l);
        assert_eq!(receipt.resets, vec![480]);
        // 750 rounds down to 720 (the last span), the 30 left go at the end.
        assert_eq!(
            (receipt.silence_samples, receipt.max_offset_samples),
            (780, 30)
        );
        l.chunks = vec![opus(), Chunk::Reset];
        l.len = 480;
        assert!(ogg_checked(&l).1.resets.is_empty());
    }
    #[test]
    fn ogg_line_end_trim_never_cuts_a_source_packet() {
        // Nearest rounding writes 120 for 100, a 20-sample lead. Fewer than 20
        // zeros to come cannot absorb it, so the span rounds down to 60.
        for (trailing, offset) in [(0, 40), (10, 40), (19, 40), (20, 20), (29, 20), (30, 20)] {
            let mut l = line(0, Vec::new());
            l.chunks = vec![opus(), Chunk::Zeros(100), opus()];
            if trailing > 0 {
                l.chunks.push(Chunk::Zeros(trailing));
            }
            l.len = 960 + 100 + trailing as u64;
            let (_, receipt) = ogg_checked(&l);
            assert_eq!(receipt.max_offset_samples, offset, "trailing {trailing}");
        }
        // The lead from an early span must fit the zeros after it, not just
        // the trailing ones: 10 zeros between cannot absorb 20. Both spans
        // round down (100 to 60, then 10 to 0), so the last packet is 50 early.
        let mut l = line(0, Vec::new());
        l.chunks = vec![opus(), Chunk::Zeros(100), opus(), Chunk::Zeros(10), opus()];
        l.len = 1440 + 110;
        assert_eq!(ogg_checked(&l).1.max_offset_samples, 50);
        // Many short spans: every lead stays coverable.
        for gaps in [
            [100, 10, 10, 10],
            [70, 70, 5, 0],
            [130, 1, 1, 1],
            [30, 30, 30, 30],
        ] {
            let mut l = line(0, Vec::new());
            l.chunks = vec![opus()];
            for g in gaps {
                if g > 0 {
                    l.chunks.push(Chunk::Zeros(g));
                }
                l.chunks.push(opus());
            }
            l.len = 480 * 5 + gaps.iter().sum::<usize>() as u64;
            assert!(ogg_checked(&l).1.max_offset_samples < 60);
        }
        // Pseudo-random lines: exact length, one link, trim only on silence,
        // and no packet 60 or more samples from its timeline position.
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut next = |m: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % m
        };
        for _ in 0..3000 {
            let mut l = line(0, Vec::new());
            l.chunks = vec![opus()];
            l.len = 480;
            for _ in 0..next(12) {
                match next(4) {
                    0 => l.chunks.push(Chunk::Reset),
                    1 => l.chunks.push(opus()),
                    _ => {
                        let short = next(2) == 0;
                        let z = 1 + next(if short { 40 } else { 400 }) as usize;
                        l.chunks.push(Chunk::Zeros(z));
                        l.len += z as u64;
                        continue;
                    }
                }
                if matches!(l.chunks.last(), Some(Chunk::Opus { .. })) {
                    l.len += 480;
                }
            }
            assert!(ogg_checked(&l).1.max_offset_samples < 60);
        }
        // No gaps: no silence, no trim.
        l.chunks = vec![opus(), opus()];
        l.len = 960;
        let (link, receipt) = ogg_checked(&l);
        assert_eq!((receipt.silence_samples, link.packets.len()), (0, 2));
    }
    #[test]
    fn individual_conversion_is_bounded() {
        assert_eq!(individual_steam64("[U:1:42]"), Some(76561197960265770));
        assert!(individual_steam64("[U:1:0]").is_none());
        assert!(individual_steam64("[U:2:42]").is_none());
        assert!(individual_steam64("[U:1:4294967296]").is_none());
    }
    #[test]
    fn file_list_folder_are_deduplicated() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("one.dem"), []).unwrap();
        fs::create_dir(d.path().join("nested")).unwrap();
        fs::write(d.path().join("nested/two.dem"), []).unwrap();
        fs::write(d.path().join("list.txt"), "one.dem\n# ignored\n").unwrap();
        let found = collect_inputs(
            &[d.path().to_owned()],
            Some(&d.path().join("list.txt")),
            false,
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            collect_inputs(&[d.path().to_owned()], None, true)
                .unwrap()
                .len(),
            2
        );
    }
}
