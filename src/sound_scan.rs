//! Walks a demo's outer commands and messages, decodes every svc_Sounds
//! message with [`crate::sounds`] and tracks the `soundprecache` and
//! `downloadables` string tables needed to name what was played.
//!
//! Coordinates follow `ORDERING.md`: one-based outer command index, one-based
//! index among non-empty messages in that command, and the command's bit
//! interval in the original demo.

use crate::sounds::{self, Envelope, SoundError, SoundInfo};
use anyhow::{Context, Result, bail};
use bitbuffer::{BitError, BitRead};
use std::{cell::RefCell, rc::Rc};
use tf_demo_parser::demo::{
    data::DemoTick,
    header::Header,
    message::{Message, MessageType},
    packet::{
        Packet, PacketType,
        message::{MessagePacket, MessagePacketMeta},
        stringtable::StringTableEntry,
    },
    parser::{DemoHandler, MessageHandler},
};
use tf_demo_parser::{Demo, Parse, ParseError, ParserState};

pub const SOUND_TABLE: &str = "soundprecache";
pub const DOWNLOAD_TABLE: &str = "downloadables";

/// Current text of the two string tables, indexed by entry index.
#[derive(Debug, Default, Clone)]
pub struct Tables {
    pub soundprecache: Vec<Option<String>>,
    pub downloadables: Vec<Option<String>>,
}

impl Tables {
    fn set(table: &mut Vec<Option<String>>, index: usize, entry: &StringTableEntry) {
        if table.len() <= index {
            table.resize(index + 1, None);
        }
        if let Some(text) = &entry.text {
            table[index] = Some(text.to_string());
        }
    }

    /// Precache name for a sound, or `None` for a sentence or an index the
    /// table did not define when the message arrived.
    pub fn sound_name(&self, sound: &SoundInfo) -> Option<&str> {
        if sound.is_sentence {
            return None;
        }
        self.soundprecache
            .get(sound.sound_index as usize)
            .and_then(|name| name.as_deref())
    }

    /// Every defined downloadables entry, in table order.
    pub fn downloadable_paths(&self) -> impl Iterator<Item = &str> {
        self.downloadables.iter().flatten().map(String::as_str)
    }
}

struct TableTracker(Rc<RefCell<Tables>>);

impl MessageHandler for TableTracker {
    type Output = ();
    fn does_handle(_: MessageType) -> bool {
        false
    }
    fn handle_string_entry(
        &mut self,
        table: &str,
        index: usize,
        entry: &StringTableEntry,
        _: &ParserState,
    ) {
        let mut tables = self.0.borrow_mut();
        match table {
            SOUND_TABLE => Tables::set(&mut tables.soundprecache, index, entry),
            DOWNLOAD_TABLE => Tables::set(&mut tables.downloadables, index, entry),
            _ => {}
        }
    }
    fn into_output(self, _: &ParserState) {}
}

/// Location of one svc_Sounds message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coordinate {
    pub packet_index: u64,
    pub message_index: u32,
    pub packet_start_bit: u64,
    pub packet_end_bit: u64,
    pub message_start_bit: u64,
    pub message_end_bit: u64,
    pub demo_tick: u32,
}

pub struct SoundMessage {
    pub coordinate: Coordinate,
    pub envelope: Envelope,
    pub sounds: Result<Vec<SoundInfo>, SoundError>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScanSummary {
    pub protocol: u32,
    pub map: String,
    pub outer_commands: u64,
    pub sound_messages: u64,
    pub reliable_messages: u64,
    pub sounds: u64,
    /// `Some(tick)` when an allowed truncation ended the scan: the input
    /// stopped without a stop command or inside its final command. The tick
    /// is that of the last complete command.
    pub truncated_after_tick: Option<u32>,
}

/// True when the next command is a message or signon command whose header
/// or declared payload runs past the end of the input.
fn short_final_payload(stream: &tf_demo_parser::Stream<'_>) -> bool {
    fn short<T>(read: bitbuffer::Result<T>) -> Result<T, bool> {
        read.map_err(|error| matches!(error, BitError::NotEnoughData { .. }))
    }
    let mut probe = stream.clone();
    let header = (|| {
        let kind = short(probe.read::<PacketType>())?;
        if !matches!(kind, PacketType::Message | PacketType::Signon) {
            return Err(false);
        }
        short(probe.read::<DemoTick>())?;
        short(probe.read::<MessagePacketMeta>())?;
        short(probe.read::<u32>())
    })();
    match header {
        Ok(length) => u64::from(length) * 8 > probe.bits_left() as u64,
        Err(short) => short,
    }
}

/// Network protocol and map name from the demo header.
pub fn demo_identity(bytes: &[u8]) -> Result<(u32, String)> {
    let header = Header::read(&mut Demo::new(bytes).get_stream()).context("invalid demo header")?;
    Ok((header.protocol, header.map))
}

/// Scans one demo. `on_message` sees every svc_Sounds message in source
/// order with the tables as they stood when it arrived; returning an error
/// stops the scan. A decode failure is passed to the callback, which decides
/// whether it is fatal; the envelope length keeps later messages aligned.
pub fn scan(
    bytes: &[u8],
    allow_truncated: bool,
    mut on_message: impl FnMut(&Tables, &SoundMessage) -> Result<()>,
) -> Result<(ScanSummary, Tables)> {
    let demo = Demo::new(bytes);
    let mut stream = demo.get_stream();
    let header = Header::read(&mut stream).context("invalid demo header")?;
    if header.demo_type != "HL2DEMO" || header.version != 3 {
        bail!("unsupported demo format");
    }
    let mut summary = ScanSummary {
        protocol: header.protocol,
        map: header.map.clone(),
        ..ScanSummary::default()
    };
    let tables = Rc::new(RefCell::new(Tables::default()));
    let mut handler = DemoHandler::parse_all_with_analyser(TableTracker(tables.clone()));
    handler.handle_header(&header);
    let mut last_complete_tick = None;
    loop {
        let ends_early = stream.bits_left() < 8 || short_final_payload(&stream);
        if ends_early && allow_truncated {
            let Some(tick) = last_complete_tick else {
                bail!("no complete command before truncated input")
            };
            summary.truncated_after_tick = Some(tick);
            break;
        }
        if stream.bits_left() < 8 {
            bail!("incomplete demo; stop command required")
        }
        let start = stream.pos() as u64;
        let packet_type: PacketType = stream.read()?;
        summary.outer_commands += 1;
        let packet_index = summary.outer_commands;
        if !matches!(packet_type, PacketType::Signon | PacketType::Message) {
            stream.set_pos(start as usize)?;
            let packet = match Packet::parse(&mut stream, &handler.state_handler) {
                Ok(packet) => packet,
                Err(ParseError::ReadError(BitError::NotEnoughData { .. }))
                    if allow_truncated && last_complete_tick.is_some() =>
                {
                    summary.truncated_after_tick = last_complete_tick;
                    break;
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("command {packet_index}"));
                }
            };
            let stopped = matches!(packet, Packet::Stop(_));
            let tick = u32::from(packet.tick());
            handler
                .handle_packet(packet)
                .with_context(|| format!("state update in command {packet_index}"))?;
            if stopped {
                break;
            }
            last_complete_tick = Some(tick);
            continue;
        }
        let tick: DemoTick = stream.read()?;
        let meta: MessagePacketMeta = stream.read()?;
        let length: u32 = stream.read()?;
        let mut data = stream
            .read_bits(length as usize * 8)
            .with_context(|| format!("payload of command {packet_index}"))?;
        let end = stream.pos() as u64;
        let payload_start = end - u64::from(length) * 8;
        let mut message_index = 0u32;
        while data.bits_left() > 6 {
            let message_start = payload_start + data.pos() as u64;
            let kind: MessageType = data.read()?;
            if kind != MessageType::Empty {
                message_index += 1;
            }
            if kind == MessageType::ParseSounds {
                let envelope = sounds::read_envelope(&mut data)
                    .with_context(|| format!("sound envelope in command {packet_index}"))?;
                let mut payload = data
                    .read_bits(envelope.payload_bits as usize)
                    .with_context(|| format!("sound payload in command {packet_index}"))?;
                let decoded =
                    sounds::decode(&mut payload, envelope.count as usize, header.protocol);
                summary.sound_messages += 1;
                summary.reliable_messages += u64::from(envelope.reliable);
                if let Ok(list) = &decoded {
                    summary.sounds += list.len() as u64;
                }
                let message = SoundMessage {
                    coordinate: Coordinate {
                        packet_index,
                        message_index,
                        packet_start_bit: start,
                        packet_end_bit: end,
                        message_start_bit: message_start,
                        message_end_bit: payload_start + data.pos() as u64,
                        demo_tick: u32::from(tick),
                    },
                    envelope,
                    sounds: decoded,
                };
                on_message(&tables.borrow(), &message)?;
                continue;
            }
            let message = Message::from_type(kind, &mut data, &handler.state_handler)
                .with_context(|| format!("message {kind:?} in command {packet_index}"))?;
            handler
                .handle_packet(Packet::Message(MessagePacket {
                    tick,
                    meta: meta.clone(),
                    messages: vec![message],
                }))
                .with_context(|| format!("state update in command {packet_index}"))?;
        }
        last_complete_tick = Some(u32::from(tick));
    }
    drop(handler);
    let tables = Rc::try_unwrap(tables)
        .map(RefCell::into_inner)
        .unwrap_or_else(|shared| shared.borrow().clone());
    Ok((summary, tables))
}
