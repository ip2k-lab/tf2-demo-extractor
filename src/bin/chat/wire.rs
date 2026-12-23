//! Preserve usermessage bytes before the upstream semantic decoder loses keys.
//! Packet framing and every non-chat message still use tf-demo-parser 0.7.2.
use anyhow::Result;
use std::collections::VecDeque;
use tf_demo_parser::{
    Parse, ParserState, Stream,
    demo::{
        data::DemoTick,
        message::{Message, MessageType},
        packet::{
            Packet, PacketType,
            message::{MessagePacket, MessagePacketMeta},
        },
    },
};

#[derive(Clone)]
pub struct UserPayload {
    pub kind: u8,
    pub bytes: Vec<u8>,
    pub byte_aligned: bool,
}

pub fn next_packet<'a>(
    stream: &mut Stream<'a>,
    parser: &ParserState,
) -> Result<(Packet<'a>, VecDeque<UserPayload>)> {
    let start = stream.pos();
    let kind: PacketType = stream
        .read()
        .map_err(|_| anyhow::anyhow!("invalid packet type"))?;
    if !matches!(kind, PacketType::Message | PacketType::Signon) {
        stream.set_pos(start)?;
        return Ok((
            Packet::parse(stream, parser)
                .map_err(|_| anyhow::anyhow!("invalid non-message packet"))?,
            VecDeque::new(),
        ));
    }
    let tick: DemoTick = stream.read()?;
    let meta: MessagePacketMeta = stream.read()?;
    let length: u32 = stream.read()?;
    let mut data = stream.read_bits(length as usize * 8)?;
    let mut messages = Vec::new();
    let mut raw = VecDeque::new();
    while data.bits_left() > 6 {
        let message_type: MessageType = data
            .read()
            .map_err(|_| anyhow::anyhow!("invalid network message type"))?;
        if message_type == MessageType::Empty {
            continue;
        }
        if message_type == MessageType::UserMessage {
            let mut copy = data.clone();
            let kind: u8 = copy.read()?;
            let length = copy.read_int::<u16>(11)? as usize;
            let mut body = copy.read_bits(length)?;
            let bytes = body.read_bytes(length / 8)?.to_vec();
            raw.push_back(UserPayload {
                kind,
                bytes,
                byte_aligned: length % 8 == 0,
            });
        }
        messages.push(
            Message::from_type(message_type, &mut data, parser)
                .map_err(|_| anyhow::anyhow!("invalid network message payload"))?,
        );
    }
    // Match upstream: at most six residual bits are packet padding, not a
    // usermessage. Some authentic corpus packets leave nonzero padding bits.
    let packet = MessagePacket {
        tick,
        meta,
        messages,
    };
    Ok((
        if kind == PacketType::Signon {
            Packet::Signon(packet)
        } else {
            Packet::Message(packet)
        },
        raw,
    ))
}

pub struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub fn byte(&mut self) -> Option<u8> {
        let value = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(value)
    }
    pub fn string(&mut self) -> Option<&'a str> {
        let rest = self.data.get(self.pos..)?;
        let end = rest.iter().position(|&b| b == 0)?;
        let value = std::str::from_utf8(&rest[..end]).ok()?;
        self.pos += end + 1;
        Some(value)
    }
    pub fn done(&self) -> bool {
        self.pos == self.data.len()
    }
}
