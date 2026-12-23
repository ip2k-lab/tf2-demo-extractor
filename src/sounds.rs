//! Exact decoder for Source `svc_Sounds` payloads (network message type 17).
//!
//! The interface is deliberately limited to a little-endian bit reader, the
//! sound count carried in the message header and the demo network protocol,
//! so the module can later move into its own crate without other extractor
//! types.
//!
//! Wire model, written for this project from observation of public demos:
//! each sound is a delta against the previous sound of the same message, and
//! the first sound is a delta against [`SoundInfo::DEFAULT`]. Every field is
//! preceded by a "changed" bit. A sound whose effective flags are exactly
//! `STOP` carries no playback fields; those fields reset to the stop values
//! before the next sound inherits them. Decoding a payload must consume every
//! bit: a short or long payload is an error, never a silent skip.

use bitbuffer::{BitReadStream, LittleEndian};
use std::fmt;

pub type Reader<'a> = BitReadStream<'a, LittleEndian>;

/// `flags` value that marks a stop request without playback fields.
pub const FLAG_STOP: u32 = 1 << 2;
/// Named sound flag bits, in wire order from bit 0.
pub const FLAG_NAMES: [&str; 11] = [
    "change_volume",
    "change_pitch",
    "stop",
    "spawning",
    "delay",
    "stop_looping",
    "speaker",
    "should_pause",
    "ignore_phonemes",
    "ignore_name",
    "do_not_overwrite_existing_on_channel",
];
/// Lowest and highest network protocol this decoder has layouts for.
pub const MIN_PROTOCOL: u32 = 15;
pub const MAX_PROTOCOL: u32 = 24;

const EDICT_BITS: u32 = 11;
const SHORT_ENTITY_BITS: u32 = 5;
const CHANNEL_BITS: u32 = 3;
const SEQUENCE_BITS: u32 = 10;
const VOLUME_BITS: u32 = 7;
const SOUNDLEVEL_BITS: u32 = 9;
const PITCH_BITS: u32 = 8;
const DSP_BITS: u32 = 8;
const DELAY_BITS: u32 = 13;
const SPEAKER_BITS: u32 = EDICT_BITS + 1;
/// Origin axes are sent as signed multiples of [`ORIGIN_SCALE`] units.
const ORIGIN_BITS: u32 = 12;
pub const ORIGIN_SCALE: i32 = 8;
/// Wire delay value meaning "no delay"; see [`SoundInfo::delay_ms`].
const DELAY_ZERO_RAW: i32 = 100;

/// Field widths that vary with the network protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub sound_index_bits: u32,
    pub flag_bits: u32,
    pub special_dsp: bool,
}

impl Layout {
    pub fn for_protocol(protocol: u32) -> Result<Self, SoundError> {
        if !(MIN_PROTOCOL..=MAX_PROTOCOL).contains(&protocol) {
            return Err(SoundError::UnsupportedProtocol(protocol));
        }
        Ok(Layout {
            sound_index_bits: if protocol > 22 { 14 } else { 13 },
            flag_bits: if protocol > 18 { 11 } else { 9 },
            special_dsp: protocol > 21,
        })
    }
}

/// One fully resolved sound after applying its delta. Integer fields keep
/// their wire values so the record is exact; helper methods derive units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SoundInfo {
    pub entity_index: u32,
    /// Precache index, or a sentence index when `is_sentence` is set.
    pub sound_index: u32,
    pub flags: u32,
    pub channel: u32,
    pub is_ambient: bool,
    pub is_sentence: bool,
    pub sequence: u32,
    /// Wire volume in 1/127 steps (127 = full volume).
    pub volume_raw: u32,
    /// Sound level in decibels (the attenuation basis).
    pub soundlevel: u32,
    pub pitch: u32,
    pub special_dsp: u32,
    /// Signed wire delay; see [`SoundInfo::delay_ms`].
    pub delay_raw: i32,
    /// Origin in wire steps; multiply by [`ORIGIN_SCALE`] for world units.
    pub origin_raw: [i32; 3],
    pub speaker_entity: i32,
}

impl SoundInfo {
    /// Values a message's first sound is a delta against.
    pub const DEFAULT: SoundInfo = SoundInfo {
        entity_index: 0,
        sound_index: 0,
        flags: 0,
        channel: 6,
        is_ambient: false,
        is_sentence: false,
        sequence: 0,
        volume_raw: 127,
        soundlevel: 75,
        pitch: 100,
        special_dsp: 0,
        delay_raw: DELAY_ZERO_RAW,
        origin_raw: [0; 3],
        speaker_entity: -1,
    };

    pub fn is_stop(&self) -> bool {
        self.flags == FLAG_STOP
    }

    /// Delay in milliseconds relative to the message's arrival. Negative wire
    /// values are stored at a tenth of their magnitude.
    pub fn delay_ms(&self) -> i32 {
        let raw = if self.delay_raw < 0 {
            self.delay_raw * 10
        } else {
            self.delay_raw
        };
        raw - DELAY_ZERO_RAW
    }

    /// Origin in world units (exact: the wire carries multiples of 8).
    pub fn origin(&self) -> [i32; 3] {
        self.origin_raw.map(|axis| axis * ORIGIN_SCALE)
    }

    pub fn flag_names(&self) -> Vec<&'static str> {
        FLAG_NAMES
            .iter()
            .enumerate()
            .filter(|(bit, _)| self.flags & (1 << bit) != 0)
            .map(|(_, name)| *name)
            .collect()
    }

    fn clear_stop_fields(&mut self) {
        self.volume_raw = 0;
        self.soundlevel = 0;
        self.pitch = 100;
        self.special_dsp = 0;
        self.delay_raw = DELAY_ZERO_RAW;
        self.sequence = 0;
        self.origin_raw = [0; 3];
        self.speaker_entity = -1;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoundError {
    UnsupportedProtocol(u32),
    /// The payload ended inside sound `index` (zero-based).
    Truncated {
        index: usize,
    },
    /// All sounds decoded but `remaining` payload bits were left over.
    TrailingBits {
        remaining: usize,
    },
    /// A message declared zero sounds.
    Empty,
}

impl fmt::Display for SoundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SoundError::UnsupportedProtocol(p) => write!(f, "unsupported network protocol {p}"),
            SoundError::Truncated { index } => write!(f, "sound payload ends inside sound {index}"),
            SoundError::TrailingBits { remaining } => {
                write!(f, "sound payload has {remaining} unconsumed bits")
            }
            SoundError::Empty => write!(f, "sound message declares no sounds"),
        }
    }
}

impl std::error::Error for SoundError {}

/// The svc_Sounds envelope that precedes the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    pub reliable: bool,
    pub count: u32,
    pub payload_bits: u32,
}

/// Reads the envelope after the 6-bit message type: a reliable message holds
/// one sound and an 8-bit length; an unreliable one an 8-bit count and a
/// 16-bit length.
pub fn read_envelope(reader: &mut Reader<'_>) -> bitbuffer::Result<Envelope> {
    let reliable = reader.read_bool()?;
    let (count, payload_bits) = if reliable {
        (1, reader.read_int::<u32>(8)?)
    } else {
        (reader.read_int::<u32>(8)?, reader.read_int::<u32>(16)?)
    };
    Ok(Envelope {
        reliable,
        count,
        payload_bits,
    })
}

/// Decodes exactly `count` sounds from `payload`, which must hold only the
/// message payload: every remaining bit must be consumed.
pub fn decode(
    payload: &mut Reader<'_>,
    count: usize,
    protocol: u32,
) -> Result<Vec<SoundInfo>, SoundError> {
    let layout = Layout::for_protocol(protocol)?;
    if count == 0 {
        return Err(SoundError::Empty);
    }
    // A message holds at most 255 sounds; never trust `count` for allocation.
    let mut sounds = Vec::with_capacity(count.min(255));
    let mut previous = SoundInfo::DEFAULT;
    for index in 0..count {
        let sound =
            read_delta(payload, &previous, layout).map_err(|_| SoundError::Truncated { index })?;
        sounds.push(sound);
        previous = sound;
    }
    match payload.bits_left() {
        0 => Ok(sounds),
        remaining => Err(SoundError::TrailingBits { remaining }),
    }
}

fn changed_uint(r: &mut Reader<'_>, bits: u32, previous: u32) -> bitbuffer::Result<u32> {
    if r.read_bool()? {
        r.read_int::<u32>(bits as usize)
    } else {
        Ok(previous)
    }
}

fn signed(r: &mut Reader<'_>, bits: u32) -> bitbuffer::Result<i32> {
    let raw = r.read_int::<u32>(bits as usize)?;
    let shift = 32 - bits;
    Ok(((raw << shift) as i32) >> shift)
}

fn read_delta(
    r: &mut Reader<'_>,
    previous: &SoundInfo,
    layout: Layout,
) -> bitbuffer::Result<SoundInfo> {
    let mut s = *previous;
    if r.read_bool()? {
        let short = r.read_bool()?;
        s.entity_index =
            r.read_int::<u32>(if short { SHORT_ENTITY_BITS } else { EDICT_BITS } as usize)?;
    }
    s.sound_index = changed_uint(r, layout.sound_index_bits, s.sound_index)?;
    s.flags = changed_uint(r, layout.flag_bits, s.flags)?;
    s.channel = changed_uint(r, CHANNEL_BITS, s.channel)?;
    s.is_ambient = r.read_bool()?;
    s.is_sentence = r.read_bool()?;
    if s.is_stop() {
        s.clear_stop_fields();
        return Ok(s);
    }
    if r.read_bool()? {
        // Same sequence number as the previous sound.
    } else if r.read_bool()? {
        s.sequence = s.sequence.wrapping_add(1);
    } else {
        s.sequence = r.read_int::<u32>(SEQUENCE_BITS as usize)?;
    }
    s.volume_raw = changed_uint(r, VOLUME_BITS, s.volume_raw)?;
    s.soundlevel = changed_uint(r, SOUNDLEVEL_BITS, s.soundlevel)?;
    s.pitch = changed_uint(r, PITCH_BITS, s.pitch)?;
    if layout.special_dsp {
        s.special_dsp = changed_uint(r, DSP_BITS, s.special_dsp)?;
    }
    if r.read_bool()? {
        s.delay_raw = signed(r, DELAY_BITS)?;
    }
    for axis in 0..3 {
        if r.read_bool()? {
            s.origin_raw[axis] = signed(r, ORIGIN_BITS)?;
        }
    }
    if r.read_bool()? {
        s.speaker_entity = signed(r, SPEAKER_BITS)?;
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitbuffer::{BitReadBuffer, BitWriteStream};

    fn reader(bytes: &[u8], bits: usize) -> Reader<'_> {
        let mut stream = BitReadStream::new(BitReadBuffer::new(bytes, LittleEndian));
        stream.read_bits(bits).unwrap()
    }

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    struct Golden {
        name: &'static str,
        protocol: u32,
        bits: usize,
        hex: &'static str,
        sounds: &'static [SoundInfo],
    }

    #[allow(clippy::too_many_arguments)]
    const fn s(
        entity_index: u32,
        sound_index: u32,
        flags: u32,
        channel: u32,
        is_ambient: bool,
        sequence: u32,
        volume_raw: u32,
        soundlevel: u32,
        pitch: u32,
        origin_raw: [i32; 3],
    ) -> SoundInfo {
        SoundInfo {
            entity_index,
            sound_index,
            flags,
            channel,
            is_ambient,
            is_sentence: false,
            sequence,
            volume_raw,
            soundlevel,
            pitch,
            special_dsp: 0,
            delay_raw: DELAY_ZERO_RAW,
            origin_raw,
            speaker_entity: -1,
        }
    }

    /// Exact payload bits of real svc_Sounds messages from public fixtures
    /// (sound payload only: no player data), with independently checked
    /// precache names noted where relevant.
    const GOLDEN: &[Golden] = &[
        // tf-demo-parser test_data/small.dem: ambient loop (precache entry
        // 5356 there is an ambient wind sound) with spawning flags.
        Golden {
            name: "small",
            protocol: 24,
            bits: 105,
            hex: "95233b75011a1b0aceff41180400",
            sounds: &[s(229, 5356, 11, 6, true, 0, 88, 80, 100, [-13, 131, 65])],
        },
        // stvtf tests/fixtures/ctf_ballin_sky.dem: short (5-bit) entity index.
        Golden {
            name: "short_entity",
            protocol: 24,
            bits: 95,
            hex: "8b7d9a0195f582ca3ff81f00",
            sounds: &[s(2, 6781, 0, 1, false, 810, 127, 94, 100, [-54, -63, 7])],
        },
        // stvtf tests/fixtures/ctf_ballin_sky.dem: six deltas, including
        // unchanged and incremented sequence numbers and inherited origins.
        Golden {
            name: "sequence_step",
            protocol: 24,
            bits: 393,
            hex: "8bb081849a058008100f160003354d95001e6103093a0b0021400260a0a6a912c0246c20290084fe88bf005c8020f24b0000",
            sounds: &[
                s(2, 432, 0, 4, false, 821, 127, 0, 100, [8, 120, 5]),
                s(2, 6785, 0, 6, false, 821, 127, 74, 100, [8, 120, 5]),
                s(3, 432, 0, 4, false, 826, 127, 0, 100, [16, 120, 4]),
                s(3, 6785, 0, 6, false, 826, 127, 74, 100, [16, 120, 4]),
                s(4, 432, 0, 4, false, 826, 127, 0, 100, [-48, -120, 5]),
                s(5, 432, 0, 4, false, 827, 127, 0, 100, [-56, -120, 4]),
            ],
        },
        // tf-demo-parser test_data/protocol23.dem: protocol 23 layout.
        Golden {
            name: "protocol23",
            protocol: 23,
            bits: 216,
            hex: "870480042767827946db38f521c00cfc138d7391edb10080ff9601",
            sounds: &[
                s(1, 4, 0, 4, false, 590, 25, 96, 103, [438, -173, 16]),
                s(12, 4, 0, 4, false, 590, 63, 96, 104, [371, -148, 16]),
                s(12, 5, 0, 4, false, 590, 127, 96, 101, [371, -148, 16]),
            ],
        },
    ];

    #[test]
    fn golden_public_fixture_messages_decode_exactly() {
        for g in GOLDEN {
            let bytes = unhex(g.hex);
            let decoded = decode(&mut reader(&bytes, g.bits), g.sounds.len(), g.protocol)
                .unwrap_or_else(|e| panic!("{}: {e}", g.name));
            assert_eq!(decoded, g.sounds, "{}", g.name);
            // One bit fewer or one more must be rejected, never skipped.
            assert!(decode(&mut reader(&bytes, g.bits - 1), g.sounds.len(), g.protocol).is_err());
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(
                decode(&mut reader(&longer, g.bits + 1), g.sounds.len(), g.protocol),
                Err(SoundError::TrailingBits { remaining: 1 }),
                "{}",
                g.name
            );
        }
        assert_eq!(GOLDEN[0].sounds[0].origin(), [-104, 1048, 520]);
        assert_eq!(
            GOLDEN[0].sounds[0].flag_names(),
            ["change_volume", "change_pitch", "spawning"]
        );
    }

    /// Test-only writer for the same wire model, used to exercise fields
    /// public fixtures never set (delay, speaker, DSP, sentence, stop chains).
    fn encode(sounds: &[SoundInfo], protocol: u32) -> (Vec<u8>, usize) {
        let layout = Layout::for_protocol(protocol).unwrap();
        let mut bytes = Vec::new();
        let bits = {
            let mut w = BitWriteStream::new(&mut bytes, LittleEndian);
            let mut previous = SoundInfo::DEFAULT;
            let uint = |w: &mut BitWriteStream<LittleEndian>, value: u32, old: u32, bits: u32| {
                w.write_bool(value != old).unwrap();
                if value != old {
                    w.write_int(value, bits as usize).unwrap();
                }
            };
            let sint = |w: &mut BitWriteStream<LittleEndian>, value: i32, old: i32, bits: u32| {
                w.write_bool(value != old).unwrap();
                if value != old {
                    w.write_int(value as u32 & ((1u32 << bits) - 1), bits as usize)
                        .unwrap();
                }
            };
            for s in sounds {
                w.write_bool(s.entity_index != previous.entity_index)
                    .unwrap();
                if s.entity_index != previous.entity_index {
                    let short = s.entity_index < 32;
                    w.write_bool(short).unwrap();
                    let bits = if short { SHORT_ENTITY_BITS } else { EDICT_BITS };
                    w.write_int(s.entity_index, bits as usize).unwrap();
                }
                uint(
                    &mut w,
                    s.sound_index,
                    previous.sound_index,
                    layout.sound_index_bits,
                );
                uint(&mut w, s.flags, previous.flags, layout.flag_bits);
                uint(&mut w, s.channel, previous.channel, CHANNEL_BITS);
                w.write_bool(s.is_ambient).unwrap();
                w.write_bool(s.is_sentence).unwrap();
                if !s.is_stop() {
                    if s.sequence == previous.sequence {
                        w.write_bool(true).unwrap();
                    } else if s.sequence == previous.sequence + 1 {
                        w.write_bool(false).unwrap();
                        w.write_bool(true).unwrap();
                    } else {
                        w.write_int(0u8, 2).unwrap();
                        w.write_int(s.sequence, SEQUENCE_BITS as usize).unwrap();
                    }
                    uint(&mut w, s.volume_raw, previous.volume_raw, VOLUME_BITS);
                    uint(&mut w, s.soundlevel, previous.soundlevel, SOUNDLEVEL_BITS);
                    uint(&mut w, s.pitch, previous.pitch, PITCH_BITS);
                    if layout.special_dsp {
                        uint(&mut w, s.special_dsp, previous.special_dsp, DSP_BITS);
                    }
                    sint(&mut w, s.delay_raw, previous.delay_raw, DELAY_BITS);
                    for axis in 0..3 {
                        sint(
                            &mut w,
                            s.origin_raw[axis],
                            previous.origin_raw[axis],
                            ORIGIN_BITS,
                        );
                    }
                    sint(
                        &mut w,
                        s.speaker_entity,
                        previous.speaker_entity,
                        SPEAKER_BITS,
                    );
                }
                previous = *s;
            }
            w.bit_len()
        };
        (bytes, bits)
    }

    #[test]
    fn rare_fields_and_stop_chains_round_trip() {
        let delayed = SoundInfo {
            entity_index: 1500,
            sound_index: 16_000,
            flags: 0b100_0101_0001,
            channel: 7,
            is_sentence: true,
            sequence: 1023,
            special_dsp: 255,
            delay_raw: -50,
            origin_raw: [-2048, 2047, 0],
            speaker_entity: 2047,
            ..SoundInfo::DEFAULT
        };
        assert_eq!(delayed.delay_ms(), -600);
        let stop = SoundInfo {
            flags: FLAG_STOP,
            volume_raw: 0,
            soundlevel: 0,
            pitch: 100,
            special_dsp: 0,
            delay_raw: DELAY_ZERO_RAW,
            sequence: 0,
            origin_raw: [0; 3],
            speaker_entity: -1,
            ..delayed
        };
        // After a stop, unchanged playback fields (DSP included) inherit the
        // cleared values; a non-zero DSP needs its own changed bit.
        let after_stop = SoundInfo {
            flags: 0,
            sequence: 1,
            volume_raw: 0,
            ..stop
        };
        let speaker = SoundInfo {
            entity_index: 3,
            speaker_entity: -2048,
            delay_raw: 4095,
            special_dsp: 7,
            ..after_stop
        };
        let chain = [delayed, stop, after_stop, speaker];
        for protocol in [24, 23, 22, 21, 18] {
            let mut chain = chain;
            let layout = Layout::for_protocol(protocol).unwrap();
            for sound in &mut chain {
                sound.sound_index &= (1 << layout.sound_index_bits) - 1;
                sound.flags &= (1 << layout.flag_bits) - 1;
                if !layout.special_dsp {
                    sound.special_dsp = 0;
                }
            }
            let is_stop = chain[1].is_stop();
            let (bytes, bits) = encode(&chain, protocol);
            let decoded = decode(&mut reader(&bytes, bits), chain.len(), protocol).unwrap();
            assert!(is_stop);
            assert_eq!(decoded, chain, "protocol {protocol}");
        }
        assert_eq!(speaker.delay_ms(), 3995);
    }

    #[test]
    fn malformed_payloads_are_errors() {
        assert_eq!(decode(&mut reader(&[0], 0), 0, 24), Err(SoundError::Empty));
        assert_eq!(
            decode(&mut reader(&[0], 0), 1, 25),
            Err(SoundError::UnsupportedProtocol(25))
        );
        // An absurd count is a truncation error, not an allocation panic.
        assert_eq!(
            decode(&mut reader(&[0; 4], 32), usize::MAX, 24),
            Err(SoundError::Truncated { index: 1 })
        );
        let (bytes, bits) = encode(&[SoundInfo::DEFAULT, SoundInfo::DEFAULT], 24);
        assert_eq!(
            decode(&mut reader(&bytes, bits), 3, 24),
            Err(SoundError::Truncated { index: 2 })
        );
        assert_eq!(
            decode(&mut reader(&bytes, bits), 1, 24),
            Err(SoundError::TrailingBits {
                remaining: bits / 2
            })
        );
    }

    #[test]
    fn envelope_layouts() {
        let mut bytes = Vec::new();
        {
            let mut w = BitWriteStream::new(&mut bytes, LittleEndian);
            w.write_bool(true).unwrap();
            w.write_int(105u8, 8).unwrap();
            w.write_bool(false).unwrap();
            w.write_int(3u8, 8).unwrap();
            w.write_int(393u16, 16).unwrap();
        }
        let mut r = reader(&bytes, 34);
        let reliable = Envelope {
            reliable: true,
            count: 1,
            payload_bits: 105,
        };
        let unreliable = Envelope {
            reliable: false,
            count: 3,
            payload_bits: 393,
        };
        assert_eq!(read_envelope(&mut r).unwrap(), reliable);
        assert_eq!(read_envelope(&mut r).unwrap(), unreliable);
    }
}
