//! Steam voice wrapper framing, written for this project from the observed wire format.
//!
//! Layout (all integers little-endian):
//! `steam_id: u64`, then commands until the trailer, then `crc32: u32` (IEEE,
//! reflected, over every preceding byte including the Steam ID).
//! Commands are one type byte followed by a type-specific body:
//! * `0` silence: `u16` sample count at the current rate;
//! * `6` Opus PLC block: `u16` byte length, then that many bytes of
//!   [`OpusPlcItem`] records (`u16` frame length, `u16` sequence, frame bytes;
//!   a length of `0xFFFF` is a decoder reset marker with no sequence);
//! * `11` sample rate: `u16` Hz.
//!
//! Every other type is reported as [`CommandError::UnknownType`]; the remainder
//! of the wrapper is then unframed and the iterator stops. The interface is
//! byte slices only, so it can move to its own crate without this extractor.

/// Steam ID plus CRC trailer.
pub const MIN_WRAPPER_BYTES: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Shorter than a Steam ID and CRC trailer.
    TooShort { len: usize },
    /// The CRC trailer disagrees with the computed CRC; nothing was parsed.
    CrcMismatch { expected: u32, computed: u32 },
}
impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort { len } => write!(f, "Steam voice wrapper too short: {len} bytes"),
            Self::CrcMismatch { expected, computed } => write!(
                f,
                "Steam voice CRC mismatch: trailer {expected:08x}, computed {computed:08x}"
            ),
        }
    }
}
impl std::error::Error for FrameError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandError {
    UnknownType { ty: u8, offset: usize },
    Truncated { offset: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    Silence(u16),
    SampleRate(u16),
    OpusPlc(&'a [u8]),
}

/// A CRC-verified wrapper. Commands are framed lazily.
#[derive(Clone, Copy, Debug)]
pub struct SteamVoice<'a> {
    pub steam_id: u64,
    body: &'a [u8],
}

impl<'a> SteamVoice<'a> {
    /// Verify the CRC trailer and split off the Steam ID.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FrameError> {
        if bytes.len() < MIN_WRAPPER_BYTES {
            return Err(FrameError::TooShort { len: bytes.len() });
        }
        let (covered, trailer) = bytes.split_at(bytes.len() - 4);
        let expected = u32::from_le_bytes(trailer.try_into().unwrap());
        let computed = crc32(covered);
        if expected != computed {
            return Err(FrameError::CrcMismatch { expected, computed });
        }
        Ok(Self {
            steam_id: u64::from_le_bytes(covered[..8].try_into().unwrap()),
            body: &covered[8..],
        })
    }
    pub fn commands(&self) -> Commands<'a> {
        Commands {
            rest: self.body,
            offset: 8,
            done: false,
        }
    }
}

pub struct Commands<'a> {
    rest: &'a [u8],
    offset: usize,
    done: bool,
}
impl<'a> Iterator for Commands<'a> {
    type Item = Result<Command<'a>, CommandError>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.rest.is_empty() {
            return None;
        }
        let at = self.offset;
        let fail = |s: &mut Self, e| {
            s.done = true;
            Some(Err(e))
        };
        let ty = self.rest[0];
        if !matches!(ty, 0 | 6 | 11) {
            return fail(self, CommandError::UnknownType { ty, offset: at });
        }
        let Some(value) = self.rest.get(1..3) else {
            return fail(self, CommandError::Truncated { offset: at });
        };
        let value = u16::from_le_bytes([value[0], value[1]]);
        let command = match ty {
            0 => {
                self.rest = &self.rest[3..];
                Command::Silence(value)
            }
            11 => {
                self.rest = &self.rest[3..];
                Command::SampleRate(value)
            }
            _ => {
                let end = 3 + value as usize;
                let Some(block) = self.rest.get(3..end) else {
                    return fail(self, CommandError::Truncated { offset: at });
                };
                self.rest = &self.rest[end..];
                Command::OpusPlc(block)
            }
        };
        self.offset = at
            + match command {
                Command::Silence(_) | Command::SampleRate(_) => 3,
                Command::OpusPlc(b) => 3 + b.len(),
            };
        Some(Ok(command))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpusPlcItem<'a> {
    /// One Opus packet with the sender's 16-bit sequence number.
    Frame { seq: u16, data: &'a [u8] },
    /// The decoder must be reset; carries no sequence number.
    Reset,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlcError {
    /// The block ends inside a record header or frame.
    Truncated,
}

/// Iterate the records of one Opus PLC block. Stops after the first error.
pub fn opus_plc_items(block: &[u8]) -> OpusPlcItems<'_> {
    OpusPlcItems {
        rest: block,
        done: false,
    }
}
pub struct OpusPlcItems<'a> {
    rest: &'a [u8],
    done: bool,
}
impl<'a> Iterator for OpusPlcItems<'a> {
    type Item = Result<OpusPlcItem<'a>, PlcError>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.rest.is_empty() {
            return None;
        }
        let Some(len) = self.rest.get(..2) else {
            self.done = true;
            return Some(Err(PlcError::Truncated));
        };
        let len = u16::from_le_bytes([len[0], len[1]]);
        if len == u16::MAX {
            self.rest = &self.rest[2..];
            return Some(Ok(OpusPlcItem::Reset));
        }
        let Some(seq) = self.rest.get(2..4) else {
            self.done = true;
            return Some(Err(PlcError::Truncated));
        };
        let seq = u16::from_le_bytes([seq[0], seq[1]]);
        let Some(data) = self.rest.get(4..4 + len as usize) else {
            self.done = true;
            return Some(Err(PlcError::Truncated));
        };
        self.rest = &self.rest[4 + len as usize..];
        Some(Ok(OpusPlcItem::Frame { seq, data }))
    }
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
static CRC_TABLE: [u32; 256] = crc_table();

/// CRC-32/ISO-HDLC (zlib, PNG, Ethernet).
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// Build a wrapper around `body` for tests and fixtures.
pub fn wrap(steam_id: u64, body: &[u8]) -> Vec<u8> {
    let mut v = steam_id.to_le_bytes().to_vec();
    v.extend_from_slice(body);
    let crc = crc32(&v);
    v.extend(crc.to_le_bytes());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
    #[test]
    fn short_and_crc_mismatch_are_explicit_errors() {
        assert_eq!(
            SteamVoice::parse(&[0; 11]).unwrap_err(),
            FrameError::TooShort { len: 11 }
        );
        let mut w = wrap(7, &[11, 0xC0, 0x5D]);
        let last = w.len() - 1;
        w[last] ^= 1;
        assert!(matches!(
            SteamVoice::parse(&w),
            Err(FrameError::CrcMismatch { .. })
        ));
        let mut w = wrap(7, &[11, 0xC0, 0x5D]);
        w[0] ^= 1; // the Steam ID is covered by the CRC
        assert!(SteamVoice::parse(&w).is_err());
        assert!(
            FrameError::CrcMismatch {
                expected: 1,
                computed: 2
            }
            .to_string()
            .contains("CRC mismatch")
        );
    }
    #[test]
    fn commands_and_plc_records_frame() {
        let mut body = vec![11, 0xC0, 0x5D, 0, 0x10, 0];
        let mut block = 3u16.to_le_bytes().to_vec();
        block.extend(9u16.to_le_bytes());
        block.extend([1, 2, 3]);
        block.extend(u16::MAX.to_le_bytes());
        body.push(6);
        body.extend((block.len() as u16).to_le_bytes());
        body.extend(&block);
        let w = wrap(0x0110_0001_0000_0042, &body);
        let v = SteamVoice::parse(&w).unwrap();
        assert_eq!(v.steam_id, 0x0110_0001_0000_0042);
        let c: Vec<_> = v.commands().collect::<Result<_, _>>().unwrap();
        assert_eq!(
            c,
            vec![
                Command::SampleRate(24_000),
                Command::Silence(16),
                Command::OpusPlc(&block)
            ]
        );
        let items: Vec<_> = opus_plc_items(&block).collect::<Result<_, _>>().unwrap();
        assert_eq!(
            items,
            vec![
                OpusPlcItem::Frame {
                    seq: 9,
                    data: &[1, 2, 3]
                },
                OpusPlcItem::Reset
            ]
        );
    }
    #[test]
    fn unknown_and_truncated_commands_stop_iteration() {
        let w = wrap(1, &[0, 4, 0, 0xFE, 1, 2, 0, 1, 0]);
        let c: Vec<_> = SteamVoice::parse(&w).unwrap().commands().collect();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0], Ok(Command::Silence(4)));
        assert_eq!(
            c[1],
            Err(CommandError::UnknownType {
                ty: 0xFE,
                offset: 11
            })
        );
        let w = wrap(1, &[6, 9, 0, 1]);
        let c: Vec<_> = SteamVoice::parse(&w).unwrap().commands().collect();
        assert_eq!(c, vec![Err(CommandError::Truncated { offset: 8 })]);
        let w = wrap(1, &[0, 4]);
        assert_eq!(
            SteamVoice::parse(&w).unwrap().commands().next(),
            Some(Err(CommandError::Truncated { offset: 8 }))
        );
        for bad in [&[1u8][..], &[5, 0, 1, 0], &[2, 0, 1, 0, 9]] {
            let got: Vec<_> = opus_plc_items(bad).collect();
            assert_eq!(got.last(), Some(&Err(PlcError::Truncated)));
        }
    }
}
