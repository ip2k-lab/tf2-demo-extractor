//! End-of-input classification for every demo command loop: the gameplay and
//! native-audit passes of `tf2-gameplay`, `tf2-chat` and `tf2-order`. It reads only the outer command frame, never a payload. Never
//! parse or commit any portion of an incomplete command.
//!
//! Every command frame is fixed-size or length-prefixed: Signon/Message are
//! type, tick, 84-byte meta, u32 length, payload; SyncTick is type, tick;
//! ConsoleCmd/DataTables/StringTables are type, tick, u32 length, payload;
//! UserCmd is type, tick, sequence, u32 length, payload; Stop is type and a
//! 24-bit tick. A frame "fits" when its header and declared payload end at or
//! before the end of input, so a partial frame can only be the final one.
//!
//! A partial frame cannot show whether missing bytes or a corrupted length
//! field put its end past the input. The length bound narrows that: a frame
//! whose declared payload runs past the end of input and is longer than
//! `MAX_FRAME_BYTES` is corruption, never a missing tail. The bound is about
//! 5.7x the longest command in a sample of real demos (848 demos, outer
//! frames walked: StringTables 727,264 B, DataTables 183,901, Signon 154,157,
//! Message 72,143; no ConsoleCmd or UserCmd). Every real truncation in that
//! sample ends inside a frame declaring at most 696,379 B, or inside a
//! header. What the bound does not catch: a corrupted length at or below it
//! that also runs past the end of input still reads as truncated, so at most
//! `MAX_FRAME_BYTES` of a complete demo can be lost that way, and only from
//! its last frame's start onwards.
//!
//! States x events, checked before each command at a command boundary
//! (`allow` = `--allow-truncated`; condition mode is the gameplay pass with
//! the condition collector on and behaves identically; the collector sees
//! complete commands only):
//!
//! | state \ event | Stop fits | end of input at boundary | partial final frame, declared length <= bound | partial final frame, declared length > bound | frame fits, parses | frame fits, malformed | unknown type |
//! |---|---|---|---|---|---|---|---|
//! | no complete command yet, allow | done, complete | error: no complete command | error: no complete command | error: overlong frame | next state below | error (gameplay first tries capture recovery) | error |
//! | after a complete command, allow | done, complete | done, truncated at the last complete command tick | done, truncated at the last complete command tick | error: overlong frame | stay | error, whether or not more data follows | error |
//! | either, no allow | done, complete | error | error | error | stay / next | error | error |
//!
//! "Truncated" output keeps only complete commands, with `completeness`
//! `truncated` and `last_certain_tick` = the tick of the last complete
//! non-Stop command; every binary computes the same tick, which `tf2-order`
//! checks across families.
use tf_demo_parser::{Stream, demo::packet::PacketType};

/// Outer command frame at a command boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    /// A whole frame (or an unknown type byte, left to the parser) starts here.
    Fits,
    /// No bits remain: the input ended at a command boundary without Stop.
    EndOfInput,
    /// The input ends inside this command's header or declared payload.
    Partial,
    /// The declared payload runs past the end of input and is longer than
    /// `MAX_FRAME_BYTES`: a corrupted length, not a missing tail.
    Overlong(u32),
}

/// Longest declared payload a partial final frame may have.
pub const MAX_FRAME_BYTES: u32 = 4 << 20;

const TICK_BITS: usize = 32;
const MESSAGE_META_BITS: usize = 84 * 8;
const LENGTH_BITS: usize = 32;

pub fn frame(stream: &Stream<'_>) -> Frame {
    let mut probe = stream.clone();
    let left = probe.bits_left();
    if left == 0 {
        return Frame::EndOfInput;
    }
    if left < 8 {
        return Frame::Partial;
    }
    let Ok(kind) = probe.read::<PacketType>() else {
        return Frame::Fits;
    };
    let (fixed, sized) = match kind {
        PacketType::Signon | PacketType::Message => (TICK_BITS + MESSAGE_META_BITS, true),
        PacketType::SyncTick => (TICK_BITS, false),
        PacketType::ConsoleCmd | PacketType::DataTables | PacketType::StringTables => {
            (TICK_BITS, true)
        }
        PacketType::UserCmd => (TICK_BITS + 32, true),
        PacketType::Stop => (24, false),
    };
    let header = fixed + if sized { LENGTH_BITS } else { 0 };
    if probe.bits_left() < header {
        return Frame::Partial;
    }
    if !sized || probe.skip_bits(fixed).is_err() {
        return Frame::Fits;
    }
    let Ok(length) = probe.read::<u32>() else {
        return Frame::Fits;
    };
    if u64::from(length) * 8 <= probe.bits_left() as u64 {
        Frame::Fits
    } else if length > MAX_FRAME_BYTES {
        Frame::Overlong(length)
    } else {
        Frame::Partial
    }
}

/// True when the remaining input cannot hold one whole command frame: the
/// only states `--allow-truncated` turns into a truncated prefix. An overlong
/// final frame is an error whether or not a complete command came before.
pub fn ends_before_frame(stream: &Stream<'_>) -> anyhow::Result<bool> {
    match frame(stream) {
        Frame::Fits => Ok(false),
        Frame::EndOfInput | Frame::Partial => Ok(true),
        Frame::Overlong(length) => anyhow::bail!(
            "corrupt demo command: declared length {length} bytes runs past the end of input \
             and exceeds the {MAX_FRAME_BYTES}-byte bound"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitbuffer::{BitReadBuffer, BitReadStream, LittleEndian};

    /// One whole frame of each kind, with a payload of `payload` bytes.
    fn frames(payload: usize) -> Vec<(u8, Vec<u8>)> {
        let body = vec![0u8; payload];
        let len = (payload as u32).to_le_bytes();
        let tick = 42u32.to_le_bytes();
        let mut out = Vec::new();
        for kind in [1u8, 2] {
            let mut f = vec![kind];
            f.extend(tick);
            f.extend([0; 84]);
            f.extend(len);
            f.extend(&body);
            out.push((kind, f));
        }
        let mut sync = vec![3u8];
        sync.extend(tick);
        out.push((3, sync));
        for kind in [4u8, 6, 8] {
            let mut f = vec![kind];
            f.extend(tick);
            f.extend(len);
            f.extend(&body);
            out.push((kind, f));
        }
        let mut user = vec![5u8];
        user.extend(tick);
        user.extend(7u32.to_le_bytes());
        user.extend(len);
        user.extend(&body);
        out.push((5, user));
        out.push((7, vec![7, 42, 0, 0]));
        out
    }

    fn classify(bytes: &[u8]) -> (Frame, usize) {
        let stream = BitReadStream::new(BitReadBuffer::new(bytes, LittleEndian));
        (frame(&stream), stream.pos())
    }

    #[test]
    fn every_whole_frame_fits_and_every_cut_is_partial() {
        for payload in [0, 1, 3] {
            for (kind, whole) in frames(payload) {
                let (state, pos) = classify(&whole);
                assert_eq!(state, Frame::Fits, "kind {kind}");
                assert_eq!(pos, 0, "probe never moves the caller's stream");
                // Extra bytes after a whole frame never change the answer.
                let mut longer = whole.clone();
                longer.extend([9; 5]);
                assert_eq!(classify(&longer).0, Frame::Fits, "kind {kind}");
                for cut in 1..whole.len() {
                    assert_eq!(
                        classify(&whole[..cut]).0,
                        Frame::Partial,
                        "kind {kind} payload {payload} cut {cut}"
                    );
                }
            }
        }
    }

    #[test]
    fn end_of_input_and_unknown_types() {
        assert_eq!(classify(&[]).0, Frame::EndOfInput);
        // An unknown type byte is corruption, not a missing tail.
        for kind in [0u8, 9, 0xff] {
            assert_eq!(classify(&[kind]).0, Frame::Fits);
            assert_eq!(classify(&[kind, 1, 2, 3, 4]).0, Frame::Fits);
        }
        assert!(
            !ends_before_frame(&BitReadStream::new(BitReadBuffer::new(
                &[3, 1, 0, 0, 0],
                LittleEndian
            )))
            .unwrap()
        );
        assert!(
            ends_before_frame(&BitReadStream::new(BitReadBuffer::new(
                &[3, 1, 0, 0],
                LittleEndian
            )))
            .unwrap()
        );
    }

    #[test]
    fn declared_payload_past_the_end_is_partial_for_every_sized_kind() {
        for (kind, whole) in frames(4) {
            if matches!(kind, 3 | 7) {
                continue;
            }
            // Same header, one payload byte short.
            assert_eq!(classify(&whole[..whole.len() - 1]).0, Frame::Partial);
            // A short payload followed by nothing is the historical case.
            let header = whole.len() - 4;
            assert_eq!(classify(&whole[..header]).0, Frame::Partial);
        }
    }

    /// The header of a sized frame of `kind` declaring `length` payload bytes.
    fn header(kind: u8, length: u32) -> Vec<u8> {
        let (_, whole) = frames(0).into_iter().find(|(k, _)| *k == kind).unwrap();
        let mut h = whole[..whole.len() - 4].to_vec();
        h.extend(length.to_le_bytes());
        h
    }

    #[test]
    fn declared_length_bound_separates_truncation_from_corruption() {
        for kind in [1u8, 2, 4, 5, 6, 8] {
            // At the bound, with the payload cut short: a missing tail.
            let mut cut = header(kind, MAX_FRAME_BYTES);
            cut.extend([0; 16]);
            assert_eq!(classify(&cut).0, Frame::Partial, "kind {kind}");
            let stream = BitReadStream::new(BitReadBuffer::new(&cut, LittleEndian));
            assert!(ends_before_frame(&stream).unwrap(), "kind {kind}");
            // One byte over, or a wild length: corruption, an error.
            for length in [MAX_FRAME_BYTES + 1, 0x7fff_ffff, u32::MAX] {
                let mut bad = header(kind, length);
                bad.extend([0; 16]);
                assert_eq!(classify(&bad).0, Frame::Overlong(length), "kind {kind}");
                let stream = BitReadStream::new(BitReadBuffer::new(&bad, LittleEndian));
                assert!(ends_before_frame(&stream).is_err(), "kind {kind}");
            }
            // Over the bound but whole: the parser decides, as before.
            let mut whole = header(kind, MAX_FRAME_BYTES + 1);
            whole.extend(vec![0; MAX_FRAME_BYTES as usize + 1]);
            assert_eq!(classify(&whole).0, Frame::Fits, "kind {kind}");
        }
    }
}
