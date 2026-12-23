//! Opus packet framing (RFC 6716 section 3) without decoding.
//!
//! [`samples`] accepts exactly the packets whose framing satisfies RFC 6716
//! requirements R1-R7 for an undelimited packet, and returns their duration.
//! [`silence_packets`] writes the constant CELT silence packets used for
//! timeline gaps.

/// Longest legal packet duration: 120 ms.
const MAX_MS_X10: u32 = 1200;
const MAX_FRAME_BYTES: usize = 1275;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    Empty,
    Malformed,
    TooLong,
}

/// Duration of one frame in tenths of a millisecond, from the TOC byte.
pub fn frame_ms_x10(toc: u8) -> u32 {
    let config = toc >> 3;
    match config {
        // SILK-only: 10, 20, 40, 60 ms.
        0..=11 => [100, 200, 400, 600][(config & 3) as usize],
        // Hybrid: 10, 20 ms.
        12..=15 => [100, 200][(config & 1) as usize],
        // CELT-only: 2.5, 5, 10, 20 ms.
        _ => [25, 50, 100, 200][(config & 3) as usize],
    }
}

fn frame_size(data: &[u8]) -> Option<(usize, usize)> {
    match *data.first()? {
        b @ 0..=251 => Some((b as usize, 1)),
        b => Some((b as usize + 4 * *data.get(1)? as usize, 2)),
    }
}

/// Count frames and validate the framing of an undelimited Opus packet.
pub fn frame_count(packet: &[u8]) -> Result<usize, PacketError> {
    let (&toc, mut rest) = packet.split_first().ok_or(PacketError::Empty)?;
    let count = match toc & 3 {
        0 => {
            if rest.len() > MAX_FRAME_BYTES {
                return Err(PacketError::Malformed);
            }
            1
        }
        1 => {
            if rest.len() % 2 != 0 || rest.len() / 2 > MAX_FRAME_BYTES {
                return Err(PacketError::Malformed);
            }
            2
        }
        2 => {
            let (first, used) = frame_size(rest).ok_or(PacketError::Malformed)?;
            rest = &rest[used..];
            if first > rest.len() || rest.len() - first > MAX_FRAME_BYTES {
                return Err(PacketError::Malformed);
            }
            2
        }
        _ => {
            let (&header, tail) = rest.split_first().ok_or(PacketError::Malformed)?;
            rest = tail;
            let count = (header & 0x3F) as usize;
            if count == 0 {
                return Err(PacketError::Malformed);
            }
            if frame_ms_x10(toc) * count as u32 > MAX_MS_X10 {
                return Err(PacketError::TooLong);
            }
            let mut available = rest.len();
            if header & 0x40 != 0 {
                // Padding length bytes; 255 means 254 more bytes and another length byte.
                let mut i = 0;
                loop {
                    let &p = rest.get(i).ok_or(PacketError::Malformed)?;
                    i += 1;
                    let pad = if p == 255 { 254 } else { p as usize };
                    available = available
                        .checked_sub(1 + pad)
                        .ok_or(PacketError::Malformed)?;
                    if p != 255 {
                        break;
                    }
                }
                // Trailing padding is not frame data.
                rest = &rest[i..i + available];
            }
            if header & 0x80 != 0 {
                // VBR: count-1 explicit sizes; the last frame takes the remainder.
                let mut last = available;
                for _ in 0..count - 1 {
                    let (size, used) = frame_size(rest).ok_or(PacketError::Malformed)?;
                    rest = &rest[used..];
                    if size > rest.len() {
                        return Err(PacketError::Malformed);
                    }
                    last = last
                        .checked_sub(used + size)
                        .ok_or(PacketError::Malformed)?;
                }
                if last > MAX_FRAME_BYTES {
                    return Err(PacketError::Malformed);
                }
            } else if available % count != 0 || available / count > MAX_FRAME_BYTES {
                return Err(PacketError::Malformed);
            }
            count
        }
    };
    Ok(count)
}

/// Samples per channel at `rate` (8, 12, 16, 24 or 48 kHz).
pub fn samples(packet: &[u8], rate: u32) -> Result<usize, PacketError> {
    let count = frame_count(packet)?;
    let total_x10 = frame_ms_x10(packet[0]) as usize * count;
    if total_x10 > MAX_MS_X10 as usize {
        return Err(PacketError::TooLong);
    }
    Ok(total_x10 * rate as usize / 10_000)
}

/// CELT-only full-band digital silence: a TOC byte for one frame of 20, 10, 5
/// or 2.5 ms (configs 31 to 28, code 0) and the body `FF FE`, whose first
/// range-coded symbol is CELT's silence flag. This is the packet WebRTC sends
/// for silence. Decoders produce zeros from it after the previous frame's
/// overlap decays; it needs no encoder and every Opus decoder accepts it.
const SILENCE: [(u8, u32); 4] = [(31, 200), (30, 100), (29, 50), (28, 25)];
const SILENCE_BODY: [u8; 2] = [0xFF, 0xFE];

/// True for exactly the packets [`silence_packets`] writes. Steam voice in the
/// sampled demo is SILK/hybrid (config 13), so a source packet never has these
/// bytes; one that did would decode to silence anyway.
pub fn is_silence(packet: &[u8]) -> bool {
    matches!(packet, [toc, 0xFF, 0xFE] if SILENCE.iter().any(|&(c, _)| *toc == c << 3))
}

/// Silence packets lasting `duration_x10` tenths of a millisecond, which must
/// be a multiple of 2.5 ms: 20 ms packets, then one each of 10, 5 and 2.5 ms
/// as needed.
pub fn silence_packets(mut duration_x10: u32) -> Vec<[u8; 3]> {
    assert_eq!(duration_x10 % 25, 0, "silence must be a multiple of 2.5 ms");
    let packet = |config: u8| [config << 3, SILENCE_BODY[0], SILENCE_BODY[1]];
    let mut out = vec![packet(31); (duration_x10 / 200) as usize];
    duration_x10 %= 200;
    for &(config, ms_x10) in &SILENCE[1..] {
        if duration_x10 >= ms_x10 {
            out.push(packet(config));
            duration_x10 -= ms_x10;
        }
    }
    debug_assert_eq!(duration_x10, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durations_follow_toc() {
        assert_eq!(samples(&[0x08, 1, 2], 24_000), Ok(480)); // SILK NB 20 ms
        assert_eq!(samples(&[0x18], 24_000), Ok(1440)); // SILK NB 60 ms
        assert_eq!(samples(&[0x78, 9], 24_000), Ok(480)); // hybrid FB 20 ms
        assert_eq!(samples(&[0xE0, 9], 48_000), Ok(120)); // CELT FB 2.5 ms
        assert_eq!(samples(&[0x09, 1, 2], 24_000), Ok(960)); // code 1, two frames
        assert_eq!(samples(&[0x0B, 3, 7, 7, 7], 24_000), Ok(1440));
    }
    #[test]
    fn malformed_framing_is_rejected() {
        assert_eq!(samples(&[], 24_000), Err(PacketError::Empty));
        assert_eq!(samples(&[0x09, 1], 24_000), Err(PacketError::Malformed)); // odd code 1
        assert_eq!(samples(&[0x0A, 5, 1], 24_000), Err(PacketError::Malformed)); // code 2 overrun
        assert_eq!(samples(&[0x0A, 252], 24_000), Err(PacketError::Malformed));
        assert_eq!(samples(&[0x0B], 24_000), Err(PacketError::Malformed));
        assert_eq!(samples(&[0x0B, 0], 24_000), Err(PacketError::Malformed)); // zero frames
        assert_eq!(samples(&[0x1B, 3], 24_000), Err(PacketError::TooLong)); // 3 x 60 ms
        assert_eq!(
            samples(&[0x0B, 2, 1, 2, 3], 24_000),
            Err(PacketError::Malformed)
        ); // CBR remainder
        assert_eq!(
            samples(&[0x0B, 0x82, 4, 1], 24_000),
            Err(PacketError::Malformed)
        ); // VBR overrun
        assert_eq!(
            samples(&[0x0B, 0x42, 3, 1], 24_000),
            Err(PacketError::Malformed)
        ); // padding overrun
        assert_eq!(samples(&[0x0B, 0x42, 1, 0, 0, 9], 24_000), Ok(960)); // padding then CBR 2 x 1 byte
        let mut big = vec![0x08];
        big.resize(1277, 0);
        assert_eq!(samples(&big, 24_000), Err(PacketError::Malformed));
    }
    #[test]
    fn silence_packets_cover_every_multiple_of_two_and_a_half_ms() {
        for d in (0..=3000).step_by(25) {
            let packets = silence_packets(d);
            let total: usize = packets.iter().map(|p| samples(p, 48_000).unwrap()).sum();
            assert_eq!(total, d as usize * 48 / 10);
            assert!(packets.iter().all(|p| is_silence(p)));
            assert!(packets.len() <= d as usize / 200 + 3);
        }
        assert_eq!(silence_packets(200), vec![[0xF8, 0xFF, 0xFE]]);
        assert_eq!(silence_packets(25), vec![[0xE0, 0xFF, 0xFE]]);
        assert!(!is_silence(&[0x08, 0xFF, 0xFE])); // SILK with the same body
        assert!(!is_silence(&[0xF9, 0xFF, 0xFE])); // code 1
        assert!(!is_silence(&[0xF8, 0xFF])); // truncated
        assert!(!is_silence(&[0xFB, 0x41])); // empty-frame concealment
        assert!(!is_silence(&[0xF8])); // encoder DTX is source audio
    }
}
