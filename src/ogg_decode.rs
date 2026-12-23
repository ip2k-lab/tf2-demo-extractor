//! Decode this extractor's Ogg/Opus files to 24 kHz PCM through libopus.
//!
//! [`Mode::Player`] is what any RFC 7845 player does: every packet goes to one
//! decoder, so silence packets are decoded (CELT silence, after the previous
//! frame's overlap decays) and decoder state runs on across sender resets.
//! [`Mode::Original`] reproduces the original decode, and so the WAV output:
//! silence packets become zeros without touching the decoder, the way the
//! game treats Steam silence, and a fresh decoder starts at each reset
//! position from the manifest's `ogg.resets`. Encoder DTX (one-byte packets)
//! is source audio in both modes.
use crate::{ogg_opus, opus_packet};
use anyhow::{Result, bail};

const RATE: u32 = 24_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Player,
    Original,
}

/// Where one packet's audio landed in the decoded output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    /// Output position; packets entirely inside pre-skip have none.
    pub start: Option<usize>,
    /// Samples kept in the output (after pre-skip and end trimming).
    pub samples: usize,
    pub silence: bool,
    /// A silence packet occurred earlier in the stream.
    pub after_silence: bool,
    /// A sender reset occurred at or before this packet.
    pub after_reset: bool,
}

/// Decode a single-link file. `resets` are the receipt's reset positions; each
/// must fall on a packet boundary.
pub fn decode(bytes: &[u8], mode: Mode, resets: &[u64]) -> Result<(Vec<i16>, Vec<Span>)> {
    let links = ogg_opus::demux(bytes).map_err(anyhow::Error::msg)?;
    let [link] = links.as_slice() else {
        bail!("expected one Ogg link");
    };
    if link.input_rate != RATE {
        bail!("unexpected input rate");
    }
    let mut out = Vec::new();
    let mut spans = Vec::new();
    let mut buf = vec![0i16; RATE as usize * 120 / 1000];
    let mut decoder = opus::Decoder::new(RATE, opus::Channels::Mono)?;
    // Positions in 24 kHz samples.
    let skip = usize::from(link.pre_skip) / 2;
    let end = link.final_granule as usize / 2;
    let (mut pos, mut silenced, mut reset, mut matched) = (0usize, false, false, 0usize);
    for packet in &link.packets {
        if resets.contains(&(pos as u64)) {
            matched += 1;
            reset = true;
            if mode == Mode::Original {
                decoder = opus::Decoder::new(RATE, opus::Channels::Mono)?;
            }
        }
        let n = opus_packet::samples(packet, RATE).map_err(|_| anyhow::anyhow!("bad packet"))?;
        let is_silence = opus_packet::is_silence(packet);
        if is_silence && mode == Mode::Original {
            buf[..n].fill(0);
        } else if decoder.decode(packet, &mut buf[..n], false)? != n {
            bail!("decoded duration mismatch");
        }
        let (from, to) = (pos.max(skip), (pos + n).min(end));
        let kept = to.saturating_sub(from);
        spans.push(Span {
            start: (pos + n > skip).then_some(out.len()),
            samples: kept,
            silence: is_silence,
            after_silence: silenced,
            after_reset: reset,
        });
        if kept > 0 {
            out.extend_from_slice(&buf[from - pos..to - pos]);
        }
        silenced |= is_silence;
        pos += n;
    }
    if matched != resets.len() {
        bail!("a reset position is not on a packet boundary");
    }
    Ok((out, spans))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ogg_opus::OggOpusWriter;

    fn tone_packets(n: usize) -> Vec<Vec<u8>> {
        let mut e =
            opus::Encoder::new(RATE, opus::Channels::Mono, opus::Application::Voip).unwrap();
        let mut buf = [0u8; 4000];
        (0..n)
            .map(|k| {
                let pcm: Vec<i16> = (0..480)
                    .map(|i| (((k * 480 + i) as f64 * 0.05).sin() * 8000.0) as i16)
                    .collect();
                let len = e.encode(&pcm, &mut buf).unwrap();
                buf[..len].to_vec()
            })
            .collect()
    }
    fn continuous(packets: &[Vec<u8>]) -> Vec<i16> {
        let mut d = opus::Decoder::new(RATE, opus::Channels::Mono).unwrap();
        let mut out = vec![0; 480 * packets.len()];
        for (i, p) in packets.iter().enumerate() {
            d.decode(p, &mut out[i * 480..(i + 1) * 480], false)
                .unwrap();
        }
        out
    }
    fn write(parts: &[&[Vec<u8>]]) -> Vec<u8> {
        let mut w = OggOpusWriter::new(1, RATE);
        for p in parts.iter().flat_map(|p| p.iter()) {
            w.packet(p, 2 * opus_packet::samples(p, RATE).unwrap() as u64);
        }
        w.finish(0)
    }
    fn silence(ms_x10: u32) -> Vec<Vec<u8>> {
        opus_packet::silence_packets(ms_x10)
            .iter()
            .map(|p| p.to_vec())
            .collect()
    }
    #[test]
    fn original_mode_renders_silence_as_zeros_and_keeps_decoder_state() {
        let packets = tone_packets(5);
        let reference = continuous(&packets);
        // Packets 0..3, 37.5 ms of silence (every packet size), packets 3..5.
        let bytes = write(&[&packets[..3], &silence(375), &packets[3..]]);
        let (pcm, spans) = decode(&bytes, Mode::Original, &[]).unwrap();
        assert_eq!(pcm.len(), 480 * 5 + 900);
        assert_eq!(&pcm[..1440], &reference[..1440]);
        assert!(pcm[1440..2340].iter().all(|&v| v == 0));
        assert_eq!(&pcm[2340..], &reference[1440..]);
        assert_eq!(spans.iter().filter(|s| s.silence).count(), 4);
        assert!(spans[7].after_silence && !spans[7].silence);
    }
    #[test]
    fn player_mode_decodes_silence_packets_to_zeros_after_the_overlap() {
        let packets = tone_packets(5);
        let reference = continuous(&packets);
        let bytes = write(&[&packets[..3], &silence(1000), &packets[3..]]);
        let (pcm, spans) = decode(&bytes, Mode::Player, &[]).unwrap();
        assert_eq!(pcm.len(), 480 * 5 + 2400);
        assert_eq!(&pcm[..1440], &reference[..1440]);
        // The previous frame's overlap decays (118 samples with libopus 1.6.1),
        // then the gap is digital silence.
        let gap = &pcm[1440..3840];
        assert!(gap[..120].iter().any(|&v| v != 0));
        assert!(gap[240..].iter().all(|&v| v == 0));
        // Audio after the span is decoded from changed state (libopus leaves
        // CELT-only mode and reinitialises SILK): not the original, and from
        // the second packet on the same as a fresh decoder's output.
        assert!(spans[8].after_silence);
        assert_ne!(&pcm[3840..], &reference[1440..]);
        let fresh = continuous(&packets[3..]);
        assert_eq!(&pcm[3840 + 480..], &fresh[480..]);
    }
    #[test]
    fn silence_before_audio_is_exactly_zero_in_both_modes() {
        let bytes = write(&[&silence(375)]);
        for mode in [Mode::Player, Mode::Original] {
            let (pcm, _) = decode(&bytes, mode, &[]).unwrap();
            assert_eq!(pcm, vec![0; 900]);
        }
    }
    #[test]
    fn original_mode_starts_a_fresh_decoder_at_each_reset() {
        let packets = tone_packets(6);
        let reference = continuous(&packets);
        let fresh = continuous(&packets[3..]);
        let bytes = write(&[&packets]);
        let (pcm, spans) = decode(&bytes, Mode::Original, &[1440]).unwrap();
        assert_eq!(&pcm[..1440], &reference[..1440]);
        assert_eq!(&pcm[1440..], &fresh[..]);
        assert!(spans[3].after_reset && !spans[2].after_reset);
        assert_ne!(&pcm[1440..], &reference[1440..]);
        let (player, _) = decode(&bytes, Mode::Player, &[1440]).unwrap();
        assert_eq!(player, reference);
        assert!(decode(&bytes, Mode::Original, &[1000]).is_err());
    }
}
