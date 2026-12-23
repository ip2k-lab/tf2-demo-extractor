//! Per-speaker Steam voice sequencing. Unknown loss is flagged rather than guessed.
//!
//! The stream frames each CRC-checked wrapper, validates Opus packet framing,
//! tracks sender sequence numbers and resets, and returns timeline segments made
//! of Opus packets and zero-filled spans. With the `wav` feature and decoding
//! enabled it also decodes each packet through libopus into 24 kHz PCM.
use crate::opus_packet;
use crate::steam_voice::{Command as WireCommand, OpusPlcItem, SteamVoice, opus_plc_items};
use anyhow::{Result, bail};

pub const RATE: u32 = 24_000;
const MAX_SAMPLES: usize = RATE as usize * 10;
const MAX_FRAME: usize = RATE as usize * 120 / 1000;

enum Command<'a> {
    Rate,
    Silence(usize),
    Reset,
    Invalid,
    InvalidateRate,
    Frame(u16, &'a [u8], usize, usize),
}

/// One timeline element of a segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chunk {
    /// Samples the source declares silent (Steam silence) or that the timeline pads.
    Zeros(usize),
    /// An Opus packet copied verbatim, and its duration at 24 kHz.
    Opus { packet: Vec<u8>, samples: usize },
    /// The sender reset its encoder; decoders must reset before the next packet.
    Reset,
}

#[derive(Default)]
pub struct VoiceStream {
    rate_known: bool,
    expected: Option<u16>,
    /// No packet has been decoded since the codec was created or reset.
    fresh: bool,
    #[cfg(feature = "wav")]
    decoder: Option<opus::Decoder>,
    #[cfg(feature = "wav")]
    decode: bool,
}
pub struct Segment {
    pub samples: usize,
    pub chunks: Vec<Chunk>,
    /// Decoded PCM; empty unless decoding.
    pub pcm: Vec<i16>,
    pub gap_before: bool,
    pub missing: bool,
    pub has_audio: bool,
    pub frames: Vec<FrameReceipt>,
    pub ambiguous: bool,
}
#[derive(Clone, Debug)]
pub struct FrameReceipt {
    pub index: usize,
    pub sample_start: usize,
    pub samples: usize,
    /// The codec had no history when this packet was decoded.
    pub fresh: bool,
}
pub struct Decoded {
    pub segments: Vec<Segment>,
    pub gaps: u64,
    pub ambiguous: u64,
    pub invalid: u64,
}

impl Segment {
    fn new(gap_before: bool, missing: bool, ambiguous: bool) -> Self {
        Segment {
            samples: 0,
            chunks: Vec::new(),
            pcm: Vec::new(),
            gap_before,
            missing,
            has_audio: false,
            frames: Vec::new(),
            ambiguous,
        }
    }
    fn zeros(&mut self, n: usize, decoding: bool) {
        if n == 0 {
            return;
        }
        self.samples += n;
        if decoding {
            self.pcm.resize(self.samples, 0);
        }
        match self.chunks.last_mut() {
            Some(Chunk::Zeros(z)) => *z += n,
            _ => self.chunks.push(Chunk::Zeros(n)),
        }
    }
}

fn split_segment(segments: &mut Vec<Segment>, ambiguous: bool) {
    if segments.last().unwrap().samples == 0 {
        let last = segments.last_mut().unwrap();
        last.gap_before = true;
        last.ambiguous |= ambiguous;
        last.missing |= !ambiguous;
    } else {
        segments.push(Segment::new(true, !ambiguous, ambiguous));
    }
}

impl VoiceStream {
    /// `decode` requests PCM; it requires the `wav` feature.
    pub fn new(decode: bool) -> Result<Self> {
        #[cfg(not(feature = "wav"))]
        if decode {
            bail!("PCM decoding requires the wav feature");
        }
        Ok(Self {
            #[cfg(feature = "wav")]
            decode,
            ..Self::default()
        })
    }
    fn decoding(&self) -> bool {
        #[cfg(feature = "wav")]
        return self.decode;
        #[cfg(not(feature = "wav"))]
        false
    }
    fn reset_codec(&mut self) -> Result<()> {
        #[cfg(feature = "wav")]
        if let Some(d) = self.decoder.as_mut() {
            d.reset_state()?;
        }
        self.fresh = true;
        Ok(())
    }

    pub fn decode(&mut self, voice: &SteamVoice<'_>) -> Result<Decoded> {
        // Frame and bound all recoverable commands before touching codec state.
        let mut commands = Vec::new();
        let mut total = 0usize;
        let mut frame_index = 0usize;
        let mut rate_known = self.rate_known;
        'wire: for command in voice.commands() {
            let Ok(command) = command else {
                commands.push(Command::InvalidateRate);
                break;
            };
            match command {
                WireCommand::SampleRate(rate) if u32::from(rate) == RATE => {
                    commands.push(Command::Rate);
                    rate_known = true;
                }
                WireCommand::SampleRate(_) => {
                    commands.push(Command::InvalidateRate);
                    break;
                }
                WireCommand::Silence(n) => {
                    total = total
                        .checked_add(n as usize)
                        .ok_or_else(|| anyhow::anyhow!("sample overflow"))?;
                    commands.push(Command::Silence(n as usize));
                }
                WireCommand::OpusPlc(block) => {
                    if !rate_known {
                        commands.push(Command::Invalid);
                        break 'wire;
                    }
                    for item in opus_plc_items(block) {
                        match item {
                            Err(_) => {
                                commands.push(Command::Invalid);
                                break;
                            }
                            Ok(OpusPlcItem::Reset) => commands.push(Command::Reset),
                            Ok(OpusPlcItem::Frame { seq, data }) => {
                                let samples = match opus_packet::samples(data, RATE) {
                                    Ok(n) if n > 0 && n <= MAX_FRAME => n,
                                    _ => {
                                        // Includes empty records, which carry no packet.
                                        commands.push(Command::Invalid);
                                        frame_index += 1;
                                        continue;
                                    }
                                };
                                total = total
                                    .checked_add(samples)
                                    .ok_or_else(|| anyhow::anyhow!("sample overflow"))?;
                                commands.push(Command::Frame(seq, data, samples, frame_index));
                                frame_index += 1;
                            }
                        }
                    }
                }
            }
            if total > MAX_SAMPLES {
                bail!("decoded wrapper exceeds sample limit");
            }
        }
        let decoding = self.decoding();
        let mut segments = vec![Segment::new(false, false, false)];
        if decoding {
            segments[0].pcm.reserve(total);
        }
        let mut gaps = 0;
        let mut ambiguous = 0;
        let mut invalid = 0;
        for command in commands {
            match command {
                Command::Rate => {
                    if !self.rate_known {
                        self.rate_known = true;
                        self.fresh = true;
                        #[cfg(feature = "wav")]
                        if decoding {
                            self.decoder = Some(opus::Decoder::new(RATE, opus::Channels::Mono)?);
                        }
                    }
                }
                Command::Silence(n) => segments.last_mut().unwrap().zeros(n, decoding),
                Command::InvalidateRate => {
                    invalid += 1;
                    self.rate_known = false;
                    #[cfg(feature = "wav")]
                    {
                        self.decoder = None;
                    }
                    self.expected = None;
                    split_segment(&mut segments, false);
                }
                Command::Invalid => {
                    invalid += 1;
                    self.reset_codec()?;
                    self.expected = None;
                    split_segment(&mut segments, false);
                }
                Command::Reset => {
                    self.reset_codec()?;
                    self.expected = None;
                    // Kept even before audio: the segment may continue an earlier line.
                    let chunks = &mut segments.last_mut().unwrap().chunks;
                    if chunks.last() != Some(&Chunk::Reset) {
                        chunks.push(Chunk::Reset);
                    }
                }
                Command::Frame(seq, frame, samples, frame_index) => {
                    if !self.rate_known {
                        bail!("missing sample rate");
                    }
                    if let Some(next) = self.expected {
                        let delta = seq.wrapping_sub(next);
                        if delta > 0 {
                            self.reset_codec()?;
                            let backwards = delta >= 0x8000;
                            if backwards {
                                ambiguous += 1;
                            } else {
                                gaps += u64::from(delta);
                            }
                            split_segment(&mut segments, backwards);
                        }
                    }
                    let fresh = self.fresh;
                    let segment = segments.last_mut().unwrap();
                    let start = segment.samples;
                    #[cfg(feature = "wav")]
                    if decoding {
                        let d = self.decoder.as_mut().unwrap();
                        segment.pcm.resize(start + samples, 0);
                        let ok = matches!(
                            d.decode(frame, &mut segment.pcm[start..], false),
                            Ok(n) if n == samples
                        );
                        if !ok {
                            segment.pcm.truncate(start);
                            self.reset_codec()?;
                            self.expected = None;
                            invalid += 1;
                            split_segment(&mut segments, false);
                            continue;
                        }
                    }
                    segment.samples += samples;
                    segment.chunks.push(Chunk::Opus {
                        packet: frame.to_vec(),
                        samples,
                    });
                    segment.has_audio = true;
                    segment.frames.push(FrameReceipt {
                        index: frame_index,
                        sample_start: start,
                        samples,
                        fresh,
                    });
                    self.fresh = false;
                    self.expected = Some(seq.wrapping_add(1));
                }
            }
        }
        Ok(Decoded {
            segments,
            gaps,
            ambiguous,
            invalid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::steam_voice::wrap;

    /// A well-framed 20 ms SILK packet. Contents are arbitrary: libopus decodes
    /// any framed payload, and the default build never decodes.
    const F20: &[u8] = &[0x08, 0x5A, 0xA5, 0x3C];
    /// A 5 ms CELT packet.
    const F5: &[u8] = &[0x88, 0x11, 0x22];

    fn stream() -> VoiceStream {
        VoiceStream::new(cfg!(feature = "wav")).unwrap()
    }
    fn frame(seq: u16, data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u16).to_le_bytes().to_vec();
        v.extend(seq.to_le_bytes());
        v.extend(data);
        v
    }
    fn body(rate: bool, block: &[u8], silence: u16) -> Vec<u8> {
        let mut v = Vec::new();
        if rate {
            v.push(11);
            v.extend((RATE as u16).to_le_bytes());
        }
        if silence > 0 {
            v.push(0);
            v.extend(silence.to_le_bytes());
        }
        if !block.is_empty() {
            v.push(6);
            v.extend((block.len() as u16).to_le_bytes());
            v.extend(block);
        }
        v
    }
    fn decode(d: &mut VoiceStream, rate: bool, block: &[u8], silence: u16) -> Result<Decoded> {
        let bytes = wrap(0, &body(rate, block, silence));
        d.decode(&SteamVoice::parse(&bytes).unwrap())
    }
    fn samples(out: &Decoded) -> usize {
        out.segments.iter().map(|s| s.samples).sum()
    }
    fn indices(out: &Decoded) -> Vec<usize> {
        out.segments
            .iter()
            .flat_map(|s| &s.frames)
            .map(|f| f.index)
            .collect()
    }
    #[test]
    fn arbitrary_initial_sequence_and_gap_decode_without_inventing_plc() {
        let mut d = stream();
        let first = decode(&mut d, true, &frame(1700, F20), 0).unwrap();
        assert_eq!((first.segments[0].samples, first.gaps), (480, 0));
        let second = decode(&mut d, false, &frame(1703, F20), 0).unwrap();
        assert_eq!((second.segments[0].samples, second.gaps), (480, 2));
        assert!(second.segments[0].gap_before && second.segments[0].frames[0].fresh);
    }
    #[test]
    fn wrapping_sequences_and_terminal_reset_are_supported() {
        let mut d = stream();
        assert_eq!(
            decode(&mut d, true, &frame(u16::MAX, F20), 0).unwrap().gaps,
            0
        );
        assert_eq!(decode(&mut d, false, &frame(0, F20), 0).unwrap().gaps, 0);
        let reset = decode(&mut d, false, &u16::MAX.to_le_bytes(), 0).unwrap();
        assert_eq!(reset.segments[0].samples, 0);
        let after = decode(&mut d, false, &frame(500, F20), 0).unwrap();
        assert_eq!(after.gaps, 0);
        assert!(after.segments[0].frames[0].fresh);
    }
    #[test]
    fn reset_inside_wrapper_allows_restart_and_short_final_frame() {
        let mut block = frame(900, F20);
        block.extend(u16::MAX.to_le_bytes());
        block.extend(frame(3, F5));
        let out = decode(&mut stream(), true, &block, 0).unwrap();
        assert_eq!(out.gaps, 0);
        assert_eq!(samples(&out), 600);
        assert_eq!(out.segments.len(), 1);
        let kinds: Vec<_> = out.segments[0]
            .chunks
            .iter()
            .map(|c| match c {
                Chunk::Opus { samples, .. } => *samples as i64,
                Chunk::Reset => -1,
                Chunk::Zeros(n) => -(*n as i64) - 2,
            })
            .collect();
        assert_eq!(kinds, vec![480, -1, 120]);
        assert!(out.segments[0].frames[1].fresh && out.segments[0].frames[0].fresh);
    }
    #[test]
    fn malformed_wrapper_does_not_advance_and_repeated_observation_is_retained() {
        let mut d = stream();
        decode(&mut d, true, &frame(42, F20), 0).unwrap();
        let mut partial = frame(43, F20);
        partial.push(2);
        let salvaged = decode(&mut d, false, &partial, 0).unwrap();
        assert_eq!(salvaged.invalid, 1);
        assert_eq!(samples(&salvaged), 480);
        let old = decode(&mut d, false, &frame(42, F20), 0).unwrap();
        assert_eq!((old.ambiguous, old.segments[0].samples), (0, 480));
        assert_eq!(decode(&mut d, false, &frame(43, F20), 0).unwrap().gaps, 0);
    }
    #[test]
    fn ambiguous_frame_and_next_frame_are_both_retained() {
        let mut d = stream();
        decode(&mut d, true, &frame(10, F20), 0).unwrap();
        let mut mixed = frame(10, F20);
        mixed.extend(frame(11, F20));
        let out = decode(&mut d, false, &mixed, 0).unwrap();
        assert_eq!(out.ambiguous, 1);
        assert_eq!(samples(&out), 960);
        assert_eq!(indices(&out), vec![0, 1]);
    }
    #[test]
    fn malformed_middle_frame_retains_neighbor_frames_and_marks_gap() {
        let mut block = frame(10, F20);
        block.extend(frame(11, &[0x09, 1])); // code 1 with an odd payload
        block.extend(frame(12, F20));
        let out = decode(&mut stream(), true, &block, 0).unwrap();
        assert_eq!(out.invalid, 1);
        assert_eq!(samples(&out), 960);
        assert!(out.segments.last().unwrap().gap_before);
        assert_eq!(indices(&out), vec![0, 2]);
    }
    #[test]
    fn empty_framed_observation_does_not_hide_following_frame() {
        let mut block = frame(10, F20);
        block.extend(frame(11, &[]));
        block.extend(frame(12, F20));
        let out = decode(&mut stream(), true, &block, 0).unwrap();
        assert_eq!(out.invalid, 1);
        assert_eq!(samples(&out), 960);
        assert_eq!(indices(&out), vec![0, 2]);
    }
    #[test]
    fn unsupported_trailing_command_preserves_prefix_and_requires_new_rate() {
        let mut b = body(true, &frame(10, F20), 0);
        b.push(0xfe);
        let bytes = wrap(0, &b);
        let mut d = stream();
        let prefix = d.decode(&SteamVoice::parse(&bytes).unwrap()).unwrap();
        assert_eq!(prefix.invalid, 1);
        assert_eq!(samples(&prefix), 480);
        let unknown_rate = decode(&mut d, false, &frame(11, F20), 0).unwrap();
        assert_eq!(unknown_rate.invalid, 1);
        assert_eq!(samples(&unknown_rate), 0);
        let again = decode(&mut d, true, &frame(12, F20), 0).unwrap();
        assert_eq!(again.segments[0].samples, 480);
        assert!(again.segments[0].frames[0].fresh);
    }
    #[test]
    fn consecutive_discontinuities_preserve_both_causes() {
        let mut segments = vec![Segment::new(false, false, false)];
        split_segment(&mut segments, true);
        split_segment(&mut segments, false);
        assert!(segments[0].ambiguous && segments[0].missing);
    }
    #[test]
    fn gap_inside_wrapper_splits_audio_without_plc() {
        let mut block = frame(8, F20);
        block.extend(frame(11, F20));
        let out = decode(&mut stream(), true, &block, 0).unwrap();
        assert_eq!(out.gaps, 2);
        assert_eq!(out.segments.len(), 2);
        assert!(!out.segments[0].gap_before);
        assert!(out.segments[1].gap_before);
        assert_eq!(samples(&out), 960);
    }
    #[test]
    fn silence_is_zero_filled_and_limits_are_checked() {
        let mut d = stream();
        let out = decode(&mut d, false, &[], 12).unwrap();
        assert_eq!(out.segments[0].chunks, vec![Chunk::Zeros(12)]);
        if cfg!(feature = "wav") {
            assert_eq!(out.segments[0].pcm, vec![0; 12]);
        }
        let mut v = Vec::new();
        for _ in 0..4 {
            v.push(0);
            v.extend(u16::MAX.to_le_bytes());
        }
        let v = wrap(0, &v);
        assert!(d.decode(&SteamVoice::parse(&v).unwrap()).is_err());
    }
    #[test]
    fn packets_are_copied_verbatim() {
        let out = decode(&mut stream(), true, &frame(1, F20), 5).unwrap();
        assert_eq!(
            out.segments[0].chunks,
            vec![
                Chunk::Zeros(5),
                Chunk::Opus {
                    packet: F20.to_vec(),
                    samples: 480
                }
            ]
        );
    }
    #[cfg(feature = "wav")]
    #[test]
    fn decoded_pcm_matches_direct_opus_decoder() {
        let mut encoder =
            opus::Encoder::new(RATE, opus::Channels::Mono, opus::Application::Voip).unwrap();
        let mut buf = [0u8; 4000];
        let tone: Vec<i16> = (0..480).map(|i| ((i * 37) % 2000) as i16 - 1000).collect();
        let n = encoder.encode(&tone, &mut buf).unwrap();
        let f = &buf[..n];
        let mut expected = vec![0; 480];
        let mut direct = opus::Decoder::new(RATE, opus::Channels::Mono).unwrap();
        assert_eq!(direct.decode(f, &mut expected, false).unwrap(), 480);
        let out = decode(&mut stream(), true, &frame(0, f), 0).unwrap();
        assert_eq!(out.segments[0].pcm, expected);
    }
    #[test]
    fn decoding_without_the_feature_is_refused() {
        assert_eq!(VoiceStream::new(true).is_ok(), cfg!(feature = "wav"));
    }
}
