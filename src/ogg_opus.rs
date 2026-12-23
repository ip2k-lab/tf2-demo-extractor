//! Ogg/Opus (RFC 3533, RFC 7845) muxing of existing Opus packets, and a small
//! demuxer used to verify what was written. Nothing here decodes audio.
//!
//! The writer produces one logical stream per file: `OpusHead` page, `OpusTags`
//! page, audio pages, end-of-stream page. It never chains links: browsers stop
//! at the end of the first link (WebKit) or report only the last link's
//! duration (Chromium), so sender codec resets go in the manifest instead.
//! The demuxer still accepts chained files. Granule positions count 48 kHz
//! samples, as RFC 7845 requires for every rate.

use crate::opus_packet;

pub const GRANULE_RATE: u32 = 48_000;
/// Flush a page once it holds this much audio (granule units).
const PAGE_GRANULES: u64 = GRANULE_RATE as u64;
const VENDOR: &str = concat!("tf2-extract ", env!("CARGO_PKG_VERSION"));

const fn ogg_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            r = if r & 0x8000_0000 != 0 {
                (r << 1) ^ 0x04C1_1DB7
            } else {
                r << 1
            };
            k += 1;
        }
        table[i] = r;
        i += 1;
    }
    table
}
static OGG_CRC: [u32; 256] = ogg_crc_table();
/// Ogg page checksum: CRC-32, polynomial 0x04C11DB7, unreflected, zero init.
pub fn ogg_crc(data: &[u8]) -> u32 {
    let mut c = 0u32;
    for &b in data {
        c = (c << 8) ^ OGG_CRC[((c >> 24) as u8 ^ b) as usize];
    }
    c
}

/// Opus identification header for one mono link.
pub fn opus_head(input_rate: u32, pre_skip: u16) -> Vec<u8> {
    let mut h = b"OpusHead".to_vec();
    h.push(1); // version
    h.push(1); // channels
    h.extend(pre_skip.to_le_bytes());
    h.extend(input_rate.to_le_bytes());
    h.extend(0i16.to_le_bytes()); // output gain
    h.push(0); // channel mapping family 0
    h
}
pub fn opus_tags() -> Vec<u8> {
    let mut t = b"OpusTags".to_vec();
    t.extend((VENDOR.len() as u32).to_le_bytes());
    t.extend(VENDOR.as_bytes());
    t.extend(0u32.to_le_bytes()); // no user comments
    t
}

struct Link {
    serial: u32,
    sequence: u32,
    granule: u64,
    lacing: Vec<u8>,
    body: Vec<u8>,
    /// Granule of the last packet completed on the pending page.
    page_granule: Option<u64>,
    page_start_granule: u64,
    continued: bool,
}

/// Writes one single-link Ogg/Opus file in memory, with pre-skip zero.
pub struct OggOpusWriter {
    out: Vec<u8>,
    link: Link,
}

impl OggOpusWriter {
    pub fn new(serial: u32, input_rate: u32) -> Self {
        let mut link = Link {
            serial,
            sequence: 0,
            granule: 0,
            lacing: Vec::new(),
            body: Vec::new(),
            page_granule: None,
            page_start_granule: 0,
            continued: false,
        };
        let mut out = Vec::new();
        // Headers each occupy their own page with granule position zero.
        link.add(&opus_head(input_rate, 0), 0);
        link.flush(&mut out, 0x02, false);
        link.add(&opus_tags(), 0);
        link.flush(&mut out, 0, false);
        Self { out, link }
    }
    /// Append one Opus packet lasting `granules` 48 kHz samples. Pages are
    /// flushed before a packet is added, so the final page is never empty.
    pub fn packet(&mut self, data: &[u8], granules: u64) {
        let link = &mut self.link;
        if link.granule - link.page_start_granule >= PAGE_GRANULES
            || link.lacing.len() + data.len() / 255 + 1 > 255
        {
            link.flush(&mut self.out, 0, false);
        }
        link.granule += granules;
        let g = link.granule;
        link.add_spanning(&mut self.out, data, g);
    }
    /// Granules written so far.
    pub fn granules(&self) -> u64 {
        self.link.granule
    }
    /// Close the stream. `trim` granules are removed from the end via the last
    /// granule position (RFC 7845 section 4.5); it must be shorter than the
    /// final packet.
    pub fn finish(mut self, trim: u64) -> Vec<u8> {
        debug_assert!(!self.link.lacing.is_empty(), "a stream needs audio");
        let g = self.link.granule - trim;
        self.link.page_granule = Some(g);
        self.link.flush(&mut self.out, 0x04, true);
        self.out
    }
}

impl Link {
    fn add(&mut self, data: &[u8], granule: u64) {
        let mut n = data.len();
        while n >= 255 {
            self.lacing.push(255);
            n -= 255;
        }
        self.lacing.push(n as u8);
        self.body.extend_from_slice(data);
        self.page_granule = Some(granule);
    }
    /// Add a packet, emitting full pages when its lacing exceeds one page.
    fn add_spanning(&mut self, out: &mut Vec<u8>, data: &[u8], granule: u64) {
        let mut rest = data;
        loop {
            let room = 255 - self.lacing.len();
            if rest.len() < room * 255 {
                self.add(rest, granule);
                return;
            }
            // Fill this page with 255-byte segments; the packet continues.
            let (now, later) = rest.split_at(room * 255);
            self.lacing.extend(std::iter::repeat_n(255, room));
            self.body.extend_from_slice(now);
            rest = later;
            // The page granule stays that of the last packet completed on it.
            self.flush(out, 0, false);
            self.continued = true;
        }
    }
    fn flush(&mut self, out: &mut Vec<u8>, flags: u8, eos: bool) {
        if self.lacing.is_empty() && !eos {
            return;
        }
        let granule = self.page_granule.map_or(u64::MAX, |g| g);
        let start = out.len();
        out.extend_from_slice(b"OggS");
        out.push(0);
        out.push(flags | if self.continued { 0x01 } else { 0 });
        out.extend(granule.to_le_bytes());
        out.extend(self.serial.to_le_bytes());
        out.extend(self.sequence.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.push(self.lacing.len() as u8);
        out.extend_from_slice(&self.lacing);
        out.extend_from_slice(&self.body);
        let crc = ogg_crc(&out[start..]);
        out[start + 22..start + 26].copy_from_slice(&crc.to_le_bytes());
        self.sequence += 1;
        self.lacing.clear();
        self.body.clear();
        self.page_granule = None;
        self.continued = false;
        self.page_start_granule = self.granule;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub flags: u8,
    pub granule: u64,
    pub serial: u32,
    pub sequence: u32,
    pub packets_ending: usize,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DemuxedLink {
    pub serial: u32,
    pub pre_skip: u16,
    pub input_rate: u32,
    /// Audio packets, in order.
    pub packets: Vec<Vec<u8>>,
    /// Final granule position of the link (after end trimming).
    pub final_granule: u64,
    pub pages: Vec<Page>,
}

/// Demux a chained Ogg/Opus file, checking page CRCs, sequence numbers, header
/// placement, beginning/end-of-stream flags and granule monotonicity.
pub fn demux(mut data: &[u8]) -> Result<Vec<DemuxedLink>, String> {
    let mut links: Vec<DemuxedLink> = Vec::new();
    let mut partial: Vec<u8> = Vec::new();
    let mut open = false;
    let mut header_packets = 0;
    while !data.is_empty() {
        if data.len() < 27 || &data[..4] != b"OggS" || data[4] != 0 {
            return Err("bad page header".into());
        }
        let segments = data[26] as usize;
        let lacing = data.get(27..27 + segments).ok_or("truncated lacing")?;
        let body_len: usize = lacing.iter().map(|&l| l as usize).sum();
        let total = 27 + segments + body_len;
        let page = data.get(..total).ok_or("truncated page")?;
        let mut check = page.to_vec();
        check[22..26].fill(0);
        if ogg_crc(&check) != u32::from_le_bytes(page[22..26].try_into().unwrap()) {
            return Err("page CRC mismatch".into());
        }
        let flags = page[5];
        let granule = u64::from_le_bytes(page[6..14].try_into().unwrap());
        let serial = u32::from_le_bytes(page[14..18].try_into().unwrap());
        let sequence = u32::from_le_bytes(page[18..22].try_into().unwrap());
        if flags & 0x02 != 0 {
            if open {
                return Err("beginning of stream inside an open link".into());
            }
            if links.iter().any(|l| l.serial == serial) {
                return Err("serial reused in chain".into());
            }
            links.push(DemuxedLink {
                serial,
                ..Default::default()
            });
            open = true;
            header_packets = 0;
        }
        let link = links
            .last_mut()
            .filter(|_| open)
            .ok_or("page outside a link")?;
        if serial != link.serial || sequence as usize != link.pages.len() {
            return Err("serial or sequence discontinuity".into());
        }
        if (flags & 0x01 != 0) != !partial.is_empty() {
            return Err("continuation flag disagrees with packet state".into());
        }
        let mut offset = 27 + segments;
        let mut ending = 0;
        let mut headers = 0;
        for &l in lacing {
            partial.extend_from_slice(&page[offset..offset + l as usize]);
            offset += l as usize;
            if l < 255 {
                ending += 1;
                let packet = std::mem::take(&mut partial);
                match header_packets {
                    0 => {
                        if packet.len() != 19 || &packet[..8] != b"OpusHead" || packet[8] != 1 {
                            return Err("bad OpusHead".into());
                        }
                        if packet[9] != 1 || packet[18] != 0 {
                            return Err("expected mono, mapping family 0".into());
                        }
                        link.pre_skip = u16::from_le_bytes([packet[10], packet[11]]);
                        link.input_rate = u32::from_le_bytes(packet[12..16].try_into().unwrap());
                        headers += 1;
                    }
                    1 => {
                        if !packet.starts_with(b"OpusTags") {
                            return Err("bad OpusTags".into());
                        }
                        headers += 1;
                    }
                    _ => link.packets.push(packet),
                }
                header_packets += 1;
            }
        }
        // RFC 7845 section 3: each header ends its own page, granule zero.
        if (flags & 0x02 != 0 && (ending != 1 || headers != 1))
            || (headers > 0 && (ending != 1 || granule != 0 || !partial.is_empty()))
        {
            return Err("headers must end their own pages with granule zero".into());
        }
        if ending > 0 {
            if granule == u64::MAX {
                return Err("page ends a packet but has no granule position".into());
            }
            if granule < link.final_granule {
                return Err("granule position decreased".into());
            }
            link.final_granule = granule;
        } else if granule != u64::MAX {
            return Err("page without a completed packet has a granule position".into());
        }
        link.pages.push(Page {
            flags,
            granule,
            serial,
            sequence,
            packets_ending: ending,
        });
        if flags & 0x04 != 0 {
            if !partial.is_empty() || header_packets < 2 {
                return Err("end of stream inside a packet or before headers".into());
            }
            open = false;
        }
        data = &data[total..];
    }
    if open {
        return Err("missing end of stream".into());
    }
    for link in &links {
        let sum: u64 = link
            .packets
            .iter()
            .map(|p| opus_packet::samples(p, GRANULE_RATE).map(|n| n as u64))
            .sum::<Result<u64, _>>()
            .map_err(|_| "invalid Opus packet")?;
        // Granule positions include pre-skipped samples.
        if link.final_granule > sum || link.final_granule < u64::from(link.pre_skip) {
            return Err("granule position outside packet durations and pre-skip".into());
        }
        let last = link
            .packets
            .last()
            .map_or(0, |p| opus_packet::samples(p, GRANULE_RATE).unwrap() as u64);
        if sum - link.final_granule >= last.max(1) && !link.packets.is_empty() {
            return Err("end trim exceeds the final packet".into());
        }
    }
    Ok(links)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SILK20: &[u8] = &[0x08, 0xAA, 0xBB];

    #[test]
    fn crc_matches_reference_page() {
        // An empty-body page: checksum must verify through demux of a real stream.
        let mut w = OggOpusWriter::new(7, 24_000);
        w.packet(SILK20, 960);
        let bytes = w.finish(0);
        let links = demux(&bytes).unwrap();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].packets, vec![SILK20.to_vec()]);
        assert_eq!(links[0].final_granule, 960);
        assert_eq!(links[0].input_rate, 24_000);
        assert_eq!(links[0].pre_skip, 0);
        let flags: Vec<_> = links[0].pages.iter().map(|p| p.flags).collect();
        assert_eq!(flags, vec![0x02, 0, 0x04]);
        let mut bad = bytes.clone();
        let n = bad.len() - 1;
        bad[n] ^= 1;
        assert_eq!(demux(&bad).unwrap_err(), "page CRC mismatch");
    }
    #[test]
    fn granules_pages_and_trim() {
        let mut w = OggOpusWriter::new(1, 24_000);
        for _ in 0..120 {
            w.packet(SILK20, 960);
        }
        for p in opus_packet::silence_packets(25) {
            w.packet(&p, 120);
        }
        assert_eq!(w.granules(), 120 * 960 + 120);
        let bytes = w.finish(60);
        let links = demux(&bytes).unwrap();
        assert_eq!(links.len(), 1);
        let link = &links[0];
        assert_eq!(link.packets.len(), 121);
        assert_eq!(link.final_granule, 120 * 960 + 60);
        // One-second audio pages.
        let audio: Vec<_> = link.pages[2..].iter().map(|p| p.granule).collect();
        assert_eq!(audio, vec![48_000, 96_000, 115_260]);
        assert_eq!(link.pages.last().unwrap().flags, 0x04);
    }
    #[test]
    fn large_packets_span_pages() {
        // A legal but heavily padded 2.5 ms packet: 274 x 255 + 127 padding
        // length bytes describe 69,723 padding bytes and an empty frame.
        let mut big = vec![(28 << 3) | 3, 0x41];
        big.extend(std::iter::repeat_n(255u8, 274));
        big.push(127);
        big.resize(70_000, 0);
        assert_eq!(opus_packet::samples(&big, 48_000), Ok(120));
        let mut w = OggOpusWriter::new(3, 24_000);
        w.packet(SILK20, 960);
        w.packet(&big, 120);
        w.packet(SILK20, 960);
        let links = demux(&w.finish(0)).unwrap();
        assert_eq!(links[0].packets[1], big);
        assert_eq!(links[0].packets.len(), 3);
        assert!(links[0].pages.iter().any(|p| p.flags & 1 == 1));
        assert!(links[0].pages.iter().any(|p| p.granule == u64::MAX));
    }
}
