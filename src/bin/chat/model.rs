use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ROWS: usize = 100_000;
const MAX_PENDING: usize = 4096;
#[derive(Clone)]
pub struct Person {
    pub user_id: u16,
    pub steam: Option<u64>,
    pub handle: String,
    pub human: bool,
    pub relay: bool,
    pub epoch: u64,
}
#[derive(Default)]
pub struct Identities {
    pub people: BTreeMap<usize, Person>,
    pub table_slots: BTreeMap<usize, usize>,
    epoch: u64,
}
impl Identities {
    pub fn retire(&mut self, slot: usize) {
        self.people.remove(&slot);
    }
    pub fn update(&mut self, index: usize, slot: Option<usize>, person: Option<Person>) {
        if let Some(old) = self.table_slots.remove(&index) {
            if Some(old) != slot || person.is_none() {
                self.retire(old);
            }
        }
        let Some(slot) = slot else { return };
        let Some(mut person) = person else {
            self.retire(slot);
            return;
        };
        // A table slot has a single owner. Conflicting entries fail closed.
        if self.table_slots.values().any(|s| *s == slot) {
            self.retire(slot);
            return;
        }
        person.epoch = if let Some(old) = self.people.get(&slot).filter(|old| {
            old.user_id == person.user_id && old.steam == person.steam && old.human == person.human
        }) {
            old.epoch
        } else {
            self.epoch += 1;
            self.epoch
        };
        self.people.insert(slot, person);
        self.table_slots.insert(index, slot);
    }
    pub fn resolve_slot(&self, slot: usize) -> Option<Person> {
        let p = self.people.get(&slot)?;
        let steam = p.steam?;
        if !p.human
            || p.user_id == 0
            || !valid_handle(&p.handle)
            || self
                .people
                .values()
                .filter(|x| x.user_id == p.user_id || x.steam == Some(steam))
                .count()
                != 1
        {
            return None;
        }
        Some(p.clone())
    }
    pub fn resolve_userid(&self, user_id: u16) -> Option<Person> {
        let (&slot, _) = self.people.iter().find(|(_, p)| p.user_id == user_id)?;
        self.resolve_slot(slot)
    }
    pub fn disconnect(&mut self, user_id: u16) {
        self.people.retain(|_, p| p.user_id != user_id);
    }
}
pub fn valid_handle(text: &str) -> bool {
    !text.is_empty()
        && text.encode_utf16().count() <= 200
        && !text.contains('\u{fffd}')
        && !text.chars().any(char::is_control)
}
pub fn valid_text(text: &str) -> bool {
    !text.is_empty() && text.encode_utf16().count() <= 4096 && !text.chars().any(char::is_control)
}

/// Remove only well-formed HUD color instructions. Keep spaces and punctuation.
pub fn displayed(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\x01'..='\x06' => (),
            '\x07' | '\x08' | '\x09' => {
                let n = if c == '\x07' { 6 } else { 8 };
                for _ in 0..n {
                    if !chars.next()?.is_ascii_hexdigit() {
                        return None;
                    }
                }
            }
            _ if c.is_control() => return None,
            _ => out.push(c),
        }
    }
    valid_text(&out).then_some(out)
}

/// A narrow, sender-bound TF chat envelope. Never locate an author by name.
pub fn envelope<'a>(text: &'a str, handle: &str) -> Option<(&'a str, &'static str, Option<bool>)> {
    if !valid_handle(handle) {
        return None;
    }
    let mut rest = text.strip_prefix('\x01')?;
    let mut dead = Some(false);
    let mut channel = "global";
    if let Some(r) = rest.strip_prefix("*DEAD* ") {
        dead = Some(true);
        rest = r;
    } else if let Some(r) = rest.strip_prefix("*SPEC* ") {
        dead = None;
        rest = r;
    }
    if let Some(r) = rest.strip_prefix("(TEAM) ") {
        channel = "team";
        rest = r;
    }
    rest = rest.strip_prefix('\x03')?;
    rest = rest.strip_prefix(handle)?;
    rest = rest.strip_prefix("\x01 :  ")?;
    // Only the envelope's final transport line break is decoration.
    rest = rest.strip_suffix('\n').unwrap_or(rest);
    Some((rest, channel, dead))
}

#[derive(Clone, Serialize)]
pub struct Row {
    pub chat_id: String,
    pub source_ordinal: u64,
    pub demo_tick: u32,
    pub demo_time_ms: Option<u64>,
    pub round_number: Option<u64>,
    pub round_time_ms: Option<u64>,
    pub steam_id: String,
    pub handle: String,
    pub channel: String,
    pub is_dead: Option<bool>,
    pub text: String,
}
#[derive(Clone)]
pub struct Candidate {
    pub row: Row,
    pub epoch: u64,
    pub sources: u8,
}
pub struct Rows {
    pub output: Vec<Row>,
    pending: Vec<Candidate>,
    tick: Option<u32>,
    pub duplicates: u64,
    pub excluded: BTreeSet<u64>,
    text_bytes: usize,
}
impl Rows {
    pub fn new(excluded: BTreeSet<u64>) -> Self {
        Self {
            output: Vec::new(),
            pending: Vec::new(),
            tick: None,
            duplicates: 0,
            excluded,
            text_bytes: 0,
        }
    }
    pub fn advance(&mut self, tick: u32) {
        if self.tick != Some(tick) {
            self.flush();
            self.tick = Some(tick);
        }
    }
    pub fn flush(&mut self) {
        self.output.extend(self.pending.drain(..).map(|c| c.row));
    }
    pub fn add(&mut self, c: Candidate) -> Result<(), &'static str> {
        if self
            .excluded
            .contains(&c.row.steam_id.parse().map_err(|_| "invalid SteamID")?)
        {
            return Ok(());
        }
        self.advance(c.row.demo_tick);
        // Pair representations once per source, preserving same-source repeats.
        if let Some(old) = self.pending.iter_mut().find(|p| {
            p.epoch == c.epoch
                && p.row.steam_id == c.row.steam_id
                && p.row.text == c.row.text
                && p.sources & c.sources == 0
                && (p.row.channel == c.row.channel
                    || p.row.channel == "unknown"
                    || c.row.channel == "unknown")
                && (p.row.is_dead == c.row.is_dead
                    || p.row.is_dead.is_none()
                    || c.row.is_dead.is_none())
        }) {
            old.sources |= c.sources;
            if old.row.channel == "unknown" {
                old.row.channel = c.row.channel;
            }
            if old.row.is_dead.is_none() {
                old.row.is_dead = c.row.is_dead;
            }
            self.duplicates += 1;
            return Ok(());
        }
        if self.pending.len() >= MAX_PENDING || self.output.len() + self.pending.len() >= MAX_ROWS {
            return Err("chat row limit exceeded");
        }
        self.text_bytes += c.row.text.len() + c.row.handle.len();
        if self.text_bytes > 16 * 1024 * 1024 {
            return Err("chat text budget exceeded");
        }
        self.pending.push(c);
        Ok(())
    }
}
pub fn id(hash: &str, ordinal: u64) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("{hash}:chat:{ordinal}").as_bytes())
    )
}

/// Individual public-universe Steam3 or legacy Steam2; never group/bot IDs.
pub fn individual_steam(text: &str) -> Option<u64> {
    if let Some(account) = text.strip_prefix("[U:1:").and_then(|s| s.strip_suffix(']')) {
        if account.is_empty() || !account.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return tf2_extract::individual_steam64(text);
    }
    let mut parts = text.split(':');
    if !matches!(parts.next(), Some("STEAM_0" | "STEAM_1")) {
        return None;
    }
    let parity = match parts.next()? {
        "0" => 0,
        "1" => 1,
        _ => return None,
    };
    let half = parts.next()?;
    if parts.next().is_some() || half.is_empty() || !half.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let account = half
        .parse::<u32>()
        .ok()?
        .checked_mul(2)?
        .checked_add(parity)?;
    if account == 0 {
        return None;
    }
    Some(76561197960265728 + u64::from(account))
}
