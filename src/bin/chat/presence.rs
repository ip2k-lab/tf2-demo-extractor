//! Human-presence intervals for chat sources outside the demo.
//!
//! SourceTV relay recordings carry no player chat. A server-log chat source is attributed by its
//! own Steam ID and placed by wall clock; this evidence lets that producer check
//! that the author was a connected human at the estimated tick and take the
//! handle the demo recorded for them then. Identity comes from the same
//! userinfo lifecycle as native chat: unique human slots with an individual
//! Steam ID. The file is not a chat file.
use crate::model::Identities;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_INTERVALS: usize = 100_000;

#[derive(Clone, Serialize, PartialEq, Debug)]
pub struct Interval {
    pub steam_id: String,
    pub handle: String,
    pub start_tick: u32,
    pub end_tick: u32,
}

#[derive(Default)]
pub struct Presence {
    open: BTreeMap<(u64, String), u32>,
    pub intervals: Vec<Interval>,
    last: Option<u32>,
}

impl Presence {
    /// Record who is present at `tick`, the first message of a new tick.
    pub fn observe(
        &mut self,
        tick: u32,
        ids: &Identities,
        excluded: &BTreeSet<u64>,
    ) -> Result<(), &'static str> {
        if self.last == Some(tick) {
            return Ok(());
        }
        let mut now = BTreeSet::new();
        for slot in ids.people.keys() {
            if let Some(person) = ids.resolve_slot(*slot) {
                if let Some(steam) = person.steam.filter(|s| !excluded.contains(s)) {
                    now.insert((steam, person.handle));
                }
            }
        }
        let end = self.last.unwrap_or(tick);
        let gone: Vec<_> = self
            .open
            .keys()
            .filter(|k| !now.contains(*k))
            .cloned()
            .collect();
        for key in gone {
            let start = self.open.remove(&key).expect("open key");
            self.close(key, start, end)?;
        }
        for key in now {
            self.open.entry(key).or_insert(tick);
        }
        self.last = Some(tick);
        Ok(())
    }

    fn close(&mut self, key: (u64, String), start: u32, end: u32) -> Result<(), &'static str> {
        if self.intervals.len() >= MAX_INTERVALS {
            return Err("presence interval limit exceeded");
        }
        self.intervals.push(Interval {
            steam_id: key.0.to_string(),
            handle: key.1,
            start_tick: start,
            end_tick: end.max(start),
        });
        Ok(())
    }

    /// Close every open interval at the last observed tick.
    pub fn finish(&mut self) -> Result<(), &'static str> {
        let end = self.last.unwrap_or(0);
        for (key, start) in std::mem::take(&mut self.open) {
            self.close(key, start, end)?;
        }
        self.intervals
            .sort_by(|a, b| (a.start_tick, &a.steam_id).cmp(&(b.start_tick, &b.steam_id)));
        Ok(())
    }

    pub fn last_tick(&self) -> Option<u32> {
        self.last
    }
}
