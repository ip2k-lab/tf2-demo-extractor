//! Bounded per-subject consecutive-spawn observations. No identity is inferred here.
const SLOTS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub slot: usize,
    pub user: u16,
    pub account: u64,
    pub epoch: u64,
}
#[derive(Clone, Copy)]
pub struct Spawn {
    pub identity: Identity,
    pub tick: u32,
    pub time_ms: u64,
    pub event_index: usize,
    pub team: u8,
    pub class: u8,
}
pub struct Observations {
    slots: [Option<(Spawn, bool)>; SLOTS],
    causes: [&'static str; SLOTS],
    retract: Option<usize>,
    blocked_clock: Option<(u32, Option<u64>)>,
    // Only clocks currently ambiguous for a raw userid. Bounded, never served.
    guards: Vec<(u16, u32, Option<u64>)>,
    unseedable_clock: Option<(u32, Option<u64>)>,
    last_tick: Option<u32>,
    last_time_ms: Option<u64>,
    pub last_reason: &'static str,
}
impl Default for Observations {
    fn default() -> Self {
        Self {
            slots: [None; SLOTS],
            causes: ["first_observation"; SLOTS],
            retract: None,
            blocked_clock: None,
            guards: Vec::new(),
            unseedable_clock: None,
            last_tick: None,
            last_time_ms: None,
            last_reason: "first_observation",
        }
    }
}
impl Observations {
    pub fn reset_for(&mut self, reason: &'static str) {
        *self = Self::default();
        self.causes.fill(reason);
        self.last_reason = reason;
    }
    pub fn invalidate(&mut self, slot: usize) {
        self.invalidate_for(slot, "subject_invalidated");
    }
    pub fn invalidate_for(&mut self, slot: usize, reason: &'static str) {
        if slot < SLOTS {
            self.slots[slot] = None;
            self.causes[slot] = reason;
        }
    }
    pub fn unknown_spawn(&mut self) {
        self.reset_for("ambiguous_subject");
    }
    pub fn unknown_at(&mut self, tick: u32, time: Option<u64>) {
        self.unknown_for(None, tick, time, "ambiguous_subject");
    }
    // A trustworthy raw userid scopes invalidation even when it has no public
    // account. Only an actually ambiguous subject can invalidate all subjects.
    pub fn unknown_for(
        &mut self,
        user: Option<u16>,
        tick: u32,
        time: Option<u64>,
        reason: &'static str,
    ) -> Vec<usize> {
        let mut retract = Vec::new();
        for slot in 0..SLOTS {
            if let Some((p, _)) = self.slots[slot] {
                if user.is_none_or(|user| p.identity.user == user) {
                    if p.tick == tick || time == Some(p.time_ms) {
                        retract.push(p.event_index);
                    }
                    self.invalidate_for(slot, reason);
                }
            }
        }
        if let Some(user) = user {
            self.guards.retain(|(old, old_tick, old_time)| {
                *old != user
                    && (*old_tick >= tick || old_time.zip(time).is_some_and(|(a, b)| a >= b))
            });
            if self.guards.len() < SLOTS {
                self.guards.push((user, tick, time));
            } else {
                self.unseedable_clock = Some((tick, time));
            }
        } else {
            self.unknown_spawn();
            self.blocked_clock = Some((tick, time));
        }
        self.last_reason = reason;
        retract
    }
    pub fn take_retraction(&mut self) -> Option<usize> {
        self.retract.take()
    }
    fn blocked(clock: (u32, Option<u64>), spawn: Spawn) -> bool {
        spawn.tick <= clock.0 || clock.1.is_some_and(|time| spawn.time_ms <= time)
    }
    // This says only that a different class is seen at this recorded appearance.
    pub fn observe(&mut self, spawn: Spawn) -> bool {
        self.retract = None;
        if self.last_tick.is_some_and(|t| spawn.tick < t)
            || self.last_time_ms.is_some_and(|t| spawn.time_ms < t)
        {
            self.reset_for("clock_discontinuity");
        }
        self.last_tick = Some(spawn.tick);
        self.last_time_ms = Some(spawn.time_ms);
        let id = spawn.identity;
        if id.slot >= SLOTS
            || id.user == 0
            || id.user == u16::MAX
            || id.account == 0
            || id.epoch == 0
        {
            self.unknown_at(spawn.tick, Some(spawn.time_ms));
            return false;
        }
        if self
            .blocked_clock
            .is_some_and(|clock| Self::blocked(clock, spawn))
            || self
                .guards
                .iter()
                .any(|(user, tick, time)| *user == id.user && Self::blocked((*tick, *time), spawn))
        {
            self.last_reason = "ambiguous_clock";
            return false;
        }
        self.blocked_clock = None;
        self.guards
            .retain(|(_, tick, time)| Self::blocked((*tick, *time), spawn));
        let previous = self.slots[id.slot];
        if previous.is_none()
            && self
                .unseedable_clock
                .is_some_and(|clock| Self::blocked(clock, spawn))
        {
            self.last_reason = "ambiguous_clock_capacity";
            return false;
        }
        if previous.is_some_and(|(p, _)| spawn.tick <= p.tick || spawn.time_ms <= p.time_ms) {
            self.retract = previous.map(|(p, _)| p.event_index);
            self.slots[id.slot] = Some((spawn, false));
            self.last_reason = "ambiguous_clock";
            return false;
        }
        if !matches!(spawn.team, 2 | 3) || !(1..=9).contains(&spawn.class) {
            self.unknown_for(
                Some(id.user),
                spawn.tick,
                Some(spawn.time_ms),
                "unknown_team_or_class",
            );
            return false;
        }
        self.last_reason = match previous {
            None => self.causes[id.slot],
            Some((_, false)) => "prior_ambiguous_clock",
            Some((p, _)) if p.identity != id => "identity_epoch_changed",
            Some((p, _)) if p.team != spawn.team => "subject_team_changed",
            Some((p, _)) if p.class == spawn.class => "same_class",
            _ => "changed",
        };
        self.slots[id.slot] = Some((spawn, true));
        self.causes[id.slot] = "first_observation";
        self.last_reason == "changed"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn spawn(tick: u32, class: u8) -> Spawn {
        Spawn {
            identity: Identity {
                slot: 4,
                user: 12,
                account: 42,
                epoch: 1,
            },
            tick,
            time_ms: u64::from(tick) * 10,
            event_index: tick as usize,
            team: 2,
            class,
        }
    }
    #[test]
    fn first_same_and_change() {
        let mut state = Observations::default();
        assert!(!state.observe(spawn(1, 1)));
        assert!(!state.observe(spawn(2, 1)));
        assert!(state.observe(spawn(3, 8)));
        assert!(!state.observe(spawn(4, 8)));
    }
    #[test]
    fn identity_team_and_invalid_boundaries() {
        for replacement in [
            Identity {
                slot: 5,
                ..spawn(1, 1).identity
            },
            Identity {
                user: 13,
                ..spawn(1, 1).identity
            },
            Identity {
                account: 43,
                ..spawn(1, 1).identity
            },
            Identity {
                epoch: 2,
                ..spawn(1, 1).identity
            },
        ] {
            let mut state = Observations::default();
            state.observe(spawn(1, 1));
            assert!(!state.observe(Spawn {
                identity: replacement,
                ..spawn(2, 8)
            }));
        }
        let mut state = Observations::default();
        state.observe(spawn(1, 1));
        assert!(!state.observe(Spawn {
            team: 3,
            ..spawn(2, 8)
        }));
        assert!(!state.observe(Spawn {
            team: 0,
            ..spawn(3, 1)
        }));
        assert!(!state.observe(spawn(4, 8)));
        assert!(!state.observe(Spawn {
            class: 0,
            ..spawn(5, 1)
        }));
        assert!(!state.observe(spawn(6, 8)));
    }
    #[test]
    fn invalidation_and_demo_reset() {
        let mut state = Observations::default();
        state.observe(spawn(1, 1));
        state.invalidate(4);
        assert!(!state.observe(spawn(2, 8)));
        state.unknown_spawn();
        assert!(!state.observe(spawn(3, 1)));
        state.reset_for("full_reset");
        assert!(!state.observe(spawn(4, 8)));
    }
    #[test]
    fn simultaneous_and_backwards_cannot_bridge() {
        let mut state = Observations::default();
        state.observe(spawn(10, 1));
        assert!(!state.observe(spawn(10, 8)));
        assert!(!state.observe(spawn(11, 8)));
        assert!(!state.observe(spawn(9, 1)));
        assert!(!state.observe(Spawn {
            time_ms: 90,
            ..spawn(10, 8)
        }));
        assert!(!state.observe(spawn(11, 8)));
    }
    #[test]
    fn rounded_milliseconds_retract_candidate_and_require_fresh_baseline() {
        let mut state = Observations::default();
        assert!(!state.observe(spawn(1, 1)));
        assert!(state.observe(spawn(2, 8)));
        assert!(!state.observe(Spawn {
            time_ms: 20,
            ..spawn(3, 1)
        }));
        assert_eq!(state.take_retraction(), Some(2));
        assert!(!state.observe(spawn(4, 8)));
        assert!(state.observe(spawn(5, 1)));
    }
    #[test]
    fn raw_subject_scope_preserves_other_observations_and_clocks() {
        let mut state = Observations::default();
        state.observe(spawn(1, 1));
        assert!(
            state
                .unknown_for(Some(99), 2, Some(20), "public_actor_unidentified")
                .is_empty()
        );
        assert!(state.observe(spawn(2, 8)));
        assert!(
            state
                .unknown_for(Some(99), 2, Some(20), "subject_team_event")
                .is_empty()
        );
        assert_eq!(
            state.unknown_for(Some(12), 2, Some(20), "public_actor_unidentified"),
            vec![2]
        );
        assert!(!state.observe(spawn(2, 1)));
        assert!(!state.observe(spawn(3, 8)));
        assert!(state.observe(spawn(4, 1)));
    }
    #[test]
    fn unknown_subject_facts_cannot_seed_the_same_clock() {
        let mut state = Observations::default();
        state.observe(spawn(1, 1));
        assert!(!state.observe(Spawn {
            class: 0,
            ..spawn(2, 8)
        }));
        assert!(!state.observe(spawn(2, 8)));
        assert!(!state.observe(spawn(3, 1)));
        assert!(state.observe(spawn(4, 8)));
    }
}
