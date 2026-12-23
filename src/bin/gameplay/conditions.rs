//! Opt-in condition rises. Uses the gameplay parser's reviewed identity authority;
//! never replaces schema-1 events, emits provider/weapon claims, or treats Enter as an edge.
use super::{State, native_audit};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tf_demo_parser::{
    ParserState,
    demo::{
        gameevent_gen::GameEvent,
        message::{
            Message,
            packetentities::{PacketEntity, UpdateType},
        },
        packet::{Packet, datatable::ParseSendTable},
        sendprop::SendPropIdentifier as Id,
    },
};

pub(super) const POLICY: &str = "8112eb25c817f73df1024426797e2a0d17016143b286c62344ccb30e7dcdf2e6";
const LIMIT: usize = 100_000;
const ORDER_SCALE: u64 = 1_048_576;
const WORDS: [(&str, &str); 6] = [
    ("DT_TFPlayerShared", "m_nPlayerCond"),
    ("DT_TFPlayerConditionListExclusive", "_condition_bits"),
    ("DT_TFPlayerShared", "m_nPlayerCondEx"),
    ("DT_TFPlayerShared", "m_nPlayerCondEx2"),
    ("DT_TFPlayerShared", "m_nPlayerCondEx3"),
    ("DT_TFPlayerShared", "m_nPlayerCondEx4"),
];
const LIFE: Id = Id::new("DT_BasePlayer", "m_lifeState");
const CLASS: Id = Id::new("DT_TFPlayerClassShared", "m_iClass");
const FAMILIES: [(&str, &[u16]); 3] = [
    ("condition_blast_jump", &[81]),
    ("condition_invulnerable", &[5, 51, 52, 57]),
    (
        "condition_critical_boost",
        &[11, 33, 34, 35, 37, 38, 39, 40, 56, 105],
    ),
];
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Subject {
    pub steam: u64,
    pub user: u16,
    pub epoch: u64,
}
#[derive(Default)]
struct Player {
    serial: Option<u32>,
    words: [Option<u32>; 6],
    life: Option<u32>,
    class: Option<u32>,
    subject: Option<Subject>,
    previous: [Option<bool>; 3],
    tick: Option<u32>,
    baseline: bool,
}
struct Candidate {
    message: u64,
    entity: usize,
    family: usize,
    row: Value,
}
#[derive(Default)]
pub(super) struct Collector {
    players: BTreeMap<usize, Player>,
    verified: BTreeSet<Id>,
    present: [bool; 6],
    message: u64,
    legacy_messages: Vec<u64>,
    candidates: Vec<Candidate>,
    interval: Option<f64>,
    native_jumps: bool,
    server_seen: bool,
    tables_seen: bool,
    last_tick: Option<u32>,
    failed: bool,
    counts: BTreeMap<&'static str, u64>,
}
fn bit(words: &[Option<u32>; 6], present: &[bool; 6], n: u16) -> Option<bool> {
    let mask = 1u32 << (n % 32);
    if n < 32 {
        if !present[0] && !present[1] {
            return None;
        }
        let a = if present[0] {
            words[0].map(|w| w & mask != 0)
        } else {
            Some(false)
        };
        let b = if present[1] {
            words[1].map(|w| w & mask != 0)
        } else {
            Some(false)
        };
        if a == Some(true) || b == Some(true) {
            Some(true)
        } else if a == Some(false) && b == Some(false) {
            Some(false)
        } else {
            None
        }
    } else {
        let i = usize::from(n / 32) + 1;
        if present[i] {
            words[i].map(|w| w & mask != 0)
        } else {
            None
        }
    }
}
fn family(words: &[Option<u32>; 6], present: &[bool; 6], flags: &[u16]) -> Option<bool> {
    let values: Vec<_> = flags.iter().map(|n| bit(words, present, *n)).collect();
    if values.contains(&Some(true)) {
        Some(true)
    } else if values.iter().all(|v| *v == Some(false)) {
        Some(false)
    } else {
        None
    }
}
impl Collector {
    pub(super) fn message_number(&self) -> u64 {
        self.message
    }
    pub(super) fn begin_message(&mut self) {
        self.message += 1;
        if self.message > 5_000_000 {
            self.failed = true;
        }
    }
    fn count(&mut self, key: &'static str) {
        *self.counts.entry(key).or_default() += 1;
    }
    pub(super) fn tables(&mut self, tables: &[ParseSendTable]) {
        self.verified.clear();
        self.present = [false; 6];
        self.tables_seen = true;
        self.reset(true);
        for table in tables {
            for prop in &table.props {
                let id = Id::new(table.name.as_str(), prop.name.as_str());
                if prop.identifier != id {
                    if id == LIFE || id == CLASS || WORDS.iter().any(|(t, n)| Id::new(t, n) == id) {
                        self.failed = true;
                    }
                    continue;
                }
                for (i, (t, n)) in WORDS.iter().enumerate() {
                    if table.name.as_str() == *t && prop.name.as_str() == *n {
                        self.present[i] = true;
                        self.verified.insert(id);
                    }
                }
                if id == LIFE || id == CLASS {
                    self.verified.insert(id);
                }
            }
        }
    }
    pub(super) fn reset(&mut self, clear_network: bool) {
        if clear_network {
            self.players.clear();
        } else {
            for p in self.players.values_mut() {
                p.baseline = true;
                p.previous = [None; 3];
                p.tick = None;
            }
        }
        self.count("resets");
    }
    pub(super) fn begin_packet(&mut self, tick: u32, full: bool) {
        if self.last_tick.is_some_and(|old| tick < old) {
            self.reset(true);
            self.count("backward_tick");
        }
        if full {
            self.reset(false);
            self.count("table_reset");
        }
        self.last_tick = Some(tick);
    }
    pub(super) fn identities(&mut self, resolve: impl Fn(usize) -> Option<Subject>) {
        for (id, p) in &mut self.players {
            if p.subject != resolve(*id) {
                p.baseline = true;
                p.previous = [None; 3];
                p.tick = None;
            }
        }
    }
    pub(super) fn message(
        &mut self,
        m: &Message,
        tick: u32,
        parser: &ParserState,
        classes: &[String],
        resolve: impl Fn(usize) -> Option<Subject>,
    ) {
        if self.message == 0 || self.message > 5_000_000 {
            self.failed = true;
            return;
        }
        match m {
            Message::ServerInfo(v) => {
                if self.server_seen {
                    self.reset(true);
                }
                self.server_seen = true;
                self.interval = (v.stv
                    && v.interval_per_tick.is_finite()
                    && v.interval_per_tick >= 0.001
                    && v.interval_per_tick <= 0.1)
                    .then_some(f64::from(v.interval_per_tick));
            }
            Message::GameEvent(v) => {
                self.legacy_messages.push(self.message);
                match &v.event {
                    GameEvent::RocketJump(_) | GameEvent::StickyJump(_) => self.native_jumps = true,
                    GameEvent::PlayerDeath(e) => self.reset_user(e.user_id),
                    GameEvent::PlayerSpawn(e) => self.reset_user(e.user_id),
                    GameEvent::PlayerChangeClass(e) => self.reset_user(e.user_id),
                    GameEvent::PlayerDisconnect(e) => self.reset_user(e.user_id),
                    _ => {}
                }
            }
            Message::PacketEntities(packet) => {
                for e in &packet.entities {
                    let id = usize::from(e.entity_index);
                    if !(1..=256).contains(&id) {
                        continue;
                    }
                    if !classes
                        .get(usize::from(e.server_class))
                        .is_some_and(|s| s == "CTFPlayer")
                    {
                        self.players.remove(&id);
                        continue;
                    }
                    self.entity(e, tick, parser, resolve(id));
                }
                for id in &packet.removed_entities {
                    self.players.remove(&usize::from(*id));
                }
            }
            _ => {}
        }
    }
    fn reset_user(&mut self, user: u16) {
        for p in self.players.values_mut() {
            if p.subject.is_some_and(|s| s.user == user) {
                p.baseline = true;
                p.previous = [None; 3];
                p.tick = None;
            }
        }
    }
    fn entity(
        &mut self,
        e: &PacketEntity,
        tick: u32,
        parser: &ParserState,
        subject: Option<Subject>,
    ) {
        let id = usize::from(e.entity_index);
        if matches!(e.update_type, UpdateType::Leave | UpdateType::Delete) || !e.in_pvs {
            self.players.remove(&id);
            self.count("visibility_or_delete_reset");
            return;
        }
        let mut p = self.players.remove(&id).unwrap_or_default();
        let enter = e.update_type == UpdateType::Enter;
        if enter {
            p = Player {
                serial: Some(e.serial_number),
                baseline: true,
                ..Default::default()
            };
            self.count("enter_baselines");
        }
        let old_class = p.class;
        let old_life = p.life;
        let mut reset = enter || p.baseline || subject != p.subject || p.tick.is_none();
        let mut valid = true;
        for prop in e.props(parser) {
            if !self.verified.contains(&prop.identifier) {
                continue;
            }
            let value = i64::try_from(&prop.value)
                .ok()
                .filter(|n| (i64::from(i32::MIN)..=i64::from(u32::MAX)).contains(n))
                .map(|n| n as u32);
            if value.is_none() {
                valid = false;
            }
            if prop.identifier == LIFE {
                p.life = value
            } else if prop.identifier == CLASS {
                p.class = value
            } else {
                for (i, (t, n)) in WORDS.iter().enumerate() {
                    if prop.identifier == Id::new(t, n) {
                        p.words[i] = value;
                    }
                }
            }
        }
        reset |= !valid
            || (old_class.is_some() && p.class != old_class)
            || (old_life.is_some() && p.life != old_life)
            || p.tick.is_some_and(|t| tick < t);
        let known_alive_class = old_life == Some(0)
            && p.life == Some(0)
            && old_class == p.class
            && (1..=9).contains(&p.class.unwrap_or(0));
        for (i, (kind, flags)) in FAMILIES.iter().enumerate() {
            let now = family(&p.words, &self.present, flags);
            if !reset && p.previous[i] == Some(false) && now == Some(true) {
                self.count("witnessed_rises");
                if let (Some(subject), Some(serial), Some(previous), Some(interval)) =
                    (subject, p.serial, p.tick, self.interval)
                {
                    if known_alive_class
                        && p.subject == Some(subject)
                        && subject.epoch > 0
                        && subject.epoch <= 9_007_199_254_740_991
                        && previous < tick
                        && f64::from(tick - previous) * interval <= 1.0
                    {
                        if self.candidates.len() >= LIMIT {
                            self.failed = true;
                            break;
                        }
                        let time = (f64::from(tick) * interval * 1000.0).round() as u64;
                        let evidence = json!({"policy_sha256":POLICY,"native_message_ordinal":self.message,"entity_index":id,"serial_number":serial,"identity_epoch":subject.epoch,"previous_tick":previous,"interval_per_tick":interval});
                        let row = json!({"kind":kind,"demo_tick":tick,"demo_time_ms":time,"time_basis":"server_info_interval_per_tick",
                            "actor":{"steam_id":subject.steam.to_string(),"handle":null,"identity_status":"corroborated"},
                            "target":null,"actor_is_world":false,"participants":[],"team":null,"player_class":null,"actor_context_basis":null,
                            "location":null,"callout":null,"callout_basis":null,"evidence":evidence});
                        self.candidates.push(Candidate {
                            message: self.message,
                            entity: id,
                            family: i,
                            row,
                        });
                        self.count("eligible_rises");
                    } else {
                        self.count("endpoint_rejected");
                    }
                } else {
                    self.count("identity_or_clock_rejected");
                }
            }
            p.previous[i] = now;
        }
        p.subject = subject;
        p.tick = Some(tick);
        p.baseline = false;
        self.players.insert(id, p);
    }
    pub(super) fn finish(
        mut self,
        events: &mut Vec<Value>,
        hash: &str,
    ) -> Result<(Value, Vec<Value>)> {
        if self.failed {
            bail!("condition collector rejected incomplete or over-limit evidence")
        }
        let mut ordered = Vec::with_capacity(events.len() + self.candidates.len());
        for row in std::mem::take(events) {
            let old = row["source_ordinal"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("missing native event ordinal"))?;
            let message = if let Some(n) = row["evidence"]["native_message_ordinal"].as_u64() {
                n
            } else {
                *self
                    .legacy_messages
                    .get(
                        old.checked_sub(1)
                            .ok_or_else(|| anyhow::anyhow!("invalid native ordinal"))?
                            as usize,
                    )
                    .ok_or_else(|| anyhow::anyhow!("native ordering mismatch"))?
            };
            let entity = row["evidence"]["native_entity_index"].as_u64().unwrap_or(0) as usize;
            ordered.push((message, entity, 0usize, row));
        }
        for mut c in std::mem::take(&mut self.candidates) {
            if c.family == 0 && self.native_jumps {
                self.count("native_jump_suppressed");
                continue;
            }
            let serial = c.row["evidence"]["serial_number"].as_u64().unwrap();
            let kind = c.row["kind"].as_str().unwrap();
            c.row["event_id"] = json!(format!(
                "{:x}",
                Sha256::digest(format!(
                    "{hash}:{}:{}:{serial}:{kind}:condition_rise_v1",
                    c.message, c.entity
                ))
            ));
            ordered.push((c.message, c.entity, c.family + 1, c.row));
            self.count("emitted_rises");
        }
        if ordered.len() > LIMIT {
            bail!("combined gameplay row limit exceeded")
        }
        ordered.sort_by_key(|r| (r.0, r.1, r.2));
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        let mut gaps = BTreeMap::<usize, u64>::new();
        let mut previous_order = 0;
        for (i, (message, _, _, mut row)) in ordered.into_iter().enumerate() {
            row["evidence"]["native_message_ordinal"] = json!(message);
            if !seen.insert(row["event_id"].as_str().unwrap().to_owned()) {
                bail!("duplicate condition/gameplay event")
            }
            let before = self.legacy_messages.partition_point(|m| *m < message);
            let native = self.legacy_messages.get(before) == Some(&message);
            let numerator = if native {
                (before as u64 + 1) * ORDER_SCALE
            } else {
                let gap = gaps.entry(before).or_default();
                *gap += 1;
                if *gap >= ORDER_SCALE {
                    bail!("condition native ordering gap overflow")
                }
                before as u64 * ORDER_SCALE + *gap
            };
            if numerator <= previous_order {
                bail!("native event ordering is not unique")
            }
            previous_order = numerator;
            order.push(json!({"event_id":row["event_id"],"order_numerator":numerator}));
            row["source_ordinal"] = json!(i + 1);
            row["ordinal"] = json!(i + 1);
            events.push(row);
        }
        Ok((
            json!({"native_messages":self.message,"native_game_events":self.legacy_messages.len(),"native_jump_family_present":self.native_jumps,"counts":self.counts}),
            order,
        ))
    }
}
impl State {
    pub(super) fn begin_condition_packet(&mut self, packet: &Packet) {
        if let Some(collector) = &mut self.conditions {
            let tick = u32::from(packet.tick());
            let full_table = matches!(packet, Packet::StringTables(_));
            let replaced_tables = collector.tables_seen && matches!(packet, Packet::DataTables(_));
            if let Some(ids) = &mut self.generic {
                ids.begin_tick(tick);
                if full_table || replaced_tables {
                    ids.reset(native_audit::Lifecycle::TableReset);
                }
            }
            collector.begin_packet(tick, full_table);
        }
    }

    pub(super) fn begin_condition_message(&mut self, message: &Message, reset_userinfo: bool) {
        if let Some(collector) = &mut self.conditions {
            collector.begin_message();
            let replaced_server =
                collector.server_seen && matches!(message, Message::ServerInfo(_));
            if reset_userinfo || replaced_server {
                if let Some(ids) = &mut self.generic {
                    ids.reset(native_audit::Lifecycle::TableReset);
                }
            }
            if reset_userinfo {
                collector.reset(false);
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_pin_matches_exact_bytes() {
        assert_eq!(
            format!(
                "{:x}",
                Sha256::digest(include_bytes!("../../../condition-policy.json"))
            ),
            POLICY
        );
    }
    #[test]
    fn alias_union_and_family_transfers() {
        let present = [true; 6];
        let mut words = [Some(0); 6];
        words[0] = Some(1 << 11);
        assert_eq!(family(&words, &present, FAMILIES[2].1), Some(true));
        words[0] = Some(0);
        words[1] = Some(1 << 11);
        assert_eq!(family(&words, &present, FAMILIES[2].1), Some(true));
        words[1] = None;
        assert_eq!(family(&words, &present, FAMILIES[2].1), None);
    }
    use tf_demo_parser::demo::{
        message::packetentities::BaselineIndex,
        sendprop::{SendProp, SendPropValue},
    };
    fn subject(epoch: u64) -> Option<Subject> {
        Some(Subject {
            steam: 76561197960265729,
            user: 7,
            epoch,
        })
    }
    fn state() -> Collector {
        let mut c = Collector {
            present: [true; 6],
            interval: Some(0.015),
            ..Default::default()
        };
        for (t, n) in WORDS {
            c.verified.insert(Id::new(t, n));
        }
        c.verified.insert(LIFE);
        c.verified.insert(CLASS);
        c
    }
    fn entity(
        kind: UpdateType,
        serial: u32,
        low: u32,
        alias: u32,
        ex: u32,
        ex2: u32,
    ) -> PacketEntity {
        let mut props = Vec::new();
        for (i, value) in [low, alias, ex, ex2, 0, 0].into_iter().enumerate() {
            props.push(SendProp {
                identifier: Id::new(WORDS[i].0, WORDS[i].1),
                index: i as u32,
                value: SendPropValue::Integer(value as i64),
            });
        }
        props.push(SendProp {
            identifier: LIFE,
            index: 6,
            value: SendPropValue::Integer(0),
        });
        props.push(SendProp {
            identifier: CLASS,
            index: 7,
            value: SendPropValue::Integer(3),
        });
        PacketEntity {
            server_class: 0.into(),
            entity_index: 1usize.into(),
            props,
            in_pvs: true,
            update_type: kind,
            serial_number: serial,
            delay: None,
            delta: None,
            baseline_index: BaselineIndex::First,
        }
    }
    fn observe(c: &mut Collector, e: &PacketEntity, tick: u32, s: Option<Subject>) {
        c.message += 1;
        c.entity(e, tick, &ParserState::new(24, |_| true, true), s);
    }
    #[test]
    fn active_enter_and_family_transfer_are_not_rises() {
        let mut c = state();
        observe(
            &mut c,
            &entity(UpdateType::Enter, 7, 1 << 5, 1 << 11, 0, 1 << 17),
            1,
            subject(1),
        );
        assert!(c.candidates.is_empty());
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 1 << 11, 0, 1 << (52 - 32), 1 << 17),
            2,
            subject(1),
        );
        assert!(c.candidates.is_empty());
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 0, 0, 0, 0),
            3,
            subject(1),
        );
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 1 << 5, 1 << 11, 0, 1 << 17),
            4,
            subject(1),
        );
        assert_eq!(c.candidates.len(), 3);
        assert_eq!(c.players[&1].serial, Some(7));
    }
    #[test]
    fn visibility_and_serial_baselines_cannot_create_actions() {
        let mut c = state();
        observe(
            &mut c,
            &entity(UpdateType::Enter, 7, 0, 0, 0, 0),
            1,
            subject(1),
        );
        let mut leave = entity(UpdateType::Leave, 0, 0, 0, 0, 0);
        leave.in_pvs = false;
        observe(&mut c, &leave, 2, subject(1));
        observe(
            &mut c,
            &entity(UpdateType::Enter, 7, 1 << 5, 0, 0, 0),
            3,
            subject(1),
        );
        observe(
            &mut c,
            &entity(UpdateType::Enter, 8, 1 << 5, 0, 0, 0),
            4,
            subject(1),
        );
        assert!(c.candidates.is_empty());
    }
    #[test]
    fn transient_identity_collision_or_new_epoch_cannot_bridge_edges() {
        let mut c = state();
        observe(
            &mut c,
            &entity(UpdateType::Enter, 7, 0, 0, 0, 0),
            1,
            subject(1),
        );
        c.identities(|_| None);
        c.identities(|_| subject(1));
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 0),
            2,
            subject(1),
        );
        assert!(c.candidates.is_empty());
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 0, 0, 0, 0),
            3,
            subject(1),
        );
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 0),
            4,
            subject(2),
        );
        assert!(c.candidates.is_empty());
    }
    #[test]
    fn death_class_reset_and_recovery_are_baselines() {
        let mut c = state();
        observe(
            &mut c,
            &entity(UpdateType::Enter, 7, 0, 0, 0, 0),
            1,
            subject(1),
        );
        let mut e = entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 0);
        e.props.last_mut().unwrap().value = SendPropValue::Integer(4);
        observe(&mut c, &e, 2, subject(1));
        assert!(c.candidates.is_empty());
        c.reset_user(7);
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 0, 0, 0, 0),
            3,
            subject(1),
        );
        let mut dead = entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 0);
        dead.props[6].value = SendPropValue::Integer(1);
        observe(&mut c, &dead, 4, subject(1));
        assert!(c.candidates.is_empty());
    }
    #[test]
    fn unknown_words_and_newly_known_endpoints_do_not_qualify() {
        let mut c = state();
        let mut initial = entity(UpdateType::Enter, 7, 0, 0, 0, 0);
        initial.props.clear();
        observe(&mut c, &initial, 1, subject(1));
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 0),
            2,
            subject(1),
        );
        assert!(c.candidates.is_empty());
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 0, 0, 0, 0),
            3,
            subject(1),
        );
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 0),
            4,
            subject(1),
        );
        assert_eq!(c.candidates.len(), 1);
    }
    #[test]
    fn backward_packet_clears_network_and_requires_new_enter() {
        let mut c = state();
        c.begin_packet(100, false);
        observe(
            &mut c,
            &entity(UpdateType::Enter, 7, 0, 0, 0, 0),
            100,
            subject(1),
        );
        c.begin_packet(50, false);
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 0, 0, 0, 0),
            50,
            subject(1),
        );
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 0),
            51,
            subject(1),
        );
        assert!(c.candidates.is_empty());
    }
    #[test]
    fn same_tick_large_gap_and_unresolved_subject_are_rejected() {
        for (end, who, interval) in [
            (1, subject(1), Some(0.015)),
            (1000, subject(1), Some(0.015)),
            (2, None, Some(0.015)),
            (2, subject(1), None),
        ] {
            let mut c = state();
            c.interval = interval;
            observe(&mut c, &entity(UpdateType::Enter, 7, 0, 0, 0, 0), 1, who);
            observe(
                &mut c,
                &entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 0),
                end,
                who,
            );
            assert!(c.candidates.is_empty());
        }
    }
    #[test]
    fn native_ordering_and_demo_jump_dedup_preserve_existing_ids() {
        let mut c = state();
        observe(
            &mut c,
            &entity(UpdateType::Enter, 7, 0, 0, 0, 0),
            1,
            subject(1),
        );
        observe(
            &mut c,
            &entity(UpdateType::Delta, 0, 1 << 5, 0, 0, 1 << 17),
            2,
            subject(1),
        );
        c.native_jumps = true;
        c.message = 3;
        c.legacy_messages = vec![3];
        let old_id = "e".repeat(64);
        let mut rows = vec![
            json!({"event_id":old_id,"source_ordinal":1,"ordinal":1,"kind":"rocket_jump","evidence":{"event":"rocket_jump"}}),
        ];
        let (stats, order) = c.finish(&mut rows, &"a".repeat(64)).unwrap();
        assert_eq!(order[0]["order_numerator"], 1);
        assert_eq!(order[1]["order_numerator"], 1048576);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["kind"], "condition_invulnerable");
        assert_eq!(rows[0]["source_ordinal"], 1);
        assert_eq!(rows[1]["event_id"], old_id);
        assert_eq!(rows[1]["evidence"]["native_message_ordinal"], 3);
        assert_eq!(stats["counts"]["native_jump_suppressed"], 1);
    }
    #[test]
    fn inherited_active_parser_baseline_never_emits_rise() {
        use tf_demo_parser::demo::{
            message::packetentities::PacketEntitiesMessage, packet::datatable::SendTable,
        };
        let mut parser = ParserState::new(24, |_| true, true);
        parser.send_tables.push(SendTable {
            name: "DT_synthetic".into(),
            needs_decoder: false,
            flattened_props: vec![],
        });
        parser.handle_message(
            Message::PacketEntities(PacketEntitiesMessage {
                entities: vec![entity(UpdateType::Enter, 7, 1 << 5, 0, 0, 0)],
                updated_base_line: true,
                ..Default::default()
            }),
            0u32.into(),
        );
        let mut e = entity(UpdateType::Enter, 7, 0, 0, 0, 0);
        e.props.clear();
        e.delta = Some(0u32.into());
        e.baseline_index = BaselineIndex::Second;
        let mut c = state();
        c.entity(&e, 1, &parser, subject(1));
        assert_eq!(c.players[&1].previous[1], Some(true));
        assert!(c.candidates.is_empty());
    }
    #[test]
    fn policy_or_size_failure_prevents_partial_success() {
        let mut c = state();
        c.failed = true;
        assert!(c.finish(&mut vec![], &"a".repeat(64)).is_err());
    }
}
