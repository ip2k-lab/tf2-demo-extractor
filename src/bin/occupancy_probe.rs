use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
};
use tf_demo_parser::demo::{
    data::{DemoTick, UserInfo},
    gameevent_gen::GameEvent,
    message::packetentities::UpdateType,
    message::{Message, MessageType},
    packet::stringtable::StringTableEntry,
    parser::{DemoParser, MessageHandler},
    sendprop::{SendPropIdentifier, SendPropValue},
};
use tf_demo_parser::{Demo, ParserState};
#[derive(Default, Clone)]
struct Slot {
    vals: HashMap<&'static str, i64>,
    user: Option<(u32, bool, bool)>,
    identity: Option<[u8; 32]>,
}
struct Probe {
    ids: HashMap<SendPropIdentifier, (&'static str, usize)>,
    slots: Vec<Slot>,
    hits: BTreeMap<&'static str, u64>,
    snapshots: Vec<serde_json::Value>,
    resources: u64,
    max_players: u8,
    resource_active: bool,
    resource_entity: Option<usize>,
}
impl Default for Probe {
    fn default() -> Self {
        let mut ids = HashMap::new();
        for name in [
            "m_bConnected",
            "m_iTeam",
            "m_iUserID",
            "m_iScore",
            "m_iTotalScore",
            "m_iPlayerClass",
            "m_iConnectionState",
        ] {
            for slot in 0..129 {
                ids.insert(
                    SendPropIdentifier::new(name, &format!("{slot:03}")),
                    (name, slot),
                );
            }
        }
        Self {
            ids,
            slots: vec![Slot::default(); 129],
            hits: BTreeMap::new(),
            snapshots: vec![],
            resources: 0,
            max_players: 0,
            resource_active: false,
            resource_entity: None,
        }
    }
}
impl Probe {
    fn clear_resource(&mut self) {
        for slot in &mut self.slots {
            *slot = Slot::default();
        }
        self.resource_active = false;
        self.resource_entity = None;
    }

    fn update_user(
        &mut self,
        index: usize,
        user: Option<(u32, bool, bool)>,
        identity: Option<[u8; 32]>,
    ) {
        if let Some(slot) = self.slots.get_mut(index) {
            if slot.user != user || slot.identity != identity {
                slot.vals.clear();
            }
            slot.user = user;
            slot.identity = identity;
        }
    }

    fn resource_transition(&mut self, update: UpdateType) -> bool {
        match update {
            UpdateType::Enter => {
                if self.resource_active {
                    // An unexpected re-entry may belong to a new resource epoch.
                    self.clear_resource();
                } else {
                    // Userinfo may precede the first baseline for this resource.
                    for slot in &mut self.slots {
                        slot.vals.clear();
                    }
                }
                self.resource_active = true;
                true
            }
            UpdateType::Leave | UpdateType::Delete => {
                self.clear_resource();
                false
            }
            UpdateType::Delta => self.resource_active,
        }
    }

    fn accept_resource(&mut self, entity: usize, update: UpdateType, is_resource: bool) -> bool {
        match update {
            UpdateType::Leave | UpdateType::Delete if self.resource_entity == Some(entity) => {
                self.resource_transition(update);
                false
            }
            UpdateType::Enter if is_resource => {
                self.resource_transition(update);
                self.resource_entity = Some(entity);
                true
            }
            UpdateType::Delta if is_resource && self.resource_entity == Some(entity) => {
                self.resource_active
            }
            _ => false,
        }
    }

    fn update_slot(&mut self, index: usize, updates: Vec<(&'static str, i64)>) {
        let slot = &mut self.slots[index];
        let connection = updates
            .iter()
            .find(|(name, _)| *name == "m_bConnected")
            .map(|(_, n)| *n);
        let userid = updates
            .iter()
            .find(|(name, _)| *name == "m_iUserID")
            .map(|(_, n)| *n);
        let changed_user =
            userid.is_some_and(|id| slot.vals.get("m_iUserID").is_some_and(|old| *old != id));
        let connection_changed =
            connection.is_some_and(|n| slot.vals.get("m_bConnected").is_some_and(|old| *old != n));
        if changed_user || connection_changed {
            slot.vals.clear();
        }
        if connection == Some(0) {
            slot.vals.clear();
            slot.vals.insert("m_bConnected", 0);
            slot.user = None;
            slot.identity = None;
            return;
        }
        for (name, value) in updates {
            slot.vals.insert(name, value);
        }
    }

    fn snap(&mut self, kind: &str, tick: u32, panel: Option<[(u16, u16); 3]>) {
        let known = self
            .slots
            .iter()
            .skip(1)
            .take(self.max_players as usize)
            .filter(|s| s.vals.contains_key("m_bConnected"))
            .count();
        let mut connected = 0;
        let mut mapped = 0;
        let mut humans = 0;
        let mut bots = 0;
        let mut spectators = 0;
        let mut classes = 0;
        let mut scores = 0;
        for s in self.slots.iter().skip(1).take(self.max_players as usize) {
            if s.vals.get("m_bConnected") != Some(&1) {
                continue;
            }
            connected += 1;
            if let Some((uid, bot, tv)) = s.user {
                if s.vals.get("m_iUserID") == Some(&(uid as i64)) {
                    mapped += 1;
                    if bot {
                        bots += 1
                    } else if !tv {
                        humans += 1
                    }
                }
            }
            if s.vals.get("m_iTeam") == Some(&1) {
                spectators += 1
            }
            if s.vals.get("m_iPlayerClass").is_some_and(|x| *x > 0) {
                classes += 1
            }
            if s.vals.contains_key("m_iTotalScore") {
                scores += 1
            }
        }
        let (mut total_comparable, mut score_comparable, mut total_equal, mut score_equal) =
            (0, 0, 0, 0);
        if let Some(p) = panel {
            for (slot, points) in p {
                if slot == 0 || slot > u16::from(self.max_players) {
                    continue;
                }
                let Some(s) = self.slots.get(slot as usize) else {
                    continue;
                };
                let correlated = s.vals.get("m_bConnected") == Some(&1)
                    && s.user
                        .is_some_and(|(uid, _, _)| s.vals.get("m_iUserID") == Some(&(uid as i64)));
                if !correlated {
                    continue;
                }
                if let Some(score) = s.vals.get("m_iTotalScore") {
                    total_comparable += 1;
                    if *score == i64::from(points) {
                        total_equal += 1;
                    }
                }
                if let Some(score) = s.vals.get("m_iScore") {
                    score_comparable += 1;
                    if *score == i64::from(points) {
                        score_equal += 1;
                    }
                }
            }
        }
        self.snapshots.push(serde_json::json!({"kind":kind,"tick":tick,"max_players":self.max_players,"connected_slots_known":known,"all_advertised_slots_observed":self.max_players>0 && known==self.max_players as usize,"all_connected_userids_correlated":self.max_players>0 && known==self.max_players as usize && mapped==connected,"connected":connected,"userinfo_userid_correlated":mapped,"humans_correlated":humans,"bots_correlated":bots,"spectators":spectators,"nonzero_classes":classes,"total_score_known":scores,"panel_total_comparable":total_comparable,"panel_score_comparable":score_comparable,"panel_equals_total":total_equal,"panel_equals_score":score_equal}));
    }
}
impl MessageHandler for Probe {
    type Output = Self;
    fn does_handle(t: MessageType) -> bool {
        matches!(
            t,
            MessageType::PacketEntities | MessageType::GameEvent | MessageType::ServerInfo
        )
    }
    fn handle_message(&mut self, m: &Message, t: DemoTick, s: &ParserState) {
        match m {
            Message::ServerInfo(v) => {
                self.clear_resource();
                self.max_players = v.max_player_count;
            }
            Message::PacketEntities(p) => {
                for e in &p.entities {
                    let is_resource = s
                        .server_classes
                        .get(usize::from(e.server_class))
                        .is_some_and(|x| x.name == "CTFPlayerResource");
                    if self.accept_resource(usize::from(e.entity_index), e.update_type, is_resource)
                    {
                        self.resources += 1;
                        let mut updates: BTreeMap<usize, Vec<(&'static str, i64)>> =
                            BTreeMap::new();
                        for prop in e.props(s) {
                            if let Some((name, slot)) = self.ids.get(&prop.identifier) {
                                *self.hits.entry(name).or_default() += 1;
                                if let SendPropValue::Integer(n) = prop.value {
                                    updates.entry(*slot).or_default().push((name, n));
                                }
                            }
                        }
                        for (slot, fields) in updates {
                            self.update_slot(slot, fields);
                        }
                    }
                }
            }
            Message::GameEvent(e) => match &e.event {
                GameEvent::TeamPlayRoundStart(_) => self.snap("start", u32::from(t), None),
                GameEvent::TeamPlayRoundWin(_) => self.snap("win", u32::from(t), None),
                GameEvent::TeamPlayWinPanel(v) => self.snap(
                    "panel",
                    u32::from(t),
                    Some([
                        (v.player_1, v.player_1_points),
                        (v.player_2, v.player_2_points),
                        (v.player_3, v.player_3_points),
                    ]),
                ),
                _ => {}
            },
            _ => {}
        }
    }
    fn handle_string_entry(
        &mut self,
        table: &str,
        index: usize,
        e: &StringTableEntry,
        _: &ParserState,
    ) {
        if table != "userinfo" {
            return;
        }
        let index_slot = e
            .text
            .as_ref()
            .and_then(|t| t.parse::<usize>().ok())
            .unwrap_or(index)
            .saturating_add(1);
        let user = UserInfo::parse_from_string_table(
            index as u16,
            e.text.as_ref().map(|t| t.as_ref()),
            e.extra_data.as_ref().map(|d| d.data.clone()),
        )
        .ok()
        .flatten()
        .map(|u| {
            (
                usize::from(u.entity_id),
                (
                    u32::from(u.player_info.user_id),
                    u.player_info.is_fake_player != 0,
                    u.player_info.is_hl_tv != 0 || u.player_info.is_replay != 0,
                ),
                Sha256::digest(u.player_info.steam_id.as_bytes()).into(),
            )
        });
        match user {
            Some((slot, value, identity)) if slot == index_slot => {
                self.update_user(slot, Some(value), Some(identity))
            }
            _ => self.update_user(index_slot, None, None),
        }
    }
    fn into_output(self, _: &ParserState) -> Self {
        self
    }
}
fn main() -> anyhow::Result<()> {
    let path = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: occupancy_probe DEMO"))?;
    if fs::metadata(&path)?.len() > 512 * 1024 * 1024 {
        anyhow::bail!("demo exceeds 512 MiB diagnostic limit");
    }
    let bytes = fs::read(path)?;
    let d = Demo::new(&bytes);
    let (_h, p) = DemoParser::new_with_analyser(d.get_stream(), Probe::default()).parse()?;
    println!(
        "{}",
        serde_json::json!({"max_players":p.max_players,"connected_known_slots":p.slots.iter().skip(1).take(p.max_players as usize).filter(|x|x.vals.contains_key("m_bConnected")).count(),"resource_updates":p.resources,"field_updates":p.hits,"snapshots":p.snapshots})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coverage_requires_all_slots_and_matching_userids() {
        let mut p = Probe::default();
        p.max_players = 2;
        p.slots[1].vals.insert("m_bConnected", 1);
        p.slots[1].vals.insert("m_iUserID", 7);
        p.slots[1].user = Some((7, false, false));
        p.snap("start", 10, None);
        assert_eq!(p.snapshots[0]["all_advertised_slots_observed"], false);
        p.slots[2].vals.insert("m_bConnected", 0);
        p.snap("start", 11, None);
        assert_eq!(p.snapshots[1]["all_advertised_slots_observed"], true);
        assert_eq!(p.snapshots[1]["all_connected_userids_correlated"], true);
        p.slots[1].user = Some((8, false, false));
        p.snap("start", 12, None);
        assert_eq!(p.snapshots[2]["all_connected_userids_correlated"], false);
    }
    #[test]
    fn bots_and_spectators_are_counted_separately() {
        let mut p = Probe::default();
        p.max_players = 2;
        for (i, bot, team) in [(1, false, 1), (2, true, 2)] {
            p.slots[i].vals.insert("m_bConnected", 1);
            p.slots[i].vals.insert("m_iUserID", i as i64);
            p.slots[i].vals.insert("m_iTeam", team);
            p.slots[i].user = Some((i as u32, bot, false));
        }
        p.snap("win", 20, None);
        assert_eq!(p.snapshots[0]["humans_correlated"], 1);
        assert_eq!(p.snapshots[0]["bots_correlated"], 1);
        assert_eq!(p.snapshots[0]["spectators"], 1);
    }
    #[test]
    fn panel_counts_only_present_fields_for_current_correlated_slots() {
        let mut p = Probe::default();
        p.max_players = 3;
        for i in 1..=3 {
            p.slots[i].vals.insert("m_bConnected", 1);
            p.slots[i].vals.insert("m_iUserID", i as i64);
            p.slots[i].user = Some((i as u32, false, false));
        }
        p.slots[1].vals.insert("m_iScore", 10);
        p.slots[2].vals.insert("m_iTotalScore", 20);
        p.slots[3].user = Some((99, false, false));
        p.slots[3].vals.insert("m_iScore", 30);
        p.snap("panel", 1, Some([(1, 10), (2, 20), (3, 30)]));
        let row = &p.snapshots[0];
        assert_eq!(row["panel_score_comparable"], 1);
        assert_eq!(row["panel_total_comparable"], 1);
        assert_eq!(row["panel_equals_score"], 1);
        assert_eq!(row["panel_equals_total"], 1);
        p.max_players = u8::MAX;
        p.snap("panel", 2, Some([(200, 1), (0, 0), (0, 0)]));
        assert_eq!(p.snapshots[1]["panel_score_comparable"], 0);
    }

    #[test]
    fn reconnect_identity_change_and_resource_leave_invalidate_old_fields() {
        let mut p = Probe::default();
        p.max_players = 1;
        p.update_user(1, Some((7, false, false)), Some([7; 32]));
        p.update_slot(
            1,
            vec![("m_bConnected", 1), ("m_iUserID", 7), ("m_iScore", 9)],
        );
        p.update_slot(1, vec![("m_bConnected", 0), ("m_iScore", 9)]);
        assert_eq!(p.slots[1].vals.get("m_iScore"), None);
        p.update_user(1, Some((8, false, false)), Some([8; 32]));
        p.update_slot(1, vec![("m_bConnected", 1), ("m_iUserID", 8)]);
        p.snap("panel", 1, Some([(1, 9), (0, 0), (0, 0)]));
        assert_eq!(p.snapshots[0]["panel_score_comparable"], 0);
        p.update_slot(1, vec![("m_iScore", 4)]);
        p.update_user(1, Some((8, false, false)), Some([9; 32]));
        assert!(p.slots[1].vals.is_empty());
        assert!(p.resource_transition(UpdateType::Enter));
        p.update_user(1, Some((9, false, false)), Some([9; 32]));
        p.update_slot(
            1,
            vec![("m_bConnected", 1), ("m_iUserID", 9), ("m_iScore", 4)],
        );
        assert!(!p.resource_transition(UpdateType::Leave));
        assert!(!p.resource_transition(UpdateType::Delta));
        assert!(p.slots[1].vals.is_empty());
        assert_eq!(p.slots[1].user, None);
        assert!(!p.resource_active);
        // Fresh userinfo may legitimately arrive before a new resource baseline.
        p.update_user(1, Some((10, false, false)), Some([10; 32]));
        assert!(p.resource_transition(UpdateType::Enter));
        assert_eq!(p.slots[1].user, Some((10, false, false)));
        p.update_slot(1, vec![("m_bConnected", 1), ("m_iUserID", 10)]);
        // A repeated Enter without a matching Leave is not evidence of continuity.
        assert!(p.resource_transition(UpdateType::Enter));
        assert_eq!(p.slots[1].user, None);
        assert!(p.slots[1].vals.is_empty());
        // Parser may report class zero on a leave when its class cache is absent.
        assert!(p.accept_resource(42, UpdateType::Enter, true));
        p.update_user(1, Some((10, false, false)), Some([10; 32]));
        p.update_slot(
            1,
            vec![("m_bConnected", 1), ("m_iUserID", 10), ("m_iScore", 5)],
        );
        assert!(!p.accept_resource(99, UpdateType::Leave, false));
        assert_eq!(p.slots[1].vals.get("m_iScore"), Some(&5));
        assert!(!p.accept_resource(42, UpdateType::Leave, false));
        assert!(p.slots[1].vals.is_empty());
        assert!(!p.accept_resource(42, UpdateType::Delta, true));
    }
}
