//! Aggregate-only probe of player-local audio data in one authorized demo.
use anyhow::Result;
use bitbuffer::BitRead;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};
use tf_demo_parser::{
    Demo, ParserState,
    demo::{
        data::{DemoTick, UserInfo},
        header::Header,
        message::{Message, MessageType, packetentities::UpdateType},
        packet::{
            datatable::{ParseSendTable, ServerClass},
            stringtable::StringTableEntry,
        },
        parser::{DemoHandler, MessageHandler, RawPacketStream},
        sendprop::{SendPropIdentifier, SendPropValue},
    },
};
#[derive(Default)]
struct State {
    names: BTreeMap<SendPropIdentifier, String>,
    counts: BTreeMap<String, u64>,
    entities: BTreeSet<u32>,
    values: BTreeMap<(u32, String), String>,
    slots: BTreeMap<usize, (u16, Option<u64>)>,
    serials: BTreeMap<u32, u32>,
    generation: u32,
    pairs: BTreeMap<(u32, u32), (Option<i64>, Option<i64>)>,
    paired: BTreeSet<(u32, u32)>,
    voice_pairs: BTreeSet<(u32, u32)>,
    view: BTreeSet<u32>,
    voice_overlaps: u64,
    voice_verified_packets: u64,
    paired_at_enter: u64,
    paired_after_enter: u64,
    distinct_pairs: BTreeSet<(i64, i64)>,
    codec: String,
    server_slots: BTreeSet<u32>,
}
fn wanted(table: &str, name: &str) -> bool {
    (table == "DT_Local" && (name.contains("m_audio.") || name.contains("FOVRate")))
        || ((table == "DT_TFLocalPlayerExclusive" || table == "DT_TFNonLocalPlayerExclusive")
            && name.contains("m_vecOrigin"))
}
fn nonzero(v: &SendPropValue) -> bool {
    match v {
        SendPropValue::Integer(x) => *x != 0,
        SendPropValue::Float(x) => *x != 0.0,
        SendPropValue::Vector(x) => x.x != 0.0 || x.y != 0.0 || x.z != 0.0,
        SendPropValue::VectorXY(x) => x.x != 0.0 || x.y != 0.0,
        SendPropValue::Array(x) => x.iter().any(nonzero),
        SendPropValue::String(x) => !x.is_empty(),
    }
}
#[derive(Clone)]
struct Probe(Rc<RefCell<State>>);
impl MessageHandler for Probe {
    type Output = ();
    fn does_handle(_: MessageType) -> bool {
        true
    }
    fn handle_data_tables(
        &mut self,
        tables: &[ParseSendTable],
        _: &[ServerClass],
        _: &ParserState,
    ) {
        let mut s = self.0.borrow_mut();
        for t in tables {
            for p in &t.props {
                let n = p.name.as_ref();
                if wanted(t.name.as_str(), n) {
                    let label = format!("{}.{}", t.name.as_str(), n);
                    s.names.insert(p.identifier, label);
                }
            }
        }
    }
    fn handle_message(&mut self, m: &Message, _: DemoTick, state: &ParserState) {
        let mut s = self.0.borrow_mut();
        match m {
            Message::ServerInfo(v) => {
                *s.counts
                    .entry(
                        if v.stv {
                            "serverinfo_stv_true"
                        } else {
                            "serverinfo_stv_false"
                        }
                        .into(),
                    )
                    .or_default() += 1;
                s.server_slots.insert(u32::from(v.player_slot) + 1);
            }
            Message::ParseSounds(v) => {
                *s.counts.entry("svc_sounds_messages".into()).or_default() += 1;
                *s.counts.entry("svc_sounds_entries".into()).or_default() += u64::from(v.num);
            }
            Message::SetView(v) => {
                *s.counts.entry("svc_setview".into()).or_default() += 1;
                s.view.insert(u32::from(v.index));
            }
            Message::VoiceInit(v) => s.codec = v.codec.clone(),
            Message::VoiceData(v) if s.codec == "steam" && v.length % 8 == 0 => {
                let slot = v.client as usize;
                let id = slot as u32 + 1;
                let mut payload = v.data.clone();
                if let Ok(bytes) = payload.read_bytes(v.length as usize / 8) {
                    if bytes.len() >= 12 {
                        if let Ok(wrapper) = tf2_extract::steam_voice::SteamVoice::parse(&bytes) {
                            if s.slots
                                .get(&slot)
                                .is_some_and(|(_, steam)| *steam == Some(wrapper.steam_id))
                            {
                                s.voice_verified_packets += 1;
                                if let Some(serial) = s.serials.get(&id).copied() {
                                    let key = (id, serial);
                                    s.voice_pairs.insert(key);
                                    if s.pairs.get(&key).is_some_and(|(ent, index)| {
                                        ent.is_some_and(|x| x > 0) && index.is_some_and(|x| x >= 0)
                                    }) {
                                        s.voice_overlaps += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Message::UserMessage(v) => {
                *s.counts
                    .entry(format!("usermessage_{}", v.message_type()))
                    .or_default() += 1;
            }
            Message::PacketEntities(v) => {
                for e in &v.entities {
                    let id = u32::from(e.entity_index);
                    if e.update_type == UpdateType::Enter {
                        s.pairs.retain(|(old, _), _| *old != id);
                    }
                    if matches!(e.update_type, UpdateType::Leave | UpdateType::Delete) {
                        s.pairs.retain(|(old, _), _| *old != id);
                        s.serials.remove(&id);
                    } else if e.update_type == UpdateType::Enter {
                        s.generation += 1;
                        let generation = s.generation;
                        s.serials.insert(id, generation);
                    }
                    let Some(serial) = s.serials.get(&id).copied() else {
                        continue;
                    };
                    let key = (id, serial);
                    for prop in e.props(state) {
                        if let Some(name) = s.names.get(&prop.identifier).cloned() {
                            if let SendPropValue::Integer(value) = prop.value {
                                if name == "DT_Local.m_audio.entIndex" {
                                    s.pairs.entry(key).or_default().0 = Some(value);
                                }
                                if name == "DT_Local.m_audio.soundscapeIndex" {
                                    s.pairs.entry(key).or_default().1 = Some(value);
                                }
                            }
                        }
                    }
                    if let Some((Some(ent), Some(index))) = s.pairs.get(&key).copied() {
                        if ent > 0 && index >= 0 {
                            s.distinct_pairs.insert((ent, index));
                            if s.paired.insert(key) {
                                if e.update_type == UpdateType::Enter {
                                    s.paired_at_enter += 1;
                                } else {
                                    s.paired_after_enter += 1;
                                }
                            }
                        }
                    }
                    for prop in &e.props {
                        if let Some(name) = s.names.get(&prop.identifier).cloned() {
                            s.entities.insert(id);
                            *s.counts.entry(format!("wire.{name}.total")).or_default() += 1;
                            if nonzero(&prop.value) {
                                *s.counts.entry(format!("wire.{name}.nonzero")).or_default() += 1;
                            }
                            let val = format!("{:?}", prop.value);
                            if s.values
                                .insert((id, name.clone()), val.clone())
                                .is_some_and(|old| old != val)
                            {
                                *s.counts
                                    .entry(format!("wire.{name}.transitions"))
                                    .or_default() += 1;
                            }
                        }
                    }
                    if e.update_type == UpdateType::Enter {
                        for prop in e.props(state) {
                            if let Some(name) = s.names.get(&prop.identifier).cloned() {
                                *s.counts
                                    .entry(format!("enter_with_baseline.{name}.total"))
                                    .or_default() += 1;
                                if nonzero(&prop.value) {
                                    *s.counts
                                        .entry(format!("enter_with_baseline.{name}.nonzero"))
                                        .or_default() += 1;
                                }
                            }
                        }
                    }
                }
                for id in &v.removed_entities {
                    let id = u32::from(*id);
                    s.serials.remove(&id);
                    s.pairs.retain(|(entity, _), _| *entity != id);
                }
            }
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
        let slot = e
            .text
            .as_ref()
            .and_then(|x| x.parse::<usize>().ok())
            .unwrap_or(index);
        let mut s = self.0.borrow_mut();
        match UserInfo::parse_from_string_table(
            index as u16,
            e.text.as_ref().map(|x| x.as_ref()),
            e.extra_data.as_ref().map(|d| d.data.clone()),
        ) {
            Ok(Some(info)) => {
                let identity = (
                    u16::from(info.player_info.user_id),
                    tf2_extract::individual_steam64(&info.player_info.steam_id),
                );
                if s.slots.get(&slot).is_some_and(|old| *old != identity) {
                    let id = slot as u32 + 1;
                    s.serials.remove(&id);
                    s.pairs.retain(|(entity, _), _| *entity != id);
                }
                s.slots.insert(slot, identity);
            }
            _ => {
                s.slots.remove(&slot);
                let id = slot as u32 + 1;
                s.serials.remove(&id);
                s.pairs.retain(|(entity, _), _| *entity != id);
            }
        }
    }
    fn into_output(self, _: &ParserState) {}
}
fn main() -> Result<()> {
    let path = std::env::args().nth(1).expect("demo path");
    let data = std::fs::read(path)?;
    let d = Demo::new(&data);
    let mut stream = d.get_stream();
    let header = Header::read(&mut stream)?;
    let state = Rc::new(RefCell::new(State::default()));
    let mut handler = DemoHandler::parse_all_with_analyser(Probe(state.clone()));
    handler.handle_header(&header);
    let mut packets = RawPacketStream::new(stream);
    while let Some(packet) = packets.next(&handler.state_handler)? {
        handler.handle_packet(packet)?;
    }
    drop(handler);
    let s = state.borrow();
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({"header_nick_is_sourcetv":header.nick.trim().eq_ignore_ascii_case("SourceTV"),"server_slot_matches_setview":!s.server_slots.is_disjoint(&s.view),"declared":s.names.values().collect::<Vec<_>>(),"entities":s.entities.len(),"paired_entity_epochs":s.paired.len(),"paired_matching_setview":s.paired.iter().filter(|(id,_)|s.view.contains(id)).count(),"paired_matching_corroborated_voice_epoch":s.paired.intersection(&s.voice_pairs).count(),"voice_packets_during_valid_pair":s.voice_overlaps,"voice_verified_packets":s.voice_verified_packets,"paired_at_enter":s.paired_at_enter,"paired_after_enter":s.paired_after_enter,"distinct_valid_pairs":s.distinct_pairs.len(),"counts":s.counts})
        )?
    );
    Ok(())
}
