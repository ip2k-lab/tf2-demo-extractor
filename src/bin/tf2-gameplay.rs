//! CPU-only, evidence-preserving TF2 game-event sidecar. Does not decode audio.
use bitbuffer::BitRead;
#[path = "gameplay/conditions.rs"]
mod conditions;
#[path = "shared/prefix.rs"]
mod prefix;

use anyhow::{Context, Result, bail};
use clap::Parser;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    rc::Rc,
};
use tf_demo_parser::{
    Demo, ParserState,
    demo::{
        data::{DemoTick, MaybeUtf8String, UserInfo},
        gameevent_gen::{GameEvent, ObjectDestroyedEvent, TeamPlayCaptureBlockedEvent},
        gamevent::{GameEventDefinition, GameEventEntry, GameEventValueType},
        header::Header,
        message::{Message, MessageType, packetentities::UpdateType},
        packet::datatable::{ParseSendTable, ServerClass},
        packet::stringtable::StringTableEntry,
        parser::{DemoHandler, MessageHandler, RawPacketStream},
        sendprop::SendPropIdentifier,
        vector::VectorXY,
    },
};

#[path = "../outfit/observation.rs"]
mod outfit;
#[path = "../outfit/diagnostics.rs"]
mod outfit_diagnostics;

/// Extract gameplay events (kills, captures, rounds and more) from a TF2 demo.
#[derive(Parser)]
struct Args {
    /// Demo file.
    input: PathBuf,
    /// Also record when player conditions start (output schema 2). Needs a
    /// SHA-256 as `--parser-revision`.
    #[arg(long, requires = "output")]
    include_condition_rises: bool,
    /// New output file. It must not exist yet.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Also write totals from reading players' cosmetic items (outfits), by outcome.
    /// Contains no player data.
    #[arg(long, requires = "output")]
    outfit_aggregate_output: Option<PathBuf>,
    /// Write a JSONL inventory of the raw game events. May contain player data.
    #[arg(long)]
    private_native_audit: Option<PathBuf>,
    /// Write every raw game event without loss, as JSONL. Contains player data.
    /// Needs this
    /// program's own SHA-256 as `--parser-revision`.
    #[arg(long)]
    private_complete_events: Option<PathBuf>,
    /// Write player events as a separate file. Needs
    /// `--private-native-audit` and `--player-events-generation`.
    #[arg(long, requires_all = ["private_native_audit", "player_events_generation"])]
    player_events_output: Option<PathBuf>,
    /// Generation number to store in the player-events file.
    #[arg(long, requires = "player_events_output")]
    player_events_generation: Option<u64>,
    /// Label for the parser build, copied into the output so results can be traced.
    #[arg(long, default_value = concat!("tf2-extract ", env!("CARGO_PKG_VERSION")))]
    parser_revision: String,
    /// Stop unless the demo has this SHA-256.
    #[arg(long)]
    expected_sha256: Option<String>,
    /// Accept a demo that was cut off (for example by a server crash) and use everything up to the last complete command.
    #[arg(long)]
    allow_truncated: bool,
}
#[derive(Clone)]
struct Person {
    user_id: u16,
    handle: String,
    steam: Option<u64>,
    verified: bool,
}
#[derive(Default)]
struct Position {
    xy: Option<(f32, f32, u32)>,
    z: Option<(f32, u32)>,
}
#[derive(Default)]
struct State {
    people: BTreeMap<usize, Person>,
    table_slots: BTreeMap<usize, usize>,
    events: Vec<Value>,
    source_ordinal: u64,
    interval: Option<f64>,
    basis: Option<&'static str>,
    hash: String,
    codec: String,
    class_names: Vec<String>,
    positions: BTreeMap<usize, Position>,
    map_observations: Vec<Value>,
    // Disabled for schema1. Authoritative generic evidence never changes the
    // existing voice-derived Person.verified or public schema1 DTO.
    generic: Option<native_audit::Identities>,
    conditions: Option<conditions::Collector>,
    // Independent instance: outfit evidence must not enable/change native output.
    outfit_ids: native_audit::Identities,
    gameplay_seen_sync: bool,
    gameplay_seen_live: bool,
    outfits: outfit::Observations,
    outfit_diagnostics: Option<outfit_diagnostics::Diagnostics>,
}
impl State {
    fn unknown_outfit_spawn(
        &mut self,
        user: Option<u16>,
        tick: u32,
        time: Option<u64>,
        reason: &'static str,
    ) {
        for index in self.outfits.unknown_for(user, tick, time, reason) {
            self.events[index]["actor_context_basis"] = json!("game_event");
        }
    }
    fn outfit_subject_boundary(
        &mut self,
        user: Option<u16>,
        tick: u32,
        reason: &'static str,
        departure: bool,
    ) {
        if departure {
            if let Some(user) = user {
                self.outfit_ids.outfit_departure(user);
            } else {
                self.outfit_ids.outfit_reset();
            }
        }
        let time = self
            .interval
            .map(|v| (f64::from(tick) * v * 1000.0).round() as u64);
        self.unknown_outfit_spawn(user, tick, time, reason);
    }
    fn add_spawn(
        &mut self,
        tick: u32,
        e: &tf_demo_parser::demo::gameevent_gen::PlayerSpawnEvent,
        definition: Option<&GameEventDefinition>,
    ) {
        let fields = ["userid", "team", "class"]
            .into_iter()
            .all(|name| has_field(definition, name, GameEventValueType::Short));
        let user = spawn_user(definition, e.user_id);
        let authority = self.outfit_ids.outfit_identity(e.user_id, tick);
        let identity = authority.as_ref().ok().copied();
        let actor = self.person(e.user_id);
        let time = self
            .interval
            .filter(|v| v.is_finite() && *v > 0.0 && self.basis.is_some())
            .map(|v| (f64::from(tick) * v * 1000.0).round())
            .filter(|v| *v <= 9_007_199_254_740_991.0);
        let changed = if let (true, Some(identity), Some(time)) = (fields, identity, time) {
            if actor["identity_status"] == "corroborated"
                && actor["steam_id"].as_str() == Some(identity.account.to_string().as_str())
                && self.people.get(&identity.slot).is_some_and(|person| {
                    person.verified
                        && person.user_id == identity.user
                        && person.steam == Some(identity.account)
                })
            {
                self.outfits.observe(outfit::Spawn {
                    identity,
                    tick,
                    time_ms: time as u64,
                    event_index: self.events.len(),
                    team: u8::try_from(e.team).unwrap_or(0),
                    class: u8::try_from(e.class).unwrap_or(0),
                })
            } else {
                self.unknown_outfit_spawn(
                    user,
                    tick,
                    Some(time as u64),
                    "public_actor_unidentified",
                );
                false
            }
        } else {
            let reason = if !fields {
                "invalid_spawn_definition"
            } else if let Err(reason) = authority {
                reason
            } else {
                "unknown_clock"
            };
            self.unknown_outfit_spawn(user, tick, time.map(|v| v as u64), reason);
            false
        };
        if let Some(index) = self.outfits.take_retraction() {
            if let Some(previous) = self.events.get_mut(index) {
                previous["actor_context_basis"] = json!("game_event");
            }
        }
        if let Some(diagnostics) = &mut self.outfit_diagnostics {
            diagnostics.record(
                actor["steam_id"].as_str().and_then(|v| v.parse().ok()),
                e.class,
                self.outfits.last_reason,
            );
        }
        self.add(
            tick,
            "player_spawn",
            e.user_id,
            0,
            Some(e.team),
            Some(e.class),
            json!({"event":"player_spawn"}),
        );
        if changed {
            self.events.last_mut().unwrap()["actor_context_basis"] =
                json!("consecutive_spawn_events");
        }
    }

    fn outfit_packet(&mut self, tick: u32, reset: bool) {
        if self.outfit_ids.outfit_begin_tick(tick) {
            self.outfits.reset_for("clock_discontinuity");
        }
        if reset {
            self.outfit_ids.outfit_reset();
            self.outfits.reset_for("full_userinfo_reset");
        }
    }
    // Resolve the complete, bounded native list only against the current
    // userinfo lifecycle. A list of eight can be truncated by the server.
    fn capture_participants(
        &self,
        value: &MaybeUtf8String,
        definition: Option<&GameEventDefinition>,
        tick: u32,
    ) -> Value {
        let hash = GameEventEntry::new("cappers", GameEventValueType::String).hash;
        let valid_descriptor = definition.is_some_and(|d| {
            let mut entries = d.entries.iter().filter(|e| e.hash == hash);
            matches!((entries.next(), entries.next()), (Some(e), None) if e.kind == GameEventValueType::String)
        });
        let MaybeUtf8String::Valid(value) = value else {
            return json!({"status":"unknown","reason":"capture_list_missing_or_invalid","participants":[]});
        };
        if !valid_descriptor {
            return json!({"status":"unknown","reason":"capture_list_missing_or_invalid","participants":[]});
        }
        let bytes = value.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 8
            || bytes.iter().any(|&n| n == 0 || n > 64)
            || bytes.windows(2).any(|n| n[0] >= n[1])
        {
            return json!({"status":"unknown","reason":"capture_list_invalid","participants":[]});
        }
        let mut unresolved = false;
        let participants: Vec<Value> = bytes.iter().map(|&slot| {
            match self.outfit_ids.capture_identity(slot, tick) {
                Ok(steam) => json!({"role":"capper","steam_id":steam.to_string(),"identity_status":"corroborated","handle":null}),
                Err(_) => { unresolved = true; json!({"role":"capper","steam_id":null,"identity_status":"unresolved","handle":null}) }
            }
        }).collect();
        let reason = if bytes.len() == 8 {
            "capture_list_saturated"
        } else if unresolved {
            "capture_participant_unresolved"
        } else {
            "native_capture_list_complete"
        };
        json!({"status":if reason == "native_capture_list_complete" {"complete"} else {"unknown"},"reason":reason,"participants":participants})
    }
    fn entity_user_id(&self, entity: u8) -> Option<u16> {
        let slot = usize::from(entity).checked_sub(1)?;
        let person = self.people.get(&slot)?;
        // Entity indices are one-based slots, never user IDs. Ambiguous user
        // IDs must not borrow another slot's identity or position.
        (person.user_id != 0
            && self
                .people
                .values()
                .filter(|p| p.user_id == person.user_id)
                .count()
                == 1)
            .then_some(person.user_id)
    }
    fn add_object_destroyed(
        &mut self,
        tick: u32,
        e: &ObjectDestroyedEvent,
        definition: Option<&GameEventDefinition>,
    ) {
        let short = |name| has_field(definition, name, GameEventValueType::Short);
        let actor = if short("attacker") { e.attacker } else { 0 };
        let target_status = target_status(short("userid"), e.user_id.into());
        let target = if target_status == "present" {
            e.user_id
        } else {
            0
        };
        let assist_status = action_assist_status(short("assister"), e.assister);
        let assist = (assist_status == "present").then(|| {
            let mut participant = self.person(e.assister);
            participant["role"] = json!("assist");
            participant
        });
        self.add(
            tick,
            "object_destroyed",
            actor,
            target,
            None,
            None,
            json!({"event":"object_destroyed"}),
        );
        let actor_value = if actor == 0 {
            unresolved_person()
        } else {
            self.person(actor)
        };
        let event = self.events.last_mut().unwrap();
        event["actor"] = actor_value;
        event["actor_is_world"] = json!(false);
        event["target_status"] = json!(target_status);
        event["assist_status"] = json!(assist_status);
        event["object_type"] = json!(
            short("objecttype")
                .then(|| object_type(e.object_type))
                .flatten()
        );
        if let Some(assist) = assist {
            event["participants"] = json!([assist]);
        }
    }
    fn add_capture_blocked(
        &mut self,
        tick: u32,
        e: &TeamPlayCaptureBlockedEvent,
        definition: Option<&GameEventDefinition>,
    ) {
        let byte = |name| has_field(definition, name, GameEventValueType::Byte);
        let actor = if byte("blocker") {
            self.entity_user_id(e.blocker)
        } else {
            None
        };
        let target_status = target_status(byte("victim"), e.victim.into());
        let target = if target_status == "present" {
            self.entity_user_id(e.victim)
        } else {
            None
        };
        self.add(
            tick,
            "teamplay_capture_blocked",
            actor.unwrap_or(0),
            target.unwrap_or(0),
            None,
            None,
            checkpoint_evidence(
                "teamplay_capture_blocked",
                e.cp,
                e.cp_name.as_ref(),
                definition,
            ),
        );
        let actor_value = actor
            .map(|id| self.person(id))
            .unwrap_or_else(unresolved_person);
        let target_value = if target_status == "present" {
            target
                .map(|id| self.person(id))
                .unwrap_or_else(unresolved_person)
        } else {
            Value::Null
        };
        let event = self.events.last_mut().unwrap();
        event["actor"] = actor_value;
        event["target"] = target_value;
        event["target_status"] = json!(target_status);
    }
    fn person(&self, user_id: u16) -> Value {
        if user_id == 0 {
            return Value::Null;
        }
        // Native authority is event-time userinfo, never a retrospective roster
        // or a handle. It rejects stale/reused IDs, bots, duplicates and voice
        // conflicts. Audio attribution keeps its separate voice requirement.
        if let Some(identity) = self.outfit_ids.outfit_current_identity(user_id) {
            let handle = self
                .people
                .get(&identity.slot)
                .filter(|p| p.user_id == user_id && p.steam == Some(identity.account))
                .map(|p| p.handle.as_str());
            return json!({"steam_id":identity.account.to_string(),"identity_status":"corroborated","handle":handle});
        }
        let matches: Vec<_> = self
            .people
            .values()
            .filter(|p| p.user_id == user_id)
            .collect();
        if matches.len() == 1 {
            json!({"steam_id":null,"identity_status":"userinfo_only","handle":matches[0].handle})
        } else {
            unresolved_person()
        }
    }
    fn location(&self, user_id: u16, tick: u32) -> Value {
        if user_id == 0 {
            return Value::Null;
        }
        let slots: Vec<_> = self
            .people
            .iter()
            .filter(|(_, p)| p.user_id == user_id)
            .collect();
        if slots.len() != 1 {
            return Value::Null;
        }
        let Some(pos) = self.positions.get(slots[0].0) else {
            return Value::Null;
        };
        let (Some((x, y, xy_tick)), Some((z, z_tick)), Some(interval)) =
            (pos.xy, pos.z, self.interval)
        else {
            return Value::Null;
        };
        if tick < xy_tick
            || tick < z_tick
            || f64::from(tick - xy_tick) * interval > 1.0
            || f64::from(tick - z_tick) * interval > 1.0
            || !x.is_finite()
            || !y.is_finite()
            || !z.is_finite()
        {
            return Value::Null;
        }
        json!({"x":x,"y":y,"z":z,"basis":"player_entity_sendprops","xy_tick":xy_tick,"z_tick":z_tick})
    }
    fn add(
        &mut self,
        tick: u32,
        kind: &str,
        actor: u16,
        target: u16,
        team: Option<u16>,
        class: Option<u16>,
        evidence: Value,
    ) {
        let ordinal = self.events.len() as u64;
        let id = format!(
            "{:x}",
            Sha256::digest(format!("{}:{}:{}", self.hash, self.source_ordinal, kind).as_bytes())
        );
        let time = self
            .interval
            .map(|v| (f64::from(tick) * v * 1000.0).round() as u64);
        let location = self.location(actor, tick);
        let death = kind == "player_death" || kind == "player_feign_death";
        let subject = matches!(
            kind,
            "player_spawn"
                | "player_team"
                | "player_changeclass"
                | "player_chargedeployed"
                | "rocket_jump"
                | "rocket_jump_landed"
                | "sticky_jump"
                | "sticky_jump_landed"
        );
        let unresolved = json!({"steam_id":null,"identity_status":"unresolved","handle":null});
        let actor_value = if actor == 0 && subject {
            unresolved.clone()
        } else {
            self.person(actor)
        };
        let target_value = if target == 0 && death {
            unresolved
        } else {
            self.person(target)
        };
        self.events.push(json!({"event_id":id,"ordinal":ordinal,"source_ordinal":self.source_ordinal,"kind":kind,"demo_tick":tick,"demo_time_ms":time,"time_basis":self.basis,"actor":actor_value,"target":target_value,"actor_is_world":death && actor==0,"team":team.and_then(team_name),"player_class":class.and_then(class_name),"actor_context_basis":if team.is_some() || class.is_some() {Some("game_event")} else {None},"location":location,"callout":null,"evidence":evidence}));
        if let Some(c) = &self.conditions {
            let message = c.message_number();
            let entity = self
                .generic
                .as_ref()
                .and_then(|g| g.condition_entity(actor))
                .unwrap_or(0);
            let row = self.events.last_mut().unwrap();
            row["evidence"]["native_message_ordinal"] = json!(message);
            row["evidence"]["native_entity_index"] = json!(entity);
        }
    }
}
// The maintained handler consumes string table messages without an analyser
// message callback. Observe resets before their entries, at their actual place
// in the message stream; packet-wide lookahead could bridge a later table reset.
fn gameplay_packet<'a>(
    handler: &mut DemoHandler<'a, Analyzer>,
    state: &Rc<RefCell<State>>,
    packet: tf_demo_parser::demo::packet::Packet<'a>,
) -> Result<()> {
    use tf_demo_parser::demo::packet::{Packet, message::MessagePacket};
    if !matches!(&packet, Packet::Stop(_)) {
        state.borrow_mut().begin_condition_packet(&packet);
    }
    if matches!(&packet, Packet::Message(_)) {
        state.borrow_mut().gameplay_seen_live = true;
    }
    match packet {
        Packet::Message(packet) | Packet::Signon(packet) => {
            state
                .borrow_mut()
                .outfit_packet(u32::from(packet.tick), false);
            for message in packet.messages {
                let reset =
                    matches!(&message, Message::CreateStringTable(m) if m.table.name == "userinfo");
                {
                    let mut state = state.borrow_mut();
                    state.begin_condition_message(&message, reset);
                    state.outfit_packet(u32::from(packet.tick), reset);
                }
                handler.handle_packet(Packet::Message(MessagePacket {
                    tick: packet.tick,
                    meta: packet.meta.clone(),
                    messages: vec![message],
                }))?;
            }
        }
        Packet::SyncTick(packet) => {
            let mut state = state.borrow_mut();
            let initial =
                !state.gameplay_seen_sync && !state.gameplay_seen_live && state.source_ordinal == 0;
            state.gameplay_seen_sync = true;
            if initial {
                state
                    .outfit_ids
                    .outfit_initial_clock(u32::from(packet.tick));
                state.outfits.reset_for("recording_start");
            } else {
                state.outfit_packet(u32::from(packet.tick), false);
            }
            drop(state);
            handler.handle_packet(Packet::SyncTick(packet))?;
        }
        packet => {
            if !matches!(&packet, Packet::Stop(_)) {
                state.borrow_mut().outfit_packet(
                    u32::from(packet.tick()),
                    matches!(&packet, Packet::StringTables(_)),
                );
            }
            handler.handle_packet(packet)?;
        }
    }
    Ok(())
}
// Retry a fully bounded packet only when the maintained parser rejects a
// typed capture. All other decode failures still abort the sidecar. The
// synthetic event carries no native facts and is overwritten as private
// unknown after the handler has advanced normal event/message ordinals.
fn recover_malformed_capture_packet<'a>(
    mut stream: tf_demo_parser::Stream<'a>,
    handler: &mut DemoHandler<'a, Analyzer>,
    state: &Rc<RefCell<State>>,
) -> Result<(tf_demo_parser::Stream<'a>, u32)> {
    use tf_demo_parser::demo::{
        gameevent_gen::{GameEventType, TeamPlayPointCapturedEvent},
        message::{GameEventMessage, GameEventTypeId},
        packet::{
            Packet, PacketType,
            message::{MessagePacket, MessagePacketMeta},
        },
    };
    let kind: PacketType = stream.read()?;
    if !matches!(kind, PacketType::Message | PacketType::Signon) {
        bail!("malformed non-message packet")
    }
    let tick: DemoTick = stream.read()?;
    let meta: MessagePacketMeta = stream.read()?;
    let len: u32 = stream.read()?;
    let mut data = stream.read_bits(len as usize * 8)?;
    let empty = Packet::Message(MessagePacket {
        tick,
        meta: meta.clone(),
        messages: vec![],
    });
    {
        let mut s = state.borrow_mut();
        s.begin_condition_packet(&empty);
        if kind == PacketType::Message {
            s.gameplay_seen_live = true;
        }
        s.outfit_packet(u32::from(tick), false);
    }
    let mut recovered = false;
    while data.bits_left() > 6 {
        let message_kind: MessageType = data.read()?;
        let mut original = data.clone();
        let (message, malformed) =
            match Message::from_type(message_kind, &mut data, &handler.state_handler) {
                Ok(message) => (message, false),
                Err(error) => {
                    if message_kind != MessageType::GameEvent {
                        return Err(error.into());
                    }
                    let length: u16 = original.read_sized(11)?;
                    let mut envelope = original.read_bits(length as usize)?;
                    let id: GameEventTypeId = envelope.read()?;
                    let definition = handler.state_handler.event_definitions.get(usize::from(id));
                    if !definition
                        .is_some_and(|d| d.event_type == GameEventType::TeamPlayPointCaptured)
                    {
                        return Err(error.into());
                    }
                    data = original;
                    recovered = true;
                    (
                        Message::GameEvent(GameEventMessage {
                            event_type_id: id,
                            event_type: GameEventType::TeamPlayPointCaptured,
                            event: GameEvent::TeamPlayPointCaptured(TeamPlayPointCapturedEvent {
                                cp: 0,
                                cp_name: "".into(),
                                team: 0,
                                cappers: "".into(),
                            }),
                        }),
                        true,
                    )
                }
            };
        let reset = matches!(&message, Message::CreateStringTable(m) if m.table.name == "userinfo");
        {
            let mut s = state.borrow_mut();
            s.begin_condition_message(&message, reset);
            s.outfit_packet(u32::from(tick), reset);
        }
        handler.handle_packet(Packet::Message(MessagePacket {
            tick,
            meta: meta.clone(),
            messages: vec![message],
        }))?;
        if malformed {
            let mut s = state.borrow_mut();
            let row = s
                .events
                .last_mut()
                .context("missing malformed capture row")?;
            if row["kind"] != "teamplay_point_captured" {
                bail!("malformed capture row mismatch")
            }
            row["team"] = Value::Null;
            row["actor_context_basis"] = Value::Null;
            let message_ordinal = row["evidence"].get("native_message_ordinal").cloned();
            row["evidence"] = json!({"event":"teamplay_point_captured"});
            if let Some(ordinal) = message_ordinal {
                row["evidence"]["native_message_ordinal"] = ordinal;
            }
            row["capture_participant_status"] = json!("unknown");
            row["capture_participant_reason"] = json!("capture_wire_malformed");
            row["participants"] = json!([]);
        }
    }
    if !recovered {
        bail!("packet failure was not a recoverable malformed capture")
    }
    Ok((stream, u32::from(tick)))
}
fn unresolved_person() -> Value {
    json!({"steam_id":null,"identity_status":"unresolved","handle":null})
}
fn has_field(
    definition: Option<&GameEventDefinition>,
    name: &str,
    kind: GameEventValueType,
) -> bool {
    definition
        .and_then(|def| def.get_entry(GameEventEntry::new(name, kind).hash))
        .is_some_and(|entry| entry.kind == kind)
}
fn checkpoint_evidence(
    event: &str,
    cp: u8,
    name: &str,
    definition: Option<&GameEventDefinition>,
) -> Value {
    let typed_index = has_field(definition, "cp", GameEventValueType::Byte);
    let typed_name = has_field(definition, "cpname", GameEventValueType::String);
    let mut evidence = json!({"event":event,
        "point_index":typed_index.then_some(cp),
        "point_name":typed_name.then_some(name)});
    if typed_index && typed_name {
        evidence["point_name_basis"] = json!("game_event_descriptor");
    }
    evidence
}
// Native death fields are independent observations, not a claim that an
// active item caused this death. Reject arbitrary user-controlled strings.
fn recorded_weapon(value: &MaybeUtf8String, typed: bool) -> Option<&str> {
    let MaybeUtf8String::Valid(value) = value else {
        return None;
    };
    (typed
        && !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    .then_some(value.as_str())
}
fn recorded_weapon_index(value: u32, typed: bool) -> Option<u32> {
    (typed && value < 65535).then_some(value)
}
fn spawn_user(definition: Option<&GameEventDefinition>, user: u16) -> Option<u16> {
    (has_field(definition, "userid", GameEventValueType::Short) && user != 0 && user != u16::MAX)
        .then_some(user)
}
fn target_status(field_present: bool, target: u16) -> &'static str {
    // A typed zero does not prove that an optional native participant was absent.
    if field_present && target != 0 {
        "present"
    } else {
        "unknown"
    }
}
// Building destruction has no independently verified absence sentinel. Keep
// this separate from the death-assist rule.
fn action_assist_status(field_present: bool, assister: u16) -> &'static str {
    target_status(field_present && assister != u16::MAX, assister)
}
fn object_type(value: u16) -> Option<&'static str> {
    match value {
        0 => Some("dispenser"),
        1 => Some("teleporter"),
        2 => Some("sentrygun"),
        3 => Some("sapper"),
        _ => None,
    }
}
fn assist_status(field_present: bool, assister: u16) -> &'static str {
    if !field_present {
        "unknown"
    } else if assister == 0 || assister == u16::MAX {
        "none"
    } else {
        "present"
    }
}
fn protect_death_roles(event: &mut Value, attacker_present: bool, victim_present: bool) {
    if !attacker_present {
        event["actor"] = unresolved_person();
        event["actor_is_world"] = json!(false);
        event["location"] = Value::Null;
    }
    if !victim_present {
        event["target"] = unresolved_person();
    }
}
fn verified_world_attacker(field_present: bool, attacker: u16) -> bool {
    field_present && attacker == 0
}
fn death_kind(flags: u16) -> &'static str {
    if flags & (1 << 5) != 0 {
        "player_feign_death"
    } else {
        "player_death"
    }
}
// Valve source-sdk-2013 tf_shareddefs.h, e1f1fd4: HEADSHOT=1,
// BACKSTAB=2, HEADSHOT_DECAPITATION=51. A missing/wrong descriptor
// never becomes evidence through the generated parser's default value.
fn kill_detail(custom_present: bool, custom_kill: u16) -> Option<&'static str> {
    if !custom_present {
        return None;
    }
    match custom_kill {
        1 | 51 => Some("headshot"),
        2 => Some("backstab"),
        _ => None,
    }
}
fn is_headshot(custom_present: bool, custom_kill: u16) -> Option<bool> {
    (kill_detail(custom_present, custom_kill) == Some("headshot")).then_some(true)
}
fn team_name(n: u16) -> Option<&'static str> {
    match n {
        0 => Some("unassigned"),
        1 => Some("spectator"),
        2 => Some("red"),
        3 => Some("blue"),
        _ => None,
    }
}
fn class_name(n: u16) -> Option<&'static str> {
    match n {
        1 => Some("scout"),
        2 => Some("sniper"),
        3 => Some("soldier"),
        4 => Some("demoman"),
        5 => Some("medic"),
        6 => Some("heavy"),
        7 => Some("pyro"),
        8 => Some("spy"),
        9 => Some("engineer"),
        _ => None,
    }
}
#[derive(Clone)]
struct Analyzer(Rc<RefCell<State>>);
impl MessageHandler for Analyzer {
    type Output = ();
    fn does_handle(_: MessageType) -> bool {
        true
    }
    fn handle_message(&mut self, m: &Message, tick: DemoTick, parser: &ParserState) {
        let mut s = self.0.borrow_mut();
        if let Some(mut collector) = s.conditions.take() {
            collector.message(m, u32::from(tick), parser, &s.class_names, |id| {
                s.generic.as_ref().and_then(|g| g.condition_subject(id))
            });
            s.conditions = Some(collector);
        }
        s.outfit_packet(u32::from(tick), false);
        match m {
            Message::ServerInfo(v) => {
                // A new server/map clock cannot inherit a prior connection's
                // outfit authority, even if the demo retains old userinfo.
                s.outfit_ids.outfit_reset();
                s.outfits.reset_for("server_reset");
                s.map_observations.push(json!({"demo_tick":u32::from(tick),"map":v.map,"map_hash_hex":v.map_hash.iter().map(|x|format!("{x:02x}")).collect::<String>(),"map_hash_basis":"server_info_opaque_16_bytes","stv":v.stv}));
                if v.interval_per_tick.is_finite() && v.interval_per_tick > 0.0 {
                    s.interval = Some(v.interval_per_tick as f64);
                    s.basis = Some("server_info_interval_per_tick");
                }
            }
            Message::PacketEntities(v) => {
                for entity in &v.entities {
                    let id = usize::from(entity.entity_index);
                    if id == 0 {
                        continue;
                    }
                    let slot = id - 1;
                    if matches!(
                        entity.update_type,
                        UpdateType::Leave | UpdateType::Delete | UpdateType::Enter
                    ) {
                        s.positions.remove(&slot);
                    }
                    if !entity.in_pvs
                        || !s
                            .class_names
                            .get(usize::from(entity.server_class))
                            .is_some_and(|name| name == "CTFPlayer")
                    {
                        continue;
                    }
                    let pos = s.positions.entry(slot).or_default();
                    const XY_LOCAL: SendPropIdentifier =
                        SendPropIdentifier::new("DT_TFLocalPlayerExclusive", "m_vecOrigin");
                    const XY_REMOTE: SendPropIdentifier =
                        SendPropIdentifier::new("DT_TFNonLocalPlayerExclusive", "m_vecOrigin");
                    const Z_LOCAL: SendPropIdentifier =
                        SendPropIdentifier::new("DT_TFLocalPlayerExclusive", "m_vecOrigin[2]");
                    const Z_REMOTE: SendPropIdentifier =
                        SendPropIdentifier::new("DT_TFNonLocalPlayerExclusive", "m_vecOrigin[2]");
                    for prop in &entity.props {
                        if prop.identifier == XY_LOCAL || prop.identifier == XY_REMOTE {
                            if let Ok(p) = VectorXY::try_from(&prop.value) {
                                pos.xy = Some((p.x, p.y, u32::from(tick)));
                            }
                        }
                        if prop.identifier == Z_LOCAL || prop.identifier == Z_REMOTE {
                            if let Ok(z) = f32::try_from(&prop.value) {
                                pos.z = Some((z, u32::from(tick)));
                            }
                        }
                    }
                }
                for id in &v.removed_entities {
                    let index = usize::from(*id);
                    if index > 0 {
                        s.positions.remove(&(index - 1));
                    }
                }
            }
            Message::VoiceInit(v) => s.codec = v.codec.clone(),
            Message::VoiceData(v) if s.codec == "steam" && v.length % 8 == 0 => {
                let mut payload = v.data.clone();
                if let Ok(data) = payload.read_bytes(v.length as usize / 8) {
                    if data.len() >= 12 {
                        if let Ok(wrapper) = tf2_extract::steam_voice::SteamVoice::parse(&data) {
                            s.outfit_ids.voice(v.client as usize, wrapper.steam_id);
                            if let Some(generic) = &mut s.generic {
                                generic.voice(v.client as usize, wrapper.steam_id);
                            }
                            if let Some(person) = s.people.get_mut(&(v.client as usize)) {
                                person.verified = person.steam == Some(wrapper.steam_id);
                            }
                        }
                    }
                }
            }
            Message::GameEvent(v) => {
                s.source_ordinal += 1;
                let t = u32::from(tick);
                let definition = parser.event_definitions.get(usize::from(v.event_type_id));
                match &v.event {
                    GameEvent::ObjectDestroyed(e) => s.add_object_destroyed(t, e, parser.event_definitions.get(usize::from(v.event_type_id))),
                    GameEvent::TeamPlayCaptureBlocked(e) => s.add_capture_blocked(t, e, parser.event_definitions.get(usize::from(v.event_type_id))),
                    GameEvent::PlayerDeath(e) => {
                        let field_present = |name: &str| has_field(parser.event_definitions.get(usize::from(v.event_type_id)), name, GameEventValueType::Short);
                        let assist=if field_present("assister") && e.assister != 0 && e.assister != u16::MAX {let mut p=s.person(e.assister);p["role"]=json!("assist");Some(p)} else {None};
                        s.add(t,death_kind(e.death_flags),e.attacker,e.user_id,None,None,json!({"event":"player_death","death_flags":e.death_flags,"custom_kill":e.custom_kill,"weapon_id":e.weapon_id}));
                        let event=s.events.last_mut().unwrap();event["headshot"]=json!(is_headshot(field_present("customkill"), e.custom_kill)); event["kill_detail"]=json!(kill_detail(field_present("customkill"), e.custom_kill)); event["death_flags_known"]=json!(field_present("death_flags")); event["weapon_log_classname"]=json!(recorded_weapon(&e.weapon_log_class_name, has_field(definition, "weapon_logclassname", GameEventValueType::String))); event["weapon_icon"]=json!(recorded_weapon(&e.weapon, has_field(definition, "weapon", GameEventValueType::String))); event["weapon_def_index"]=json!(recorded_weapon_index(e.weapon_def_index, has_field(definition, "weapon_def_index", GameEventValueType::Long))); protect_death_roles(event, field_present("attacker"), field_present("userid")); if e.attacker == 0 && !verified_world_attacker(field_present("attacker"), e.attacker) {event["actor_is_world"]=json!(false);event["actor"]=json!({"steam_id":null,"identity_status":"unresolved","handle":null});} event["assist_status"]=json!(assist_status(field_present("assister"), e.assister)); if let Some(assist)=assist {event["participants"]=json!([assist]);}
                    },
                    GameEvent::RocketJump(e) => s.add(t,"rocket_jump",e.user_id,0,None,None,json!({"event":"rocket_jump"})),
                    GameEvent::RocketJumpLanded(e) => s.add(t,"rocket_jump_landed",e.user_id,0,None,None,json!({"event":"rocket_jump_landed"})),
                    GameEvent::StickyJump(e) => s.add(t,"sticky_jump",e.user_id,0,None,None,json!({"event":"sticky_jump"})),
                    GameEvent::StickyJumpLanded(e) => s.add(t,"sticky_jump_landed",e.user_id,0,None,None,json!({"event":"sticky_jump_landed"})),
                    GameEvent::PlayerTeam(e) => { s.outfit_subject_boundary(spawn_user(definition,e.user_id),t,"subject_team_event",false); s.add(t,"player_team",e.user_id,0,Some(e.team.into()),None,json!({"event":"player_team","old_team":e.old_team})); },
                    GameEvent::PlayerSpawn(e) => s.add_spawn(t,e,parser.event_definitions.get(usize::from(v.event_type_id))),
                    GameEvent::PlayerChangeClass(e) => s.add(t,"player_changeclass",e.user_id,0,None,Some(e.class),json!({"event":"player_changeclass"})),
                    GameEvent::PlayerChargeDeployed(e) => s.add(t,"player_chargedeployed",e.user_id,0,None,None,json!({"event":"player_chargedeployed","native_target_id":e.target_id,"charge_type":"unknown"})),
                    GameEvent::TeamPlayPointCaptured(e) => {
                        let capture = s.capture_participants(&e.cappers, definition, t);
                        s.add(t,"teamplay_point_captured",0,0,Some(e.team.into()),None,checkpoint_evidence("teamplay_point_captured",e.cp,e.cp_name.as_ref(),definition));
                        let event = s.events.last_mut().unwrap();
                        event["capture_participant_status"] = capture["status"].clone();
                        event["capture_participant_reason"] = capture["reason"].clone();
                        event["participants"] = capture["participants"].clone();
                    },
                    GameEvent::TeamPlayRoundStart(_) => s.add(t,"teamplay_round_start",0,0,None,None,json!({"event":"teamplay_round_start"})),
                    GameEvent::TeamPlayRoundWin(e) => s.add(t,"teamplay_round_win",0,0,Some(e.team.into()),None,json!({"event":"teamplay_round_win","win_reason":e.win_reason,"full_round":e.full_round})),
                    GameEvent::PlayerConnect(e) => { s.outfit_subject_boundary(spawn_user(definition,e.user_id),t,"subject_connect",true); },
                    GameEvent::PlayerConnectClient(e) => { s.outfit_subject_boundary(spawn_user(definition,e.user_id),t,"subject_connect",true); },
                    GameEvent::PlayerDisconnect(e) => { s.outfit_subject_boundary(spawn_user(definition,e.user_id),t,"subject_disconnect",true); let slots:Vec<_>=s.people.iter().filter(|(_,p)|p.user_id==e.user_id).map(|(slot,_)|*slot).collect(); for slot in slots {s.people.remove(&slot);s.positions.remove(&slot);} },
                    _ => {}
                }
            }
            _ => {}
        }
        if s.conditions.is_some() {
            if let Message::GameEvent(v) = m {
                if let GameEvent::PlayerDisconnect(e) = &v.event {
                    s.generic.as_mut().unwrap().disconnect(e.user_id);
                }
            }
            if matches!(m, Message::VoiceData(_) | Message::GameEvent(_)) {
                let mut collector = s.conditions.take().unwrap();
                collector.identities(|id| s.generic.as_ref().and_then(|g| g.condition_subject(id)));
                s.conditions = Some(collector);
            }
        }
    }
    fn handle_data_tables(
        &mut self,
        tables: &[ParseSendTable],
        classes: &[ServerClass],
        _: &ParserState,
    ) {
        let mut s = self.0.borrow_mut();
        s.class_names = classes.iter().map(|c| c.name.as_str().to_owned()).collect();
        if let Some(c) = &mut s.conditions {
            c.tables(tables);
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
        s.outfit_ids.update(index, e);
        if let Some(generic) = &mut s.generic {
            generic.update(index, e);
        }
        if let Some(mut collector) = s.conditions.take() {
            collector.identities(|id| s.generic.as_ref().and_then(|g| g.condition_subject(id)));
            s.conditions = Some(collector);
        }
        if let Some(old) = s.table_slots.remove(&index) {
            if old != slot {
                s.outfits.invalidate(old);
                s.outfits.invalidate(slot);
                s.people.remove(&old);
                s.positions.remove(&old);
            }
        }
        match UserInfo::parse_from_string_table(
            index as u16,
            e.text.as_ref().map(|x| x.as_ref()),
            e.extra_data.as_ref().map(|d| d.data.clone()),
        ) {
            Ok(Some(info)) => {
                let user_id = u16::from(info.player_info.user_id);
                let steam = tf2_extract::individual_steam64(&info.player_info.steam_id);
                let verified = s.people.get(&slot).is_some_and(|old| {
                    old.user_id == user_id && old.steam == steam && old.verified
                });
                if !s
                    .people
                    .get(&slot)
                    .is_some_and(|old| old.user_id == user_id && old.steam == steam)
                {
                    s.positions.remove(&slot);
                }
                s.people.insert(
                    slot,
                    Person {
                        user_id,
                        handle: info.player_info.name,
                        steam,
                        verified,
                    },
                );
                s.table_slots.insert(index, slot);
            }
            _ => {
                s.people.remove(&slot);
                s.positions.remove(&slot);
            }
        }
        // Sparse public callbacks are not a new identity epoch. The native
        // authority retains or invalidates the actual tuple; only an uncertain
        // appearance (or a real lifecycle boundary) clears its observation.
    }
    fn into_output(self, _: &ParserState) {}
}
// Wire envelope adapter for the pinned tf-demo-parser 0.7.2 APIs. Only the
// event list/name seam is decoded here; maintained RawGameEvent reads values.
// This module never changes gameplay schema1 kinds or payloads.
mod native_audit {
    use super::*;
    use serde::Serialize;
    use std::{
        collections::{BTreeSet, VecDeque},
        io::BufWriter,
    };
    use tf_demo_parser::{
        Parse, Stream,
        demo::{
            data::MaybeUtf8String,
            gameevent_gen::GameEventType,
            gamevent::{GameEventValue, RawGameEvent},
            message::{GameEventListMessage, GameEventTypeId},
            packet::{
                Packet, PacketType,
                message::{MessagePacket, MessagePacketMeta},
            },
        },
    };

    const IDENTITY_BASIS: &str = "current_userinfo_account_and_typed_event";
    const MAX_IDENTITIES: usize = 256;
    // Closed, code-controlled private counters. No native strings or payloads.
    #[derive(Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
    #[serde(rename_all = "snake_case")]
    pub(super) enum Lifecycle {
        AuthorityObserved,
        SparseNoop,
        InitialWithoutData,
        KeyReplacementWithoutData,
        MalformedData,
        InvalidKey,
        EntryIndexOutOfBounds,
        TupleReplacement,
        Disconnect,
        TableReset,
        BackwardTick,
        BotOrObserver,
        NoncanonicalAccount,
        DuplicateUserid,
        DuplicateAccount,
        DuplicateEntity,
        VoiceConflict,
    }
    struct RetiredTuple {
        user: u16,
        cause: Lifecycle,
        tick: u32,
        epoch: u64,
    }
    #[derive(Clone, Copy)]
    enum IdentityBasis {
        Userid,
        OneBasedEntitySlot,
    }
    impl IdentityBasis {
        fn label(self) -> &'static str {
            match self {
                Self::Userid => "userid",
                Self::OneBasedEntitySlot => "one_based_entity_slot",
            }
        }
    }
    struct GenericPerson {
        user_id: u16,
        steam: u64,
        observed_tick: u32,
        epoch: u64,
        invalid: Option<&'static str>,
    }
    #[derive(Default)]
    pub(super) struct Identities {
        slots: BTreeMap<usize, GenericPerson>,
        tables: BTreeMap<usize, usize>,
        tick: Option<u32>,
        epoch: u64,
        retired: VecDeque<RetiredTuple>,
        lifecycle: BTreeMap<Lifecycle, u64>,
        authority_seen: bool,
    }
    impl Identities {
        // Narrow accessors for the maintained typed gameplay pass. Public actor
        // identity remains voice-corroborated; this authority only gates prose.
        pub(super) fn outfit_begin_tick(&mut self, tick: u32) -> bool {
            let backward = self.tick.is_some_and(|old| tick < old);
            self.begin_tick(tick);
            backward
        }
        pub(super) fn outfit_reset(&mut self) {
            self.reset(Lifecycle::TableReset);
        }
        pub(super) fn outfit_initial_clock(&mut self, tick: u32) {
            self.tick = Some(tick);
            for person in self.slots.values_mut() {
                person.observed_tick = tick;
            }
        }
        pub(super) fn outfit_current_identity(&self, user: u16) -> Option<outfit::Identity> {
            self.outfit_identity(user, self.tick?).ok()
        }
        pub(super) fn outfit_departure(&mut self, user: u16) {
            if user == 0 {
                self.outfit_reset();
            } else {
                self.disconnect(user);
            }
        }
        pub(super) fn outfit_identity(
            &self,
            user: u16,
            tick: u32,
        ) -> std::result::Result<outfit::Identity, &'static str> {
            let person = self.resolve(user, tick)?;
            let slot = self
                .slots
                .iter()
                .find(|(_, p)| p.user_id == user)
                .ok_or("participant_unresolved")?
                .0;
            Ok(outfit::Identity {
                slot: *slot,
                user,
                account: person.steam,
                epoch: person.epoch,
            })
        }
        fn note(&mut self, cause: Lifecycle) {
            let count = self.lifecycle.entry(cause).or_default();
            *count = count.saturating_add(1);
        }
        fn remove_slot(&mut self, slot: usize, cause: Lifecycle) {
            if let Some(person) = self.slots.remove(&slot) {
                self.retired.retain(|old| old.user != person.user_id);
                if self.retired.len() == MAX_IDENTITIES {
                    self.retired.pop_front();
                }
                self.retired.push_back(RetiredTuple {
                    user: person.user_id,
                    cause,
                    tick: self.tick.unwrap_or(0),
                    epoch: person.epoch,
                });
            }
        }
        pub(super) fn reset(&mut self, cause: Lifecycle) {
            self.note(cause);
            let slots: Vec<_> = self.slots.keys().copied().collect();
            for slot in slots {
                self.remove_slot(slot, cause);
            }
            self.tables.clear();
            self.epoch += 1;
        }
        pub(super) fn begin_tick(&mut self, tick: u32) {
            if self.tick.is_some_and(|old| tick < old) {
                self.tick = Some(tick);
                self.reset(Lifecycle::BackwardTick);
            }
            self.tick = Some(tick);
        }
        fn remove_index(&mut self, index: usize, cause: Lifecycle) {
            if let Some(slot) = self.tables.remove(&index) {
                self.remove_slot(slot, cause);
            }
        }
        pub(super) fn update(&mut self, index: usize, entry: &StringTableEntry) {
            if index >= MAX_IDENTITIES {
                // A malformed out-of-bound update cannot leave potentially
                // contradicted old authority active, nor grow a cache entry.
                self.reset(Lifecycle::EntryIndexOutOfBounds);
                return;
            }
            // Text is a native userinfo slot, not a player name. Do not use a
            // malformed text's fallback index to retain an old account.
            let old_slot = self.tables.get(&index).copied();
            let slot = match entry.text.as_ref() {
                Some(text) => match text.parse::<usize>() {
                    Ok(slot) if slot < MAX_IDENTITIES && text.as_ref() == slot.to_string() => slot,
                    _ => {
                        self.note(Lifecycle::InvalidKey);
                        self.remove_index(index, Lifecycle::InvalidKey);
                        return;
                    }
                },
                // Sparse delta: omitted key means retain the known key. The
                // initial index fallback follows the maintained parser API.
                None => old_slot.unwrap_or(index),
            };
            if entry.extra_data.is_none() {
                if old_slot == Some(slot) {
                    // No new authority, observation tick, epoch or taint change.
                    self.note(Lifecycle::SparseNoop);
                } else {
                    let cause = if old_slot.is_some() {
                        Lifecycle::KeyReplacementWithoutData
                    } else {
                        Lifecycle::InitialWithoutData
                    };
                    self.note(cause);
                    self.remove_index(index, cause);
                    // A new key cannot inherit another entry's occupied slot.
                    self.remove_slot(slot, cause);
                    self.tables.insert(index, slot);
                }
                return;
            }
            let parsed = (|| {
                // The maintained UserId wrapper narrows u32 to u16; first check
                // the original userinfo field to prevent native ID aliasing.
                let mut raw = entry.extra_data.as_ref()?.data.clone();
                raw.skip_bits(32 * 8).ok()?;
                let native_user: u32 = raw.read().ok()?;
                if !(1..u32::from(u16::MAX)).contains(&native_user) {
                    return None;
                }
                let info = UserInfo::parse_from_string_table(
                    index.try_into().ok()?,
                    Some(&slot.to_string()),
                    entry.extra_data.as_ref().map(|d| d.data.clone()),
                )
                .ok()??;
                let info = info.player_info;
                let steam = tf2_extract::individual_steam64(&info.steam_id).filter(|steam| {
                    (76561197960265729..=76561202255233023).contains(steam)
                        && info.steam_id == format!("[U:1:{}]", steam - 76561197960265728)
                });
                let invalid =
                    if info.is_fake_player != 0 || info.is_hl_tv != 0 || info.is_replay != 0 {
                        Some("bot_or_observer_account")
                    } else if steam.is_none() {
                        Some("canonical_account_unavailable")
                    } else {
                        None
                    };
                // An ineligible parsed slot still contradicts another slot's
                // duplicate userid/account. It can never be positive evidence.
                Some((native_user as u16, steam.unwrap_or(0), invalid))
            })();
            let Some((user_id, steam, ineligible)) = parsed else {
                self.note(Lifecycle::MalformedData);
                self.remove_index(index, Lifecycle::MalformedData);
                // A malformed replacement can also address an occupied slot.
                self.remove_slot(slot, Lifecycle::MalformedData);
                self.tables.insert(index, slot);
                return;
            };
            self.note(Lifecycle::AuthorityObserved);
            self.authority_seen = true;
            if ineligible == Some("bot_or_observer_account") {
                self.note(Lifecycle::BotOrObserver);
            }
            if ineligible == Some("canonical_account_unavailable") {
                self.note(Lifecycle::NoncanonicalAccount);
            }
            let retained = self
                .slots
                .get(&slot)
                .filter(|p| old_slot == Some(slot) && p.user_id == user_id && p.steam == steam);
            let voice_conflict =
                retained.is_some_and(|p| p.invalid == Some("voice_account_conflict"));
            let retained_epoch = retained
                .filter(|p| p.invalid.is_none() || voice_conflict)
                .map(|p| p.epoch);
            if old_slot != Some(slot) {
                if old_slot.is_some_and(|old| self.slots.contains_key(&old)) {
                    self.note(Lifecycle::TupleReplacement);
                }
                self.remove_index(index, Lifecycle::TupleReplacement);
            }
            if retained_epoch.is_none() && self.slots.contains_key(&slot) {
                self.note(Lifecycle::TupleReplacement);
                self.remove_slot(slot, Lifecycle::TupleReplacement);
            }
            // A fresh tuple observation supersedes diagnostic history for this
            // numeric id; tombstones never act as account/participant evidence.
            self.retired.retain(|old| old.user != user_id);
            self.epoch += 1;
            let mut person = GenericPerson {
                user_id,
                steam,
                observed_tick: self.tick.unwrap_or(0),
                epoch: retained_epoch.unwrap_or(self.epoch),
                invalid: if voice_conflict {
                    Some("voice_account_conflict")
                } else {
                    ineligible
                },
            };
            if !voice_conflict && self.tables.iter().any(|(i, s)| *i != index && *s == slot) {
                person.invalid = Some("duplicate_entity_mapping");
                self.note(Lifecycle::DuplicateEntity);
            }
            self.tables.insert(index, slot);
            let mut duplicates = BTreeSet::new();
            for (&other_slot, other) in &mut self.slots {
                if other_slot == slot {
                    continue;
                }
                let reason = if other.user_id == user_id {
                    Some("duplicate_userid")
                } else if steam != 0 && other.steam == steam {
                    Some("duplicate_account")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    duplicates.insert(if reason == "duplicate_userid" {
                        Lifecycle::DuplicateUserid
                    } else {
                        Lifecycle::DuplicateAccount
                    });
                    // Duplicates taint both epochs. Removing just one mapping
                    // cannot revive the other without a fresh userinfo update.
                    if other.invalid != Some("voice_account_conflict") {
                        other.invalid = Some(reason);
                    }
                    if person.invalid != Some("voice_account_conflict") {
                        person.invalid = Some(reason);
                    }
                }
            }
            for cause in duplicates {
                self.note(cause);
            }
            self.slots.insert(slot, person);
        }
        pub(super) fn voice(&mut self, slot: usize, steam: u64) {
            let mut conflict = false;
            if let Some(person) = self.slots.get_mut(&slot) {
                if person.steam != steam {
                    person.invalid = Some("voice_account_conflict");
                    conflict = true;
                }
            }
            if conflict {
                self.note(Lifecycle::VoiceConflict);
            }
        }
        fn resolve(
            &self,
            user: u16,
            tick: u32,
        ) -> std::result::Result<&GenericPerson, &'static str> {
            let mut matches = self.slots.iter().filter(|(_, p)| p.user_id == user);
            let Some((&slot, p)) = matches.next() else {
                return Err("participant_unresolved");
            };
            if matches.next().is_some() {
                return Err("duplicate_userid");
            }
            if let Some(reason) = p.invalid {
                return Err(reason);
            }
            if self.tables.values().filter(|s| **s == slot).count() != 1 {
                return Err("duplicate_entity_mapping");
            }
            if self
                .slots
                .values()
                .filter(|other| other.steam == p.steam)
                .count()
                != 1
            {
                return Err("duplicate_account");
            }
            if p.observed_tick > tick || self.tick.is_some_and(|current| current > tick) {
                return Err("identity_outside_observation_scope");
            }
            Ok(p)
        }
        pub(super) fn capture_identity(
            &self,
            entity: u8,
            tick: u32,
        ) -> std::result::Result<u64, &'static str> {
            self.resolve_as(u16::from(entity), IdentityBasis::OneBasedEntitySlot, tick)
                .map(|p| p.steam)
        }
        pub(super) fn condition_entity(&self, user: u16) -> Option<usize> {
            let mut entries = self.slots.iter().filter(|(_, p)| p.user_id == user);
            let (slot, _) = entries.next()?;
            entries.next().is_none().then_some(*slot + 1)
        }
        pub(super) fn condition_subject(&self, entity: usize) -> Option<conditions::Subject> {
            let entity: u16 = entity.try_into().ok()?;
            let p = self
                .resolve_as(entity, IdentityBasis::OneBasedEntitySlot, self.tick?)
                .ok()?;
            Some(conditions::Subject {
                steam: p.steam,
                user: p.user_id,
                epoch: p.epoch,
            })
        }
        fn entity_user(&self, entity: u16) -> Option<u16> {
            if !(1..=MAX_IDENTITIES as u16).contains(&entity) {
                return None;
            }
            let slot = usize::from(entity).checked_sub(1)?;
            self.slots.get(&slot).map(|p| p.user_id)
        }
        fn resolve_as(
            &self,
            id: u16,
            basis: IdentityBasis,
            tick: u32,
        ) -> std::result::Result<&GenericPerson, &'static str> {
            let user = match basis {
                IdentityBasis::Userid => id,
                IdentityBasis::OneBasedEntitySlot => {
                    if !(1..=MAX_IDENTITIES as u16).contains(&id) {
                        return Err("entity_out_of_range");
                    }
                    self.entity_user(id).ok_or("entity_authority_unavailable")?
                }
            };
            self.resolve(user, tick)
        }
        fn diagnostic(&self, id: u16, basis: IdentityBasis) -> Value {
            let user = match basis {
                IdentityBasis::Userid => id,
                IdentityBasis::OneBasedEntitySlot => match self.entity_user(id) {
                    Some(user) => user,
                    None => return json!({"state":"entity_authority_unavailable"}),
                },
            };
            if self.slots.values().any(|p| p.user_id == user) {
                return json!({"state":"current_tuple"});
            }
            if let Some(old) = self.retired.iter().rev().find(|old| old.user == user) {
                // Diagnostic about the last removed tuple only. It identifies
                // neither the actor nor a new lifecycle reusing this userid.
                return json!({"state":"last_tuple_invalidated","cause":old.cause,
                    "invalidation_tick":old.tick,"retired_epoch":old.epoch});
            }
            json!({"state":if self.authority_seen {"unknown_positive_id"} else {"initial_authority_absent"}})
        }
        pub(super) fn disconnect(&mut self, user: u16) {
            self.note(Lifecycle::Disconnect);
            let removed: BTreeSet<_> = self
                .slots
                .iter()
                .filter(|(_, p)| p.user_id == user)
                .map(|(slot, _)| *slot)
                .collect();
            for slot in &removed {
                self.remove_slot(*slot, Lifecycle::Disconnect);
            }
            self.tables.retain(|_, slot| !removed.contains(slot));
        }
    }
    const MAX_NAME: usize = 128;
    const MAX_FIELDS: usize = 128;
    const MAX_VARIANTS: usize = 4096;
    const MAX_EVENTS: u64 = 5_000_000;
    const MAX_AUDIT_BYTES: u64 = 512 * 1024 * 1024;
    const MAX_RECORDS: u64 = MAX_EVENTS * 2 + MAX_VARIANTS as u64 + 2;

    struct Limited<W: Write> {
        inner: W,
        bytes: u64,
        records: u64,
        byte_limit: u64,
        record_limit: u64,
    }

    #[derive(Clone, Serialize)]
    struct Field {
        name: String,
        kind: GameEventValueType,
    }
    #[derive(Clone, Serialize)]
    struct Descriptor {
        id: u16,
        name: String,
        fields: Vec<Field>,
    }
    impl Descriptor {
        fn fingerprint(&self) -> String {
            format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(self).expect("descriptor serialization"))
            )
        }
        fn shape_fingerprint(&self) -> String {
            let mut fields = self.fields.clone();
            fields.sort_by(|a, b| {
                a.name
                    .cmp(&b.name)
                    .then((a.kind as u8).cmp(&(b.kind as u8)))
            });
            #[derive(Serialize)]
            struct Shape<'a> {
                name: &'a str,
                fields: Vec<Field>,
            }
            format!(
                "{:x}",
                Sha256::digest(
                    serde_json::to_vec(&Shape {
                        name: &self.name,
                        fields
                    })
                    .expect("shape serialization")
                )
            )
        }
        fn definition(&self) -> GameEventDefinition {
            GameEventDefinition {
                id: serde_json::from_value(json!(self.id)).expect("9-bit id"),
                event_type: GameEventType::from_type_name(&self.name),
                entries: self
                    .fields
                    .iter()
                    .map(|f| GameEventEntry::new(&f.name, f.kind))
                    .collect(),
            }
        }
        fn value<'a>(
            &self,
            raw: &'a RawGameEvent,
            key: &str,
            kind: GameEventValueType,
        ) -> Option<&'a GameEventValue> {
            // Duplicate keys are ambiguous even if just one has the expected type.
            let mut found = self
                .fields
                .iter()
                .enumerate()
                .filter(|(_, f)| f.name == key);
            let (i, field) = found.next()?;
            if found.next().is_some() || field.kind != kind {
                return None;
            }
            raw.values.get(i).filter(|v| v.get_type() == kind)
        }
    }
    #[derive(Default, Serialize)]
    struct Counts {
        definition_occurrences: u64,
        observed_events: u64,
        public_emitted: u64,
        public_omitted: u64,
        public_not_requested: u64,
        private_typed_candidates: u64,
        generic_emitted: u64,
        generic_eligible_not_requested: u64,
        generic_omitted: u64,
        generic_reasons: BTreeMap<String, u64>,
        reasons: BTreeMap<String, u64>,
    }
    #[derive(Serialize)]
    struct Census {
        descriptor_sha256: String,
        native_name: String,
        observed_count: u64,
        unresolved_count: u64,
    }
    pub(super) struct Audit<W: Write> {
        out: Limited<W>,
        complete: Option<Limited<Box<dyn Write>>>,
        complete_last_certain_tick: Option<u32>,
        complete_coordinate: Option<Value>,
        complete_packet_counts: BTreeMap<String, u64>,
        complete_message_counts: BTreeMap<String, u64>,
        complete_usermessage_counts: BTreeMap<u8, u64>,
        complete_string_tables: BTreeMap<String, u64>,
        complete_entity_updates: BTreeMap<String, u64>,
        active: BTreeMap<u16, Descriptor>,
        counts: BTreeMap<String, Counts>,
        ordinal: u64,
        collect_generic: bool,
        generic_events: Vec<Value>,
        pub(super) capture_witnesses: BTreeMap<u64, Value>,
        census: BTreeMap<String, Census>,
        identity_lifecycle: BTreeMap<Lifecycle, u64>,
    }
    fn bounded_name(stream: &mut Stream) -> Result<String> {
        // Bound allocation before reading a native NUL-terminated byte string.
        let mut bytes = Vec::new();
        for _ in 0..=MAX_NAME {
            let byte: u8 = stream.read()?;
            if byte == 0 {
                return String::from_utf8(bytes).context("native descriptor is not UTF-8");
            }
            bytes.push(byte);
        }
        bail!("native descriptor name exceeds bound")
    }
    fn line<W: Write>(out: &mut Limited<W>, value: &Value) -> Result<()> {
        let bytes = serde_json::to_vec(value)?;
        if out.bytes + bytes.len() as u64 + 1 > out.byte_limit || out.records >= out.record_limit {
            bail!("private native audit byte/record limit")
        }
        out.inner.write_all(&bytes)?;
        out.inner.write_all(b"\n")?;
        out.bytes += bytes.len() as u64 + 1;
        out.records += 1;
        Ok(())
    }
    impl<W: Write> Audit<W> {
        pub(super) fn new(
            out: W,
            hash: &str,
            revision: &str,
            collect_generic: bool,
        ) -> Result<Self> {
            let mut out = Limited {
                inner: out,
                bytes: 0,
                records: 0,
                byte_limit: MAX_AUDIT_BYTES,
                record_limit: MAX_RECORDS,
            };
            line(
                &mut out,
                &json!({"record":"header","private_native_audit_version":1,
                "source":{"sha256":hash,"parser_revision":revision},
                "decoder":"tf-demo-parser=0.7.2; native-envelope-adapter=1",
                "generic_identity_policy":IDENTITY_BASIS,
                "identity_diagnostics_version":1,
                "strings":"native values omitted; immutable demo authoritative",
                "limits":{"audit_bytes":MAX_AUDIT_BYTES,"audit_records":MAX_RECORDS,"native_events":MAX_EVENTS,"wire_descriptors":MAX_VARIANTS}}),
            )?;
            Ok(Self {
                out,
                complete: None,
                complete_last_certain_tick: None,
                complete_coordinate: None,
                complete_packet_counts: BTreeMap::new(),
                complete_message_counts: BTreeMap::new(),
                complete_usermessage_counts: BTreeMap::new(),
                complete_string_tables: BTreeMap::new(),
                complete_entity_updates: BTreeMap::new(),
                active: BTreeMap::new(),
                counts: BTreeMap::new(),
                ordinal: 0,
                collect_generic,
                generic_events: Vec::new(),
                capture_witnesses: BTreeMap::new(),
                identity_lifecycle: BTreeMap::new(),
                census: BTreeMap::new(),
            })
        }
        pub(super) fn enable_complete(
            &mut self,
            out: Box<dyn Write>,
            hash: &str,
            revision: &str,
            map: &str,
        ) -> Result<()> {
            let mut out = Limited {
                inner: out,
                bytes: 0,
                records: 0,
                byte_limit: 2 * 1024 * 1024 * 1024,
                record_limit: MAX_RECORDS,
            };
            line(
                &mut out,
                &json!({"record":"header","format":"tf2-private-native-events-v1",
                "source":{"sha256":hash,"parser_revision":revision,"map":map},
                "wire_encoding":"hex-lsb-first-with-bit-length"}),
            )?;
            self.complete = Some(out);
            Ok(())
        }
        pub(super) fn set_complete_finality(&mut self, last_certain_tick: Option<u32>) {
            self.complete_last_certain_tick = last_certain_tick;
        }
        fn set_coordinate(&mut self, packet: u64, message: u32, start: u64, end: u64) {
            if self.complete.is_some() {
                self.complete_coordinate =
                    Some(json!({"packet_index":packet,"message_index":message,
                    "packet_start_bit":start,"packet_end_bit":end}));
            }
        }
        fn register(&mut self, descriptors: Vec<Descriptor>) -> Result<()> {
            let mut active = BTreeMap::new();
            for d in descriptors {
                if d.name.len() > MAX_NAME
                    || d.fields.len() > MAX_FIELDS
                    || d.fields.iter().any(|f| f.name.len() > MAX_NAME)
                {
                    bail!("native descriptor exceeds bound")
                }
                if active.contains_key(&d.id) {
                    bail!("duplicate native descriptor id")
                }
                let fingerprint = d.fingerprint();
                let shape = d.shape_fingerprint();
                if let Some(out) = &mut self.complete {
                    line(
                        out,
                        &json!({"record":"descriptor","descriptor":fingerprint,"native":d}),
                    )?;
                }
                self.census.entry(shape.clone()).or_insert_with(|| Census {
                    descriptor_sha256: shape.clone(),
                    native_name: d.name.clone(),
                    observed_count: 0,
                    unresolved_count: 0,
                });
                if !self.counts.contains_key(&fingerprint) {
                    if self.counts.len() >= MAX_VARIANTS {
                        bail!("native descriptor variant limit")
                    }
                    line(
                        &mut self.out,
                        &json!({"record":"descriptor","descriptor":fingerprint,"descriptor_sha256":shape,"native":d}),
                    )?;
                }
                self.counts
                    .entry(fingerprint)
                    .or_default()
                    .definition_occurrences += 1;
                active.insert(d.id, d);
            }
            self.active = active;
            Ok(())
        }
        fn read_list(&mut self, stream: &mut Stream) -> Result<GameEventListMessage> {
            let count: u16 = stream.read_sized(9)?;
            let length: u32 = stream.read_sized(20)?;
            let mut data = stream.read_bits(length as usize)?;
            let mut descriptors = Vec::new();
            for _ in 0..count {
                let id: GameEventTypeId = data.read()?;
                let name = bounded_name(&mut data)?;
                let mut fields = Vec::new();
                loop {
                    let kind: GameEventValueType = data.read()?;
                    if kind == GameEventValueType::None {
                        break;
                    }
                    if fields.len() >= MAX_FIELDS {
                        bail!("native field limit")
                    }
                    fields.push(Field {
                        name: bounded_name(&mut data)?,
                        kind,
                    });
                }
                descriptors.push(Descriptor {
                    id: id.into(),
                    name,
                    fields,
                });
            }
            if data.bits_left() != 0 {
                bail!("unexpected native descriptor trailing bits")
            }
            let event_list = descriptors.iter().map(Descriptor::definition).collect();
            self.register(descriptors)?;
            Ok(GameEventListMessage { event_list })
        }
        fn observe(
            &mut self,
            stream: &mut Stream,
            tick: u32,
            state: &State,
        ) -> Result<(Value, Option<String>, bool)> {
            self.ordinal += 1;
            if self.ordinal > MAX_EVENTS {
                bail!("native event limit")
            }
            let length: u16 = stream.read_sized(11)?;
            let mut data = stream.read_bits(length as usize)?;
            let wire = if self.complete.is_some() {
                Some(wire_bits(data.clone())?)
            } else {
                None
            };
            let id: GameEventTypeId = data.read()?;
            let mut original_values = data.clone();
            let mut row = json!({"record":"event","source_ordinal":self.ordinal,"native_id":u16::from(id),
                "demo_tick":tick,"demo_time_ms":state.interval.map(|v|(f64::from(tick)*v*1000.0).round() as u64),
                "time_basis":state.basis});
            let Some(d) = self.active.get(&u16::from(id)) else {
                if let Some(out) = &mut self.complete {
                    line(
                        out,
                        &json!({"record":"event","source_ordinal":self.ordinal,
                        "demo_tick":tick,"demo_time_ms":state.interval.map(|v|(f64::from(tick)*v*1000.0).round() as u64),"time_basis":state.basis,"native_id":u16::from(id),"descriptor":null,
                        "coordinate":self.complete_coordinate,"wire":wire,"decoded":null,"resolution":"descriptor_unavailable"}),
                    )?;
                }
                row["classification"] = json!("unclassified");
                row["reason"] = json!("descriptor_unavailable");
                row["generic_disposition"] = json!("omitted");
                row["generic_reason"] = json!("descriptor_unavailable");
                return Ok((row, None, false));
            };
            let decoded = RawGameEvent::read(&mut data, &d.definition());
            let private_exact = self.complete.is_none()
                || decoded
                    .as_ref()
                    .is_ok_and(|raw| wire_roundtrip(raw, original_values.clone()));
            // The upstream string reader accepts EOF without a terminating NUL.
            // Require the decoded capture values to reproduce the bounded wire
            // bits exactly, so an unterminated list cannot appear complete.
            let capture_roundtrip = if d.name == "teamplay_point_captured" {
                decoded.as_ref().is_ok_and(|raw| {
                    let mut bytes = Vec::new();
                    let mut writer =
                        bitbuffer::BitWriteStream::new(&mut bytes, bitbuffer::LittleEndian);
                    if raw.values.iter().any(|value| writer.write(value).is_err())
                        || writer.bit_len() != original_values.bits_left()
                    {
                        return false;
                    }
                    drop(writer);
                    let mut encoded = bitbuffer::BitReadStream::new(bitbuffer::BitReadBuffer::new(
                        &bytes,
                        bitbuffer::LittleEndian,
                    ));
                    while original_values.bits_left() > 0 {
                        if original_values.read::<bool>().ok() != encoded.read::<bool>().ok() {
                            return false;
                        }
                    }
                    true
                })
            } else {
                true
            };
            let malformed_capture = d.name == "teamplay_point_captured"
                && (decoded.is_err() || data.bits_left() != 0 || !capture_roundtrip);
            let malformed_private = self.complete.is_some()
                && (decoded.is_err() || data.bits_left() != 0 || !private_exact);
            if malformed_capture || malformed_private {
                if let Some(out) = &mut self.complete {
                    line(
                        out,
                        &json!({"record":"event","source_ordinal":self.ordinal,
                        "demo_tick":tick,"demo_time_ms":state.interval.map(|v|(f64::from(tick)*v*1000.0).round() as u64),"time_basis":state.basis,"native_id":u16::from(id),"descriptor":d.fingerprint(),
                        "coordinate":self.complete_coordinate,"wire":wire,"decoded":null,"resolution":"malformed_payload"}),
                    )?;
                }
                row["descriptor"] = json!(d.fingerprint());
                row["native_name"] = json!(d.name);
                row["classification"] = json!("unclassified");
                let reason = if malformed_capture {
                    "capture_wire_malformed"
                } else {
                    "native_wire_malformed"
                };
                row["reason"] = json!(reason);
                row["roles"] = json!([]);
                row["generic_disposition"] = json!("omitted");
                row["generic_reason"] = json!(reason);
                if malformed_capture {
                    self.capture_witnesses.insert(
                        self.ordinal,
                        json!({"reason":"capture_wire_malformed","roles":[]}),
                    );
                }
                self.census
                    .get_mut(&d.shape_fingerprint())
                    .expect("registered shape")
                    .observed_count += 1;
                return Ok((row, Some(d.fingerprint()), false));
            }
            let raw = decoded.context("native raw value decode failed")?;
            if data.bits_left() != 0 {
                bail!("unexpected native event trailing bits")
            }
            row["descriptor"] = json!(d.fingerprint());
            row["native_name"] = json!(d.name);
            let (roles, classification, reason) = roles(d, &raw, state);
            if let Some(out) = &mut self.complete {
                let row = if private_exact {
                    json!({"record":"event","source_ordinal":self.ordinal,
                    "demo_tick":tick,"demo_time_ms":state.interval.map(|v|(f64::from(tick)*v*1000.0).round() as u64),"time_basis":state.basis,"native_id":u16::from(id),"descriptor":d.fingerprint(),
                    "coordinate":self.complete_coordinate,"wire":wire,"decoded":typed_fields(d, &raw),
                    "derived":{"roles":roles,"classification":classification,"reason":reason,
                        "native_kill_detail":native_kill_detail(d, &raw)}})
                } else {
                    json!({"record":"event","source_ordinal":self.ordinal,
                    "demo_tick":tick,"demo_time_ms":state.interval.map(|v|(f64::from(tick)*v*1000.0).round() as u64),"time_basis":state.basis,"native_id":u16::from(id),"descriptor":d.fingerprint(),
                    "coordinate":self.complete_coordinate,"wire":wire,"decoded":null,"resolution":"malformed_payload"})
                };
                line(out, &row)?;
            }
            if d.name == "teamplay_point_captured" {
                self.capture_witnesses
                    .insert(self.ordinal, json!({"reason":reason,"roles":roles}));
            }
            row["roles"] = json!(roles);
            row["classification"] = json!(classification);
            row["reason"] = json!(reason);
            row["identity_basis"] = json!(IDENTITY_BASIS);
            row["safe_primitives"] = primitives(d, &raw);
            let shape = d.shape_fingerprint();
            let candidate = generic_candidate(d, &raw, state, self.ordinal, tick);
            let census = self.census.get_mut(&shape).expect("registered shape");
            census.observed_count += 1;
            match candidate {
                Ok(event) => {
                    row["generic_disposition"] = json!(if self.collect_generic {
                        "emitted"
                    } else {
                        "eligible_not_requested"
                    });
                    if self.collect_generic {
                        if self.generic_events.len() >= 100_000 {
                            bail!("player-event packet event limit")
                        }
                        self.generic_events.push(event);
                    }
                }
                Err(reason) => {
                    if reason != "existing_schema1_kind_excluded"
                        && !matches!(classification, "team_context" | "server_context")
                    {
                        census.unresolved_count += 1;
                    }
                    row["generic_disposition"] = json!("omitted");
                    row["generic_reason"] = json!(reason);
                }
            }
            // Typed provenance is already in the descriptor; numeric values stay
            // private for later ID mapping. Never retain native string values.
            row["numeric_fields"] = json!(d.fields.iter().zip(&raw.values).enumerate().filter_map(|(i,(f,v))| {
                numeric(v).map(|value|json!({"field_index":i,"key":f.name,"type":f.kind,"value":value}))
            }).collect::<Vec<_>>());
            let typed = classification == "player_candidate";
            Ok((row, Some(d.fingerprint()), typed))
        }
        fn record(
            &mut self,
            mut row: Value,
            fingerprint: Option<String>,
            typed: bool,
            public: Option<bool>,
        ) -> Result<()> {
            row["public_disposition"] = json!(match public {
                Some(true) => "emitted_existing_kind",
                Some(false) => "omitted_existing_contract",
                None => "not_requested",
            });
            if let Some(fingerprint) = fingerprint {
                let counts = self
                    .counts
                    .get_mut(&fingerprint)
                    .expect("registered descriptor");
                counts.observed_events += 1;
                counts.private_typed_candidates += u64::from(typed);
                match row["generic_disposition"].as_str() {
                    Some("emitted") => counts.generic_emitted += 1,
                    Some("eligible_not_requested") => counts.generic_eligible_not_requested += 1,
                    _ => counts.generic_omitted += 1,
                }
                if let Some(reason) = row["generic_reason"].as_str() {
                    *counts.generic_reasons.entry(reason.into()).or_default() += 1;
                }
                match public {
                    Some(true) => counts.public_emitted += 1,
                    Some(false) => counts.public_omitted += 1,
                    None => counts.public_not_requested += 1,
                }
                *counts
                    .reasons
                    .entry(row["reason"].as_str().unwrap().to_owned())
                    .or_default() += 1;
            }
            line(&mut self.out, &row)
        }
        pub(super) fn packet(&self, hash: &str, revision: &str, generation: u64) -> Result<Value> {
            if self
                .census
                .values()
                .any(|c| c.native_name.is_empty() || c.native_name.chars().any(char::is_control))
            {
                bail!("native census name cannot enter player-event packet")
            }
            Ok(
                json!({"schema_version":1,"source":{"sha256":hash,"extractor_revision":revision,"generation":generation},
                "census":self.census.values().collect::<Vec<_>>(),"events":self.generic_events}),
            )
        }
        pub(super) fn finish(mut self, complete: bool) -> Result<W> {
            if let Some(out) = &mut self.complete {
                line(
                    out,
                    &json!({"record":"summary","complete":complete,"last_certain_tick":self.complete_last_certain_tick,"observed_events":self.ordinal,
                        "inventory":{"outer_commands":self.complete_packet_counts,"network_messages":self.complete_message_counts,
                            "usermessage_types":self.complete_usermessage_counts,"created_string_tables":self.complete_string_tables,
                            "entity_updates":self.complete_entity_updates}}),
                )?;
                out.inner.flush()?;
            }
            let assigned: u64 = self.counts.values().map(|c| c.observed_events).sum();
            let records_before_summary = self.out.records;
            let bytes_before_summary = self.out.bytes;
            line(
                &mut self.out,
                &json!({"record":"summary","complete":complete,"observed_events":self.ordinal,
                "events_without_descriptor":self.ordinal-assigned,"descriptor_variants":self.counts.len(),"records_before_summary":records_before_summary,"bytes_before_summary":bytes_before_summary,"counts":self.counts,
                "identity_lifecycle_counts":self.identity_lifecycle,
                "identity_state_limits":{"table_entries":MAX_IDENTITIES,"active_slots":MAX_IDENTITIES,"retired_tuples":MAX_IDENTITIES}}),
            )?;
            self.out.inner.flush()?;
            Ok(self.out.inner)
        }
    }
    fn wire_bits(mut stream: Stream) -> Result<Value> {
        let bit_length = stream.bits_left();
        let mut bytes = vec![0u8; bit_length.div_ceil(8)];
        for bit in 0..bit_length {
            if stream.read::<bool>()? {
                bytes[bit / 8] |= 1 << (bit % 8);
            }
        }
        Ok(json!({"bit_length":bit_length,"hex":hex_bytes(&bytes)}))
    }
    fn wire_roundtrip(raw: &RawGameEvent, mut original: Stream) -> bool {
        let mut bytes = Vec::new();
        let mut writer = bitbuffer::BitWriteStream::new(&mut bytes, bitbuffer::LittleEndian);
        if raw.values.iter().any(|value| writer.write(value).is_err())
            || writer.bit_len() != original.bits_left()
        {
            return false;
        }
        drop(writer);
        let mut encoded = bitbuffer::BitReadStream::new(bitbuffer::BitReadBuffer::new(
            &bytes,
            bitbuffer::LittleEndian,
        ));
        while original.bits_left() > 0 {
            if original.read::<bool>().ok() != encoded.read::<bool>().ok() {
                return false;
            }
        }
        true
    }
    fn hex_bytes(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn typed_fields(d: &Descriptor, raw: &RawGameEvent) -> Value {
        json!(d.fields.iter().zip(&raw.values).enumerate().map(|(index,(field,value))| {
            let recorded = match value {
                GameEventValue::String(v) => json!({"bytes_hex":hex_bytes(v.as_bytes())}),
                GameEventValue::Float(v) => json!({"ieee754_bits_hex":format!("{:08x}",v.to_bits())}),
                GameEventValue::Long(v) => json!({"value":v}),
                GameEventValue::Short(v) => json!({"value":v}),
                GameEventValue::Byte(v) => json!({"value":v}),
                GameEventValue::Boolean(v) => json!({"value":v}),
                GameEventValue::Local => json!({}),
            };
            json!({"field_index":index,"name":field.name,"type":field.kind,"recorded":recorded})
        }).collect::<Vec<_>>())
    }
    fn native_kill_detail(d: &Descriptor, raw: &RawGameEvent) -> Option<&'static str> {
        if d.name != "player_death" {
            return None;
        }
        match d.value(raw, "customkill", GameEventValueType::Short)? {
            GameEventValue::Short(1) => Some("headshot"),
            GameEventValue::Short(51) => Some("headshot_decapitation"),
            GameEventValue::Short(2) => Some("backstab"),
            _ => None,
        }
    }
    fn numeric(value: &GameEventValue) -> Option<Value> {
        match value {
            GameEventValue::Long(v) => Some(json!(v)),
            GameEventValue::Short(v) => Some(json!(v)),
            GameEventValue::Byte(v) => Some(json!(v)),
            GameEventValue::Boolean(v) => Some(json!(v)),
            GameEventValue::Float(v) if v.is_finite() => Some(json!(v)),
            _ => None,
        }
    }
    // Deliberately narrower than numeric_fields. This reviewable primitive
    // allowlist has no arbitrary strings, IDs, entity indices, names, or IPs.
    fn primitives(d: &Descriptor, raw: &RawGameEvent) -> Value {
        use GameEventValueType::{Boolean, Short};
        let keys: &[(&str, GameEventValueType, u64)] = match d.name.as_str() {
            "player_hurt" => &[
                ("health", Short, 65535),
                ("damageamount", Short, 65535),
                ("crit", Boolean, 1),
                ("minicrit", Boolean, 1),
            ],
            "player_healed" => &[("amount", Short, 65535)],
            "player_builtobject"
            | "player_carryobject"
            | "player_dropobject"
            | "player_upgradedobject" => &[("object", Short, 3)],
            _ => &[],
        };
        let mut out = serde_json::Map::new();
        for &(key, kind, max) in keys {
            if let Some(v) = d.value(raw, key, kind).and_then(numeric) {
                if v.as_bool().is_some() || v.as_u64().is_some_and(|n| n <= max) {
                    out.insert(key.into(), v);
                }
            }
        }
        Value::Object(out)
    }
    struct Role {
        key: &'static str,
        role: &'static str,
        id: IdentityBasis,
        kind: GameEventValueType,
        world_zero: bool,
    }
    fn user(key: &'static str, role: &'static str) -> Role {
        Role {
            key,
            role,
            id: IdentityBasis::Userid,
            kind: GameEventValueType::Short,
            world_zero: false,
        }
    }
    fn entity(key: &'static str, role: &'static str) -> Role {
        Role {
            key,
            role,
            id: IdentityBasis::OneBasedEntitySlot,
            kind: GameEventValueType::Byte,
            world_zero: false,
        }
    }
    fn roles(
        d: &Descriptor,
        raw: &RawGameEvent,
        state: &State,
    ) -> (Vec<Value>, &'static str, &'static str) {
        if d.name == "teamplay_point_captured" {
            return capture_roles(d, raw, state);
        }
        let mapping = match d.name.as_str() {
            "player_death" => vec![
                Role {
                    world_zero: true,
                    ..user("attacker", "attacker")
                },
                user("userid", "victim"),
                user("assister", "assist"),
            ],
            "player_hurt" | "medic_death" => vec![
                Role {
                    world_zero: d.name != "medic_death",
                    ..user("attacker", "attacker")
                },
                user("userid", "victim"),
            ],
            "object_destroyed" => vec![
                user("attacker", "destroyer"),
                user("userid", "owner"),
                user("assister", "assist"),
            ],
            "teamplay_capture_blocked" => {
                vec![entity("blocker", "blocker"), entity("victim", "victim")]
            }
            "controlpoint_starttouch" | "controlpoint_endtouch" => vec![Role {
                kind: GameEventValueType::Short,
                ..entity("player", "subject")
            }],
            "player_healed" => vec![user("patient", "patient"), user("healer", "healer")],
            "player_teleported" => vec![user("userid", "traveller"), user("builderid", "builder")],
            "player_stunned" => vec![user("stunner", "stunner"), user("victim", "victim")],
            "player_spawn"
            | "player_team"
            | "player_changeclass"
            | "player_chargedeployed"
            | "rocket_jump"
            | "rocket_jump_landed"
            | "sticky_jump"
            | "sticky_jump_landed"
            | "player_builtobject"
            | "player_upgradedobject"
            | "player_carryobject"
            | "player_dropobject"
            | "object_removed"
            | "object_detonated"
            | "player_healedmediccall" => vec![user("userid", "subject")],
            "player_disconnect" => vec![user("userid", "departing")],
            // These are context events, never asserted to be player-free. A
            // capture has encoded cappers and needs a separate participant map.
            "teamplay_point_captured" | "teamplay_point_startcapture" => {
                return (
                    vec![],
                    "unclassified",
                    "encoded_participants_mapping_pending",
                );
            }
            "teamplay_round_start" | "teamplay_round_win" | "teamplay_round_stalemate" => {
                return (vec![], "team_context", "explicit_round_context");
            }
            "server_spawn" | "server_shutdown" | "server_cvar" => {
                return (vec![], "server_context", "explicit_server_context");
            }
            _ => return (vec![], "unclassified", "association_mapping_unreviewed"),
        };
        let mut roles = Vec::new();
        for role in mapping {
            let kind = role.kind;
            let native_id = d.value(raw, role.key, kind).and_then(|v| match v {
                GameEventValue::Short(n) => Some(*n),
                GameEventValue::Byte(n) => Some(u16::from(*n)),
                _ => None,
            });
            let world = role.world_zero && native_id == Some(0);
            let resolved = native_id
                .filter(|id| *id != 0 && *id != u16::MAX)
                .and_then(|id| {
                    state
                        .generic
                        .as_ref()
                        .map(|g| g.resolve_as(id, role.id, g.tick.unwrap_or(0)))
                });
            let (identity, reason, steam, evidence_tick, epoch) = if world {
                ("world", "typed_world_zero", None, None, None)
            } else if native_id.is_none() {
                (
                    "unresolved",
                    "missing_wrong_type_or_duplicate_field",
                    None,
                    None,
                    None,
                )
            } else {
                match resolved {
                    Some(Ok(p)) => (
                        "corroborated",
                        IDENTITY_BASIS,
                        Some(p.steam.to_string()),
                        Some(p.observed_tick),
                        Some(p.epoch),
                    ),
                    Some(Err(reason)) => ("unresolved", reason, None, None, None),
                    None => ("unresolved", "participant_unresolved", None, None, None),
                }
            };
            roles.push(
                json!({"role":role.role,"field":role.key,"type":kind,"native_id":native_id,
                "id_basis":role.id.label(),
                "identity_diagnostic":if world {Some(json!({"state":"typed_world_zero"}))}
                    else {native_id.map(|id| if id == 0 || id == u16::MAX { json!({"state":"absent_or_sentinel"}) }
                        else {state.generic.as_ref().map(|g| g.diagnostic(id, role.id)).unwrap_or(json!({"state":"initial_authority_absent"}))})},
                "identity_status":identity,"reason":reason,"steam_id":steam,"identity_basis":if identity=="corroborated" {Some(IDENTITY_BASIS)} else {None},"userinfo_tick":evidence_tick,"identity_epoch":epoch}),
            );
        }
        // Extra fields may encode additional participants; a reviewed role is
        // not a completeness attestation or permission to publish this event.
        (
            roles,
            "player_candidate",
            "explicit_roles_private_only_completeness_unreviewed",
        )
    }
    // Private wire evidence only: even a fully resolved unsaturated list is
    // not a public completeness or exclusion-policy attestation.
    fn capture_roles(
        d: &Descriptor,
        raw: &RawGameEvent,
        state: &State,
    ) -> (Vec<Value>, &'static str, &'static str) {
        let Some(GameEventValue::String(MaybeUtf8String::Valid(encoded))) =
            d.value(raw, "cappers", GameEventValueType::String)
        else {
            return (vec![], "unclassified", "capture_list_missing_or_invalid");
        };
        let indices = encoded.as_bytes();
        if indices.is_empty()
            || indices.len() > 8
            || indices.iter().any(|&v| v == 0 || v > 64)
            || indices.windows(2).any(|v| v[0] >= v[1])
        {
            return (vec![], "unclassified", "capture_list_invalid");
        }
        let mut roles = Vec::with_capacity(indices.len());
        let mut unresolved = false;
        for &index in indices {
            let resolved = state.generic.as_ref().and_then(|g| {
                g.tick.map(|tick| {
                    g.resolve_as(u16::from(index), IdentityBasis::OneBasedEntitySlot, tick)
                })
            });
            let (status, reason, steam, tick, epoch) = match resolved {
                Some(Ok(p)) => (
                    "corroborated",
                    IDENTITY_BASIS,
                    Some(p.steam.to_string()),
                    Some(p.observed_tick),
                    Some(p.epoch),
                ),
                Some(Err(reason)) => {
                    unresolved = true;
                    ("unresolved", reason, None, None, None)
                }
                None => {
                    unresolved = true;
                    ("unresolved", "participant_unresolved", None, None, None)
                }
            };
            roles.push(json!({"role":"capper","field":"cappers","type":GameEventValueType::String,
                "native_id":index,"id_basis":"one_based_entity_slot","identity_status":status,
                "reason":reason,"steam_id":steam,"identity_basis":if status == "corroborated" {Some(IDENTITY_BASIS)} else {None},
                "userinfo_tick":tick,"identity_epoch":epoch}));
        }
        let reason = if indices.len() == 8 {
            "capture_list_saturated"
        } else if unresolved {
            "capture_participant_unresolved"
        } else {
            "capture_participants_private_completeness_unverified"
        };
        (roles, "unclassified", reason)
    }
    // Exact descriptor-shape registry, version native-player-events-v1. Native
    // names/types come from the pinned parser schemas. These mappings enumerate
    // every human role in those event semantics; no extra field is tolerated.
    // Callers must still review this before publishing it.
    struct Registration {
        fields: &'static [(&'static str, GameEventValueType)],
        roles: &'static [(&'static str, &'static str)],
        id_basis: IdentityBasis,
    }
    fn registration(name: &str) -> Option<Registration> {
        use GameEventValueType::{Boolean, Byte, Float, Short};
        if matches!(name, "controlpoint_starttouch" | "controlpoint_endtouch") {
            return Some(Registration {
                fields: &[("player", Short), ("area", Short)],
                roles: &[("player", "subject")],
                id_basis: IdentityBasis::OneBasedEntitySlot,
            });
        }
        let (fields, roles): (
            &'static [(&'static str, GameEventValueType)],
            &'static [(&'static str, &'static str)],
        ) = match name {
            "player_healed" => (
                &[("patient", Short), ("healer", Short), ("amount", Short)],
                &[("patient", "patient"), ("healer", "healer")],
            ),
            "player_hurt" => (
                &[
                    ("userid", Short),
                    ("health", Short),
                    ("attacker", Short),
                    ("damageamount", Short),
                    ("custom", Short),
                    ("showdisguisedcrit", Boolean),
                    ("crit", Boolean),
                    ("minicrit", Boolean),
                    ("allseecrit", Boolean),
                    ("weaponid", Short),
                    ("bonuseffect", Byte),
                ],
                &[("attacker", "attacker"), ("userid", "victim")],
            ),
            "player_builtobject" | "player_carryobject" | "player_dropobject" => (
                &[("userid", Short), ("object", Short), ("index", Short)],
                &[("userid", "subject")],
            ),
            "player_teleported" => (
                &[("userid", Short), ("builderid", Short), ("dist", Float)],
                &[("userid", "traveller"), ("builderid", "builder")],
            ),
            "player_stunned" => (
                &[
                    ("stunner", Short),
                    ("victim", Short),
                    ("victim_capping", Boolean),
                    ("big_stun", Boolean),
                ],
                &[("stunner", "stunner"), ("victim", "victim")],
            ),
            _ => return None,
        };
        Some(Registration {
            fields,
            roles,
            id_basis: IdentityBasis::Userid,
        })
    }
    fn schema1_kind(name: &str) -> bool {
        matches!(
            name,
            "player_death"
                | "player_spawn"
                | "player_team"
                | "player_changeclass"
                | "player_chargedeployed"
                | "rocket_jump"
                | "rocket_jump_landed"
                | "sticky_jump"
                | "sticky_jump_landed"
                | "object_destroyed"
                | "teamplay_capture_blocked"
                | "teamplay_point_captured"
                | "teamplay_round_start"
                | "teamplay_round_win"
        )
    }
    fn generic_candidate(
        d: &Descriptor,
        raw: &RawGameEvent,
        state: &State,
        ordinal: u64,
        tick: u32,
    ) -> std::result::Result<Value, &'static str> {
        if schema1_kind(&d.name) {
            return Err("existing_schema1_kind_excluded");
        }
        let mapping = registration(&d.name).ok_or("descriptor_not_registered")?;
        if d.fields.len() != mapping.fields.len()
            || d.fields
                .iter()
                .map(|f| &f.name)
                .collect::<BTreeSet<_>>()
                .len()
                != d.fields.len()
            || mapping
                .fields
                .iter()
                .any(|(key, kind)| d.value(raw, key, *kind).is_none())
        {
            return Err("descriptor_shape_not_registered");
        }
        // Native strings never occur in registered shapes. Non-finite numeric
        // values and invalid object/entity ranges fail closed, even though no
        // scalar values are copied into the public packet.
        if raw
            .values
            .iter()
            .any(|v| matches!(v,GameEventValue::Float(n) if !n.is_finite()))
        {
            return Err("unsafe_native_primitive");
        }
        if matches!(
            d.name.as_str(),
            "player_builtobject" | "player_carryobject" | "player_dropobject"
        ) {
            if !matches!(
                d.value(raw, "object", GameEventValueType::Short),
                Some(GameEventValue::Short(0..=3))
            ) || !matches!(
                d.value(raw, "index", GameEventValueType::Short),
                Some(GameEventValue::Short(1..=2047))
            ) {
                return Err("unsafe_native_primitive");
            }
        }
        if d.name == "player_teleported"
            && !matches!(d.value(raw,"dist",GameEventValueType::Float),Some(GameEventValue::Float(n)) if (0.0..=1_000_000.0).contains(n))
        {
            return Err("unsafe_native_primitive");
        }
        let mut participants = Vec::new();
        for &(field, role) in mapping.roles {
            let Some(GameEventValue::Short(id)) = d.value(raw, field, GameEventValueType::Short)
            else {
                return Err("typed_role_unavailable");
            };
            if *id == 0 || *id == u16::MAX {
                return Err("world_or_absent_role_not_publishable");
            }
            let person = state
                .generic
                .as_ref()
                .ok_or("participant_unresolved")?
                .resolve_as(*id, mapping.id_basis, tick)?;
            let steam = person.steam;
            participants.push(
                json!({"role":role,"steam_id":steam.to_string(),"identity_status":"corroborated"}),
            );
        }
        let time = state
            .interval
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(|v| (f64::from(tick) * v * 1000.0).round());
        let Some(time) =
            time.filter(|n| n.is_finite() && (0.0..=9_007_199_254_740_991.0).contains(n))
        else {
            return Err("clock_unavailable");
        };
        let Some(basis) = state.basis.filter(|v| {
            matches!(
                *v,
                "server_info_interval_per_tick" | "header_duration_over_ticks_estimate"
            )
        }) else {
            return Err("clock_unavailable");
        };
        let shape = d.shape_fingerprint();
        let event_id = format!(
            "{:x}",
            Sha256::digest(
                format!("{}:{}:player_event_v1:{}", state.hash, ordinal, shape).as_bytes()
            )
        );
        Ok(
            json!({"event_id":event_id,"source_ordinal":ordinal,"descriptor_sha256":shape,
            "demo_tick":tick,"demo_time_ms":time as u64,"time_basis":basis,"participants_complete":true,"participants":participants}),
        )
    }
    fn disconnect(d: &Descriptor, raw: &RawGameEvent, state: &mut State) {
        if d.name != "player_disconnect" {
            return;
        }
        if let Some(GameEventValue::Short(id)) = d.value(raw, "userid", GameEventValueType::Short) {
            if let Some(generic) = &mut state.generic {
                generic.disconnect(*id);
            }
            let slots: BTreeSet<_> = state
                .people
                .iter()
                .filter(|(_, p)| p.user_id == *id)
                .map(|(slot, _)| *slot)
                .collect();
            for slot in slots {
                state.people.remove(&slot);
                state.positions.remove(&slot);
            }
        }
    }
    // Initial signon userinfo uses server ticks; the first SyncTick rebases to
    // recording ticks. Later resets and backward ticks still retire authority.
    fn packet_clock(
        ids: &mut Identities,
        tick: u32,
        sync: bool,
        seen_sync: &mut bool,
        observed_events: u64,
        seen_live: bool,
    ) {
        let initial = sync && !*seen_sync && observed_events == 0 && !seen_live;
        if sync {
            *seen_sync = true;
        }
        if initial {
            ids.outfit_initial_clock(tick);
        } else {
            ids.begin_tick(tick);
        }
    }
    // Public schema1 uses a separate, unchanged maintained-parser pass. This
    // adapter cannot change its event ordering, identity timing or wire parsing.
    pub(super) fn parse<'a, W: Write>(
        mut stream: Stream<'a>,
        handler: &mut DemoHandler<'a, Analyzer>,
        state: &Rc<RefCell<State>>,
        audit: &mut Audit<W>,
        schema1_ordinals: Option<&BTreeSet<u64>>,
        allow_truncated: bool,
    ) -> Result<Option<u32>> {
        let mut last_tick = None;
        let mut last_complete_tick = None;
        let mut truncated = false;
        let mut seen_sync = false;
        let mut seen_live = false;
        let mut packet_index = 0u64;
        loop {
            if allow_truncated && super::prefix::ends_before_frame(&stream)? {
                if last_complete_tick.is_none() {
                    bail!("no complete command before truncated payload")
                }
                truncated = true;
                break;
            }
            if stream.bits_left() < 8 {
                bail!("incomplete native audit demo; stop packet required")
            }
            let start = stream.pos();
            let packet_type: PacketType = stream.read()?;
            packet_index += 1;
            if audit.complete.is_some() {
                *audit
                    .complete_packet_counts
                    .entry(format!("{packet_type:?}"))
                    .or_default() += 1;
            }
            match packet_type {
                PacketType::Signon | PacketType::Message => {
                    if packet_type == PacketType::Message {
                        seen_live = true;
                    }
                    let tick: DemoTick = stream.read()?;
                    let current_tick = u32::from(tick);
                    if last_tick.is_some_and(|previous| current_tick < previous) {
                        let mut s = state.borrow_mut();
                        s.people.clear();
                        s.positions.clear();
                        s.table_slots.clear();
                    }
                    if let Some(generic) = &mut state.borrow_mut().generic {
                        generic.begin_tick(current_tick);
                    }
                    last_tick = Some(current_tick);
                    let meta: MessagePacketMeta = stream.read()?;
                    let length: u32 = stream.read()?;
                    let mut data = stream.read_bits(length as usize * 8)?;
                    let end = stream.pos() as u64;
                    let payload_start = end - u64::from(length) * 8;
                    let mut message_index = 0u32;
                    while data.bits_left() > 6 {
                        let message_start = payload_start + data.pos() as u64;
                        let kind: MessageType = data.read()?;
                        if kind != MessageType::Empty {
                            message_index += 1;
                            if audit.complete.is_some() {
                                *audit
                                    .complete_message_counts
                                    .entry(format!("{kind:?}"))
                                    .or_default() += 1;
                            }
                        }
                        let message = match kind {
                            MessageType::GameEventList => {
                                Message::GameEventList(audit.read_list(&mut data)?)
                            }
                            MessageType::GameEvent => {
                                audit.set_coordinate(
                                    packet_index,
                                    message_index,
                                    start as u64,
                                    end,
                                );
                                let mut original = data.clone();
                                let (row, fingerprint, typed) =
                                    audit.observe(&mut data, u32::from(tick), &state.borrow())?;
                                if row["reason"] != "capture_wire_malformed"
                                    && row["reason"] != "native_wire_malformed"
                                    && let Some(d) = audit
                                        .active
                                        .get(&row["native_id"].as_u64().unwrap().try_into()?)
                                {
                                    let length: u16 = original.read_sized(11)?;
                                    let mut original = original.read_bits(length as usize)?;
                                    let _: GameEventTypeId = original.read()?;
                                    let raw = RawGameEvent::read(&mut original, &d.definition())?;
                                    disconnect(d, &raw, &mut state.borrow_mut());
                                }
                                audit.record(
                                    row,
                                    fingerprint,
                                    typed,
                                    schema1_ordinals
                                        .map(|ordinals| ordinals.contains(&audit.ordinal)),
                                )?;
                                continue;
                            }
                            _ => Message::from_type(kind, &mut data, &handler.state_handler)?,
                        };
                        if audit.complete.is_some() {
                            let metadata = match &message {
                                Message::UserMessage(user) => {
                                    Some(json!({"type_id":user.message_type(),
                                    "parser_unknown":matches!(user, tf_demo_parser::demo::message::usermessage::UserMessage::Unknown(_))}))
                                }
                                Message::CreateStringTable(table) => Some(
                                    json!({"name":table.table.name,"entry_count":table.table.entries.len()}),
                                ),
                                Message::UpdateStringTable(table) => Some(
                                    json!({"table_id":table.table_id,"entry_count":table.entries.len()}),
                                ),
                                Message::PacketEntities(packet) => Some(
                                    json!({"entity_updates":packet.entities.len(),"removed_list_entries":packet.removed_entities.len()}),
                                ),
                                _ => None,
                            };
                            if let Some(metadata) = metadata {
                                line(
                                    audit.complete.as_mut().expect("complete stream"),
                                    &json!({"record":"source_message","demo_tick":current_tick,
                                        "coordinate":{"packet_index":packet_index,"message_index":message_index,"packet_start_bit":start,"packet_end_bit":end},
                                        "message_kind":format!("{kind:?}"),"message_start_bit":message_start,
                                        "message_end_bit":payload_start + data.pos() as u64,"metadata":metadata}),
                                )?;
                            }
                            if let Message::UserMessage(ref user) = message {
                                *audit
                                    .complete_usermessage_counts
                                    .entry(user.message_type())
                                    .or_default() += 1;
                            }
                            if let Message::CreateStringTable(ref table) = message {
                                *audit
                                    .complete_string_tables
                                    .entry(table.table.name.to_string())
                                    .or_default() += 1;
                            }
                            if let Message::PacketEntities(ref packet) = message {
                                for entity in &packet.entities {
                                    let kind = match entity.update_type {
                                        UpdateType::Enter => "enter",
                                        UpdateType::Delta => "delta",
                                        UpdateType::Leave => "leave",
                                        UpdateType::Delete => "delete",
                                    };
                                    *audit
                                        .complete_entity_updates
                                        .entry(kind.into())
                                        .or_default() += 1;
                                }
                                *audit
                                    .complete_entity_updates
                                    .entry("removed_list".into())
                                    .or_default() += packet.removed_entities.len() as u64;
                            }
                        }
                        if matches!(&message, Message::CreateStringTable(m) if m.table.name == "userinfo")
                        {
                            if let Some(generic) = &mut state.borrow_mut().generic {
                                generic.reset(Lifecycle::TableReset);
                            }
                        }
                        handler.handle_packet(Packet::Message(MessagePacket {
                            tick,
                            meta: meta.clone(),
                            messages: vec![message],
                        }))?;
                    }
                    last_complete_tick = Some(current_tick);
                }
                _ => {
                    stream.set_pos(start)?;
                    let packet = Packet::parse(&mut stream, &handler.state_handler)?;
                    let stopped = matches!(packet, Packet::Stop(_));
                    let packet_tick = u32::from(packet.tick());
                    if matches!(&packet, Packet::StringTables(_))
                        && let Some(out) = &mut audit.complete
                    {
                        line(
                            out,
                            &json!({"record":"source_command","command_kind":"StringTables",
                            "packet_index":packet_index,"demo_tick":packet_tick,
                            "packet_start_bit":start,"packet_end_bit":stream.pos()}),
                        )?;
                    }
                    if !stopped {
                        if let Some(generic) = &mut state.borrow_mut().generic {
                            packet_clock(
                                generic,
                                u32::from(packet.tick()),
                                matches!(&packet, Packet::SyncTick(_)),
                                &mut seen_sync,
                                audit.ordinal,
                                seen_live,
                            );
                            if matches!(&packet, Packet::StringTables(_)) {
                                generic.reset(Lifecycle::TableReset);
                            }
                        }
                    }
                    handler.handle_packet(packet)?;
                    if stopped {
                        break;
                    }
                    last_complete_tick = Some(packet_tick);
                }
            }
        }
        audit.identity_lifecycle = state
            .borrow()
            .generic
            .as_ref()
            .map(|g| g.lifecycle.clone())
            .unwrap_or_default();
        Ok(if truncated { last_complete_tick } else { None })
    }
    pub(super) fn create(path: &PathBuf) -> Result<BufWriter<fs::File>> {
        use std::os::unix::fs::OpenOptionsExt;
        Ok(BufWriter::new(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?,
        ))
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use GameEventValue as V;
        use GameEventValueType::{Boolean, Byte, Float, Long, Short, String as Text};
        use bitbuffer::{BitReadBuffer, BitReadStream, BitWriteStream, LittleEndian};
        fn descriptor(id: u16, name: &str, fields: &[(&str, GameEventValueType)]) -> Descriptor {
            Descriptor {
                id,
                name: name.into(),
                fields: fields
                    .iter()
                    .map(|(name, kind)| Field {
                        name: (*name).into(),
                        kind: *kind,
                    })
                    .collect(),
            }
        }
        #[test]
        fn complete_fields_keep_invalid_utf8_and_float_bits() {
            let d = descriptor(7, "custom", &[("text", Text), ("number", Float)]);
            let bits = 0x7fc0_1234u32;
            let raw = event_values(
                &d,
                vec![
                    V::String(MaybeUtf8String::Invalid(vec![0xff, 0x80])),
                    V::Float(f32::from_bits(bits)),
                ],
            );
            let fields = typed_fields(&d, &raw);
            assert_eq!(fields[0]["recorded"]["bytes_hex"], "ff80");
            assert_eq!(fields[1]["recorded"]["ieee754_bits_hex"], "7fc01234");
        }
        #[test]
        fn complete_death_code_distinguishes_decapitation_and_requires_typed_evidence() {
            let d = descriptor(7, "player_death", &[("customkill", Short)]);
            assert_eq!(
                native_kill_detail(&d, &event_values(&d, vec![V::Short(1)])),
                Some("headshot")
            );
            assert_eq!(
                native_kill_detail(&d, &event_values(&d, vec![V::Short(51)])),
                Some("headshot_decapitation")
            );
            let wrong = descriptor(7, "player_death", &[("customkill", Byte)]);
            assert_eq!(
                native_kill_detail(&wrong, &event_values(&wrong, vec![V::Byte(51)])),
                None
            );
            let missing = descriptor(7, "player_death", &[]);
            assert_eq!(
                native_kill_detail(&missing, &event_values(&missing, vec![])),
                None
            );
        }
        #[test]
        fn complete_wire_roundtrip_rejects_unterminated_string() {
            let d = descriptor(7, "custom", &[("text", Text)]);
            let raw = event_values(&d, vec![V::String("x".into())]);
            let missing_terminator = [b'x'];
            let stream = BitReadStream::new(BitReadBuffer::new(&missing_terminator, LittleEndian));
            assert!(!wire_roundtrip(&raw, stream));

            let invalid = event_values(
                &d,
                vec![V::String(MaybeUtf8String::Invalid(vec![0xff, 0x80]))],
            );
            let terminated = [0xff, 0x80, 0];
            let stream = BitReadStream::new(BitReadBuffer::new(&terminated, LittleEndian));
            assert!(wire_roundtrip(&invalid, stream));
        }
        #[test]
        fn complete_unknown_descriptor_keeps_exact_payload_bits() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("private.jsonl");
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "test", false).unwrap();
            audit
                .enable_complete(
                    Box::new(create(&path).unwrap()),
                    &"a".repeat(64),
                    "test",
                    "synthetic_map",
                )
                .unwrap();
            audit.set_coordinate(3, 2, 100, 200);
            let mut bytes = Vec::new();
            let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
            out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                out.write_int(17u16, 9)?;
                out.write_int(5u8, 3)?;
                Ok(())
            })
            .unwrap();
            drop(out);
            let mut data = BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian));
            let (row, fingerprint, typed) = audit.observe(&mut data, 42, &people()).unwrap();
            audit.record(row, fingerprint, typed, None).unwrap();
            audit.finish(true).unwrap();
            let records: Vec<Value> = std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(records[1]["resolution"], "descriptor_unavailable");
            assert_eq!(records[1]["wire"]["bit_length"], 12);
            assert_eq!(records[1]["wire"]["hex"], "110a");
        }
        #[test]
        fn complete_malformed_known_event_keeps_wire_and_finishes() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("private.jsonl");
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "test", false).unwrap();
            audit
                .enable_complete(
                    Box::new(create(&path).unwrap()),
                    &"a".repeat(64),
                    "test",
                    "synthetic_map",
                )
                .unwrap();
            audit
                .register(vec![descriptor(7, "custom", &[("number", Long)])])
                .unwrap();
            audit.set_coordinate(3, 2, 100, 200);
            let mut bytes = Vec::new();
            let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
            out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                out.write_int(7u16, 9)?;
                out.write_int(0xabu8, 8)?; // Native long requires 32 bits.
                Ok(())
            })
            .unwrap();
            drop(out);
            let mut data = BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian));
            let (row, fingerprint, typed) = audit.observe(&mut data, 42, &people()).unwrap();
            assert_eq!(row["reason"], "native_wire_malformed");
            audit.record(row, fingerprint, typed, None).unwrap();
            audit.finish(true).unwrap();
            let records: Vec<Value> = std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(records[2]["resolution"], "malformed_payload");
            assert_eq!(records[2]["wire"]["bit_length"], 17);
            assert_eq!(records[2]["decoded"], Value::Null);
            assert_eq!(records[3]["observed_events"], 1);
        }
        fn healing() -> Descriptor {
            descriptor(
                0,
                "player_healed",
                &[("patient", Short), ("healer", Short), ("amount", Short)],
            )
        }
        fn userinfo(slot: usize, user: u16, account: u32) -> StringTableEntry<'static> {
            use tf_demo_parser::demo::data::userinfo::PlayerInfo;
            UserInfo {
                entity_id: (slot as u32).into(),
                player_info: PlayerInfo {
                    user_id: user.into(),
                    name: "PRIVATE-NAME-NEVER-IN-PACKET".into(),
                    steam_id: format!("[U:1:{account}]"),
                    ..Default::default()
                },
            }
            .encode_to_string_table()
            .unwrap()
        }
        fn update_generic(s: &mut State, slot: usize, user: u16, account: u32) {
            s.generic
                .as_mut()
                .unwrap()
                .update(slot, &userinfo(slot, user, account));
        }
        // Actual svc_UpdateStringTable wire flags, decoded by the pinned parser.
        // No test dependency write feature or hand-built decoded delta stands in
        // for the protocol's independently optional key and userdata components.
        fn wire_delta(index: u16, entry: &StringTableEntry) -> StringTableEntry<'static> {
            use tf_demo_parser::demo::message::stringtable::{
                StringTableMeta, UpdateStringTableMessage,
            };
            let mut bytes = Vec::new();
            let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
            out.write_int(0u8, 5).unwrap(); // userinfo table id
            out.write_bool(false).unwrap(); // one changed entry
            out.reserve_length::<bitbuffer::BitError, _>(20, |out| {
                out.write_bool(false)?; // explicit entry index
                out.write_int(index, 8)?; // max_entries=256
                out.write_bool(entry.text.is_some())?;
                if let Some(key) = &entry.text {
                    out.write_bool(false)?; // no history prefix
                    out.write_string(key, None)?;
                }
                out.write_bool(entry.extra_data.is_some())?;
                if let Some(data) = &entry.extra_data {
                    let mut data = data.data.clone();
                    let bytes = data.read_bytes(data.bits_left() / 8)?;
                    out.write_int(bytes.len() as u16, 14)?;
                    out.write_bytes(&bytes)?;
                }
                Ok(())
            })
            .unwrap();
            let mut parser = ParserState::new(24, |_| true, true);
            parser.string_tables.push(StringTableMeta {
                max_entries: 256,
                fixed_userdata_size: None,
            });
            let mut stream = BitReadStream::new(BitReadBuffer::new_owned(bytes, LittleEndian));
            let mut decoded = UpdateStringTableMessage::parse(&mut stream, &parser).unwrap();
            assert_eq!(decoded.table_id, 0);
            assert_eq!(decoded.entries.len(), 1);
            assert_eq!(decoded.entries[0].0, index);
            decoded.entries.remove(0).1
        }
        #[test]
        fn legal_sparse_wire_deltas_preserve_authority_tick_epoch_and_cached_key() {
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            for key in [None, Some("1")] {
                let mut state = people();
                let before = generic_candidate(&d, &raw, &state, 1, 100).unwrap();
                let g = state.generic.as_mut().unwrap();
                let epoch = g.resolve(20, 100).unwrap().epoch;
                g.begin_tick(100);
                g.update(
                    1,
                    &wire_delta(
                        1,
                        &StringTableEntry {
                            text: key.map(Into::into),
                            extra_data: None,
                        },
                    ),
                );
                assert_eq!(g.resolve(20, 100).unwrap().observed_tick, 0);
                assert_eq!(g.resolve(20, 100).unwrap().epoch, epoch);
                assert_eq!(generic_candidate(&d, &raw, &state, 1, 100).unwrap(), before);
            }
            let mut state = people();
            let g = state.generic.as_mut().unwrap();
            // Table index and numeric entity-slot key deliberately differ.
            g.update(7, &wire_delta(7, &userinfo(5, 90, 91)));
            let epoch = g.resolve(90, 100).unwrap().epoch;
            let mut data_only = userinfo(5, 90, 91);
            data_only.text = None;
            g.update(7, &wire_delta(7, &data_only));
            assert_eq!(g.resolve(90, 100).unwrap().epoch, epoch);
            assert_eq!(g.entity_user(6), Some(90));
            assert_eq!(
                g.entity_user(8),
                None,
                "no table-index fallback for a cached key"
            );
        }
        #[test]
        fn sparse_wire_changes_never_inherit_accounts_or_clear_taint() {
            let mut state = people();
            let g = state.generic.as_mut().unwrap();
            g.begin_tick(50);
            g.update(
                1,
                &wire_delta(
                    1,
                    &StringTableEntry {
                        text: Some("5".into()),
                        extra_data: None,
                    },
                ),
            );
            assert!(g.resolve(20, 50).is_err());
            assert!(
                g.resolve_as(6, IdentityBasis::OneBasedEntitySlot, 50)
                    .is_err()
            );
            assert_eq!(
                g.diagnostic(20, IdentityBasis::Userid)["cause"],
                "key_replacement_without_data"
            );
            // Only fresh complete data can establish the replacement; omitted
            // key must address the cached slot5, never table index1.
            let mut data = userinfo(5, 80, 81);
            data.text = None;
            g.update(1, &wire_delta(1, &data));
            assert_eq!(
                g.resolve_as(6, IdentityBasis::OneBasedEntitySlot, 50)
                    .unwrap()
                    .user_id,
                80
            );
            assert!(
                g.resolve_as(2, IdentityBasis::OneBasedEntitySlot, 50)
                    .is_err()
            );

            for conflict in 0..4 {
                let mut state = people();
                let g = state.generic.as_mut().unwrap();
                if conflict == 0 {
                    g.voice(1, 76561197960265800);
                } else if conflict == 1 {
                    g.update(3, &userinfo(3, 20, 99));
                } else if conflict == 2 {
                    g.update(3, &userinfo(3, 99, 21));
                } else {
                    g.update(3, &userinfo(1, 20, 21));
                }
                let reason = match conflict {
                    0 => "voice_account_conflict",
                    1 => "duplicate_userid",
                    2 => "duplicate_account",
                    _ => "duplicate_entity_mapping",
                };
                for key in [None, Some("1")] {
                    g.update(
                        1,
                        &wire_delta(
                            1,
                            &StringTableEntry {
                                text: key.map(Into::into),
                                extra_data: None,
                            },
                        ),
                    );
                    assert!(matches!(g.resolve(20, 100), Err(r) if r == reason));
                }
            }
            let mut g = Identities::default();
            let empty = StringTableEntry {
                text: Some("8".into()),
                extra_data: None,
            };
            g.update(4, &wire_delta(4, &empty));
            g.update(
                4,
                &wire_delta(
                    4,
                    &StringTableEntry {
                        text: None,
                        extra_data: None,
                    },
                ),
            );
            assert!(g.slots.is_empty());
            assert_eq!(
                g.diagnostic(9, IdentityBasis::Userid)["state"],
                "initial_authority_absent"
            );
            assert_eq!(g.lifecycle.get(&Lifecycle::InitialWithoutData), Some(&1));
            assert_eq!(g.lifecycle.get(&Lifecycle::SparseNoop), Some(&1));
        }
        #[test]
        fn malformed_wire_data_and_bad_key_invalidate_without_leaking_text() {
            use tf_demo_parser::demo::packet::stringtable::ExtraData;
            for case in 0..4 {
                let mut state = people();
                let mut entry = userinfo(1, 20, 21);
                match case {
                    0 => entry.text = Some("PRIVATE BAD KEY 203.0.113.8".into()),
                    1 => {
                        entry.extra_data = Some(ExtraData::new(BitReadStream::new(
                            BitReadBuffer::new_owned(vec![0; 8], LittleEndian),
                        )))
                    }
                    2 => {
                        let mut data = entry.extra_data.as_ref().unwrap().data.clone();
                        let mut bytes = data.read_bytes(data.bits_left() / 8).unwrap().to_vec();
                        bytes[32..36].copy_from_slice(&65556u32.to_le_bytes());
                        entry.extra_data = Some(ExtraData::new(BitReadStream::new(
                            BitReadBuffer::new_owned(bytes, LittleEndian),
                        )));
                    }
                    _ => entry.text = Some("256".into()),
                }
                let g = state.generic.as_mut().unwrap();
                g.update(1, &wire_delta(1, &entry));
                assert!(g.resolve(20, 100).is_err());
                let diagnostic = g.diagnostic(20, IdentityBasis::Userid);
                assert_eq!(
                    diagnostic["cause"],
                    if case == 0 || case == 3 {
                        "invalid_key"
                    } else {
                        "malformed_data"
                    }
                );
                assert!(!diagnostic.to_string().contains("PRIVATE"));
                assert!(!diagnostic.to_string().contains("203.0.113"));
            }
        }
        #[test]
        fn gameplay_sync_after_live_packet_without_events_retires_authority() {
            use tf_demo_parser::demo::packet::{
                Packet, message::MessagePacket, synctick::SyncTickPacket,
            };
            let state = Rc::new(RefCell::new(State::default()));
            state.borrow_mut().outfit_ids.begin_tick(100);
            state
                .borrow_mut()
                .outfit_ids
                .update(0, &userinfo(0, 10, 11));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            gameplay_packet(
                &mut handler,
                &state,
                Packet::Message(MessagePacket {
                    tick: 100u32.into(),
                    ..Default::default()
                }),
            )
            .unwrap();
            gameplay_packet(
                &mut handler,
                &state,
                Packet::SyncTick(SyncTickPacket { tick: 0u32.into() }),
            )
            .unwrap();
            assert_eq!(state.borrow().source_ordinal, 0);
            assert!(state.borrow().person(10)["steam_id"].is_null());
        }
        #[test]
        fn gameplay_person_requires_live_unique_event_time_authority() {
            let mut state = State::default();
            state.outfit_ids.begin_tick(100);
            state.outfit_ids.update(0, &userinfo(0, 10, 11));
            let expected = (76561197960265728u64 + 11).to_string();
            assert_eq!(state.person(10)["steam_id"], expected);
            assert_eq!(state.person(10)["identity_status"], "corroborated");
            // A conflicting voice observation invalidates the native tuple;
            // no stale gameplay name or account can revive it.
            state.outfit_ids.voice(0, 76561197960265728u64 + 12);
            assert!(state.person(10)["steam_id"].is_null());
            state.outfit_ids.update(1, &userinfo(1, 10, 13));
            assert!(state.person(10)["steam_id"].is_null());
            state.outfit_ids.begin_tick(99);
            assert!(state.person(10)["steam_id"].is_null());
        }
        #[test]
        fn initial_sync_rebases_signon_authority_but_later_clock_resets_retire_it() {
            let mut g = Identities::default();
            let mut seen = false;
            g.begin_tick(62255);
            g.update(0, &userinfo(0, 10, 11));
            packet_clock(&mut g, 0, true, &mut seen, 0, false);
            assert_eq!(g.resolve(10, 4).unwrap().observed_tick, 0);
            packet_clock(&mut g, 4, false, &mut seen, 0, true);
            packet_clock(&mut g, 0, true, &mut seen, 0, false);
            assert!(g.resolve(10, 1).is_err());
            let mut after_event = Identities::default();
            let mut seen = false;
            after_event.begin_tick(100);
            after_event.update(0, &userinfo(0, 10, 11));
            packet_clock(&mut after_event, 0, true, &mut seen, 1, false);
            assert!(after_event.resolve(10, 1).is_err());
            let mut after_live = Identities::default();
            let mut seen = false;
            after_live.begin_tick(100);
            after_live.update(0, &userinfo(0, 10, 11));
            packet_clock(&mut after_live, 0, true, &mut seen, 0, true);
            assert!(after_live.resolve(10, 1).is_err());
        }
        #[test]
        fn lifecycle_diagnostics_are_bounded_and_do_not_identify_reused_ids() {
            let mut g = Identities::default();
            assert_eq!(
                g.diagnostic(1, IdentityBasis::Userid)["state"],
                "initial_authority_absent"
            );
            for user in 1..=600 {
                g.begin_tick(u32::from(user));
                g.update(0, &userinfo(0, user, u32::from(user)));
                g.disconnect(user);
                assert!(g.slots.len() <= MAX_IDENTITIES && g.tables.len() <= MAX_IDENTITIES);
                assert!(g.retired.len() <= MAX_IDENTITIES);
            }
            assert_eq!(
                g.diagnostic(1, IdentityBasis::Userid)["state"],
                "unknown_positive_id",
                "evicted historical tuples must not supply fabricated lifecycle causes"
            );
            assert_eq!(
                g.diagnostic(600, IdentityBasis::Userid)["cause"],
                "disconnect"
            );
            g.update(0, &userinfo(0, 600, 900));
            assert_eq!(
                g.diagnostic(600, IdentityBasis::Userid)["state"],
                "current_tuple"
            );
            assert_eq!(g.resolve(600, 600).unwrap().steam, 76561197960266628);
            g.reset(Lifecycle::TableReset);
            assert_eq!(
                g.diagnostic(600, IdentityBasis::Userid)["cause"],
                "table_reset"
            );
            g.update(
                0,
                &wire_delta(
                    0,
                    &StringTableEntry {
                        text: None,
                        extra_data: None,
                    },
                ),
            );
            assert!(
                g.resolve(600, 600).is_err(),
                "empty delta after reset cannot revive authority"
            );
            for index in 256..1000 {
                g.update(index, &userinfo(0, 42, 43));
            }
            assert!(g.tables.len() <= MAX_IDENTITIES);
            assert!(
                g.lifecycle.len() <= 17,
                "closed enum, independent of native cardinality"
            );
        }
        fn userinfo_snapshot(tick: u32, entries: &[StringTableEntry]) -> Vec<u8> {
            let mut bytes = Vec::new();
            let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
            out.write_int(8u8, 8).unwrap();
            out.write(&tick).unwrap();
            out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
                out.write(&1u8)?;
                out.write_string("userinfo", None)?;
                out.write(&(entries.len() as u16))?;
                for entry in entries {
                    out.write_string(entry.text.as_ref().unwrap(), None)?;
                    out.write_bool(entry.extra_data.is_some())?;
                    if let Some(data) = &entry.extra_data {
                        let mut data = data.data.clone();
                        let bytes = data.read_bytes(data.bits_left() / 8)?;
                        out.write(&(bytes.len() as u16))?;
                        out.write_bytes(&bytes)?;
                    }
                }
                out.write_bool(false)?;
                Ok(())
            })
            .unwrap();
            bytes
        }
        fn event_tail(events: &[(u32, u16, Vec<V>)]) -> Vec<u8> {
            wire(&[], events, true)[wire(&[], &[], false).len()..].to_vec()
        }
        #[test]
        fn full_snapshot_reset_and_unsigned_sentinel_sequence_do_not_reuse_evidence() {
            let event = (100, 0, vec![V::Short(10), V::Short(20), V::Short(5)]);
            for sentinel in [false, true] {
                let mut bytes = wire(&[healing()], &[], false);
                bytes.extend(userinfo_snapshot(
                    if sentinel { u32::MAX } else { 0 },
                    &[userinfo(0, 10, 11), userinfo(1, 20, 21)],
                ));
                let (lines, packet, _) = run(
                    &[bytes, event_tail(&[event.clone()])].concat(),
                    people(),
                    true,
                );
                if sentinel {
                    assert!(packet["events"].as_array().unwrap().is_empty());
                    assert_eq!(
                        rows(&lines)[0]["roles"][0]["identity_diagnostic"]["cause"],
                        "backward_tick"
                    );
                    assert_eq!(
                        lines.last().unwrap()["identity_lifecycle_counts"]["backward_tick"],
                        1
                    );
                } else {
                    assert_eq!(packet["events"].as_array().unwrap().len(), 1);
                }
            }
            let mut bytes = wire(&[healing()], &[], false);
            bytes.extend(userinfo_snapshot(
                0,
                &[userinfo(0, 10, 11), userinfo(1, 20, 21)],
            ));
            bytes.extend(userinfo_snapshot(1, &[userinfo(1, 20, 21)]));
            let (lines, packet, _) = run(&[bytes, event_tail(&[event])].concat(), people(), true);
            assert!(packet["events"].as_array().unwrap().is_empty());
            assert_eq!(
                rows(&lines)[0]["roles"][0]["identity_diagnostic"]["cause"],
                "table_reset"
            );
            assert_eq!(
                rows(&lines)[0]["roles"][1]["identity_status"],
                "corroborated"
            );
        }
        #[test]
        fn both_missing_role_diagnostics_remain_private_and_specific() {
            let mut state = people();
            let g = state.generic.as_mut().unwrap();
            g.disconnect(10);
            g.update(
                1,
                &wire_delta(
                    1,
                    &StringTableEntry {
                        text: Some("invalid".into()),
                        extra_data: None,
                    },
                ),
            );
            let (lines, packet, _) = run(
                &wire(
                    &[healing()],
                    &[(100, 0, vec![V::Short(10), V::Short(20), V::Short(5)])],
                    true,
                ),
                state,
                true,
            );
            let row = rows(&lines)[0];
            assert_eq!(row["generic_reason"], "participant_unresolved");
            assert_eq!(
                row["roles"][0]["identity_diagnostic"]["cause"],
                "disconnect"
            );
            assert_eq!(
                row["roles"][1]["identity_diagnostic"]["cause"],
                "invalid_key"
            );
            assert!(!packet.to_string().contains("identity_diagnostic"));
            assert!(!packet.to_string().contains("identity_lifecycle"));
            assert!(!lines.last().unwrap().to_string().contains("PRIVATE-NAME"));
        }
        #[test]
        fn touch_shapes_resolve_short_entity_roles_without_userid_fallback() {
            for (name, hash) in [
                (
                    "controlpoint_starttouch",
                    "59586b8c2f1ddd9bce99e253d972cd039615b8987bd7fbc425676b2819269f1e",
                ),
                (
                    "controlpoint_endtouch",
                    "511bff916255a44932f658092b485e21537dbd286f08838ab226f80a8dea78f2",
                ),
            ] {
                let d = descriptor(0, name, &[("player", Short), ("area", Short)]);
                let (lines, packet, _) = run(
                    &wire(
                        &[d.clone()],
                        &[(100, 0, vec![V::Short(2), V::Short(0)])],
                        true,
                    ),
                    people(),
                    true,
                );
                let event = &packet["events"][0];
                assert_eq!(event["descriptor_sha256"], hash);
                assert_eq!(
                    event["participants"],
                    json!([{"role":"subject","steam_id":"76561197960265749","identity_status":"corroborated"}])
                );
                assert_eq!(
                    rows(&lines)[0]["roles"][0]["id_basis"],
                    "one_based_entity_slot"
                );
                for key in [
                    "area",
                    "player",
                    "native_id",
                    "id_basis",
                    "identity_diagnostic",
                    "numeric_fields",
                ] {
                    assert!(event.get(key).is_none());
                }
                // userid10 exists at entity1. Entity10 does not exist: a number
                // coinciding with that userid must never borrow its identity.
                for id in [0, 10, 256, 257, 65535] {
                    assert!(
                        generic_candidate(
                            &d,
                            &event_values(&d, vec![V::Short(id), V::Short(0)]),
                            &people(),
                            1,
                            100
                        )
                        .is_err()
                    );
                }
                let mut state = people();
                update_generic(&mut state, 255, 80, 81);
                assert!(
                    generic_candidate(
                        &d,
                        &event_values(&d, vec![V::Short(256), V::Short(0)]),
                        &state,
                        1,
                        100
                    )
                    .is_ok()
                );
                // Shape order is canonical, but types/duplicates/extra keys are exact.
                let reordered = descriptor(0, name, &[("area", Short), ("player", Short)]);
                assert_eq!(reordered.shape_fingerprint(), hash);
                assert!(
                    generic_candidate(
                        &reordered,
                        &event_values(&reordered, vec![V::Short(0), V::Short(2)]),
                        &state,
                        1,
                        100
                    )
                    .is_ok()
                );
                for fields in [
                    vec![("player", Short), ("area", Short), ("other", Short)],
                    vec![("player", Short), ("player", Short)],
                    vec![("player", GameEventValueType::Byte), ("area", Short)],
                ] {
                    let changed = descriptor(0, name, &fields);
                    let values = fields
                        .iter()
                        .map(|(_, t)| match t {
                            GameEventValueType::Byte => V::Byte(2),
                            _ => V::Short(2),
                        })
                        .collect();
                    assert_eq!(
                        generic_candidate(
                            &changed,
                            &event_values(&changed, values),
                            &state,
                            1,
                            100
                        )
                        .unwrap_err(),
                        "descriptor_shape_not_registered"
                    );
                }
                state.generic.as_mut().unwrap().voice(1, 76561197960265800);
                assert_eq!(
                    generic_candidate(
                        &d,
                        &event_values(&d, vec![V::Short(2), V::Short(0)]),
                        &state,
                        1,
                        100
                    )
                    .unwrap_err(),
                    "voice_account_conflict"
                );
            }
        }
        fn people() -> State {
            let mut s = State {
                hash: "a".repeat(64),
                interval: Some(0.01),
                basis: Some("server_info_interval_per_tick"),
                generic: Some(Identities::default()),
                ..Default::default()
            };
            for (slot, id) in [(0, 10), (1, 20), (2, 30)] {
                s.people.insert(
                    slot,
                    Person {
                        user_id: id,
                        handle: "PRIVATE-NAME-NEVER-IN-PACKET".into(),
                        steam: Some(76561197960265729 + u64::from(id)),
                        verified: false,
                    },
                );
                update_generic(&mut s, slot, id, u32::from(id) + 1);
            }
            s
        }
        fn event_values(d: &Descriptor, values: Vec<V>) -> RawGameEvent {
            RawGameEvent {
                event_type: GameEventType::from_type_name(&d.name),
                values,
            }
        }
        fn wire(descriptors: &[Descriptor], events: &[(u32, u16, Vec<V>)], stop: bool) -> Vec<u8> {
            let mut bytes = Vec::new();
            let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
            // A separate packet for each event exercises sequential lifecycle/ticks.
            for i in 0..=events.len() {
                out.write_int(2u8, 8).unwrap();
                out.write(&if i == 0 { 0u32 } else { events[i - 1].0 })
                    .unwrap();
                // MessagePacketMeta: flags, six Vector triples, two sequences.
                out.write_bytes(&[0; 84]).unwrap();
                out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
                    if i == 0 {
                        out.write_int(30u8, 6)?;
                        out.write_int(descriptors.len() as u16, 9)?;
                        out.reserve_length::<bitbuffer::BitError, _>(20, |out| {
                            for d in descriptors {
                                out.write_int(d.id, 9)?;
                                out.write_string(&d.name, None)?;
                                for f in &d.fields {
                                    out.write_int(f.kind as u8, 3)?;
                                    out.write_string(&f.name, None)?;
                                }
                                out.write_int(0u8, 3)?;
                            }
                            Ok(())
                        })?;
                    } else {
                        let (_, id, values) = &events[i - 1];
                        out.write_int(25u8, 6)?;
                        out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                            out.write_int(*id, 9)?;
                            for value in values {
                                out.write(value)?;
                            }
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
                .unwrap();
            }
            if stop {
                out.write_int(7u8, 8).unwrap();
                out.write_int(0u32, 24).unwrap();
            }
            bytes
        }
        #[test]
        fn complete_coordinates_preserve_same_tick_source_order() {
            let d = descriptor(7, "custom", &[("value", Byte)]);
            let bytes = wire(
                &[d],
                &[(42, 7, vec![V::Byte(1)]), (42, 7, vec![V::Byte(2)])],
                true,
            );
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.jsonl");
            let state = Rc::new(RefCell::new(people()));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "test", false).unwrap();
            audit
                .enable_complete(
                    Box::new(create(&path).unwrap()),
                    &"a".repeat(64),
                    "test",
                    "synthetic_map",
                )
                .unwrap();
            parse(
                BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian)),
                &mut handler,
                &state,
                &mut audit,
                None,
                false,
            )
            .unwrap();
            audit.finish(true).unwrap();
            let records: Vec<Value> = std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str::<Value>(l).unwrap())
                .collect();
            let events: Vec<_> = records.iter().filter(|v| v["record"] == "event").collect();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0]["demo_tick"], 42);
            assert_eq!(events[1]["demo_tick"], 42);
            assert_eq!(events[0]["source_ordinal"], 1);
            assert_eq!(events[1]["source_ordinal"], 2);
            assert_eq!(events[0]["coordinate"]["packet_index"], 2);
            assert_eq!(events[1]["coordinate"]["packet_index"], 3);
            assert_eq!(events[0]["coordinate"]["message_index"], 1);
            assert_eq!(
                records.last().unwrap()["inventory"]["network_messages"]["GameEvent"],
                2
            );
        }
        #[test]
        fn complete_parser_continues_after_malformed_known_event() {
            let d = descriptor(7, "custom", &[("number", Long)]);
            let bytes = wire(
                &[d],
                &[(42, 7, vec![V::Byte(1)]), (43, 7, vec![V::Long(2)])],
                true,
            );
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.jsonl");
            let state = Rc::new(RefCell::new(people()));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "test", false).unwrap();
            audit
                .enable_complete(
                    Box::new(create(&path).unwrap()),
                    &"a".repeat(64),
                    "test",
                    "synthetic_map",
                )
                .unwrap();
            parse(
                BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian)),
                &mut handler,
                &state,
                &mut audit,
                None,
                false,
            )
            .unwrap();
            audit.finish(true).unwrap();
            let records: Vec<Value> = std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let events: Vec<_> = records.iter().filter(|v| v["record"] == "event").collect();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0]["resolution"], "malformed_payload");
            assert_eq!(events[1]["decoded"][0]["recorded"]["value"], 2);
        }
        #[test]
        fn complete_unknown_user_message_has_recoverable_source_bits() {
            let mut bytes = Vec::new();
            let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
            out.write_int(2u8, 8).unwrap();
            out.write(&42u32).unwrap();
            out.write_bytes(&[0; 84]).unwrap();
            out.reserve_byte_length::<bitbuffer::BitError, _>(32, |out| {
                out.write_int(23u8, 6)?;
                out.write_int(251u8, 8)?;
                out.write_int(5u16, 11)?;
                out.write_int(0b10101u8, 5)?;
                Ok(())
            })
            .unwrap();
            out.write_int(7u8, 8).unwrap();
            out.write_int(0u32, 24).unwrap();
            drop(out);
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.jsonl");
            let state = Rc::new(RefCell::new(people()));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "test", false).unwrap();
            audit
                .enable_complete(
                    Box::new(create(&path).unwrap()),
                    &"a".repeat(64),
                    "test",
                    "synthetic_map",
                )
                .unwrap();
            parse(
                BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian)),
                &mut handler,
                &state,
                &mut audit,
                None,
                false,
            )
            .unwrap();
            audit.finish(true).unwrap();
            let records: Vec<Value> = std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let row = records
                .iter()
                .find(|r| r["record"] == "source_message")
                .unwrap();
            assert_eq!(row["metadata"]["type_id"], 251);
            assert_eq!(row["metadata"]["parser_unknown"], true);
            let start = row["message_start_bit"].as_u64().unwrap() as usize;
            let end = row["message_end_bit"].as_u64().unwrap() as usize;
            assert_eq!(end - start, 30);
            let mut stream = BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian));
            stream.set_pos(start).unwrap();
            assert_eq!(stream.read_int::<u8>(6).unwrap(), 23);
            assert_eq!(stream.read_int::<u8>(8).unwrap(), 251);
            assert_eq!(stream.read_int::<u16>(11).unwrap(), 5);
            assert_eq!(stream.read_int::<u8>(5).unwrap(), 0b10101);
        }
        fn run(bytes: &[u8], s: State, collect: bool) -> (Vec<Value>, Value, State) {
            let state = Rc::new(RefCell::new(s));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            let mut audit =
                Audit::new(Vec::new(), &"a".repeat(64), "synthetic-revision", collect).unwrap();
            parse(
                BitReadStream::new(BitReadBuffer::new(bytes, LittleEndian)),
                &mut handler,
                &state,
                &mut audit,
                None,
                false,
            )
            .unwrap();
            let packet = audit
                .packet(&"a".repeat(64), "synthetic-revision", 42)
                .unwrap();
            let lines = String::from_utf8(audit.finish(true).unwrap())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            drop(handler);
            (
                lines,
                packet,
                Rc::try_unwrap(state).ok().unwrap().into_inner(),
            )
        }
        fn rows(lines: &[Value]) -> Vec<&Value> {
            lines.iter().filter(|l| l["record"] == "event").collect()
        }
        #[test]
        fn custom_native_names_and_unfamiliar_fields_survive_wire_inventory() {
            let custom = descriptor(
                31,
                "custom_unfamiliar_native",
                &[
                    ("mystery_agent", Long),
                    ("address", Text),
                    ("future_flag", Boolean),
                ],
            );
            let unused = descriptor(
                9,
                "advertised_never_observed",
                &[("unexpected_person", Short)],
            );
            let bytes = wire(
                &[custom, unused],
                &[(
                    100,
                    31,
                    vec![
                        V::Long(117),
                        V::String("203.0.113.5 PRIVATE CHAT".into()),
                        V::Boolean(true),
                    ],
                )],
                true,
            );
            let (lines, packet, _) = run(&bytes, people(), true);
            let event = rows(&lines)[0];
            assert_eq!(event["native_name"], "custom_unfamiliar_native");
            assert_eq!(event["reason"], "association_mapping_unreviewed");
            assert_eq!(event["numeric_fields"][0]["key"], "mystery_agent");
            assert_eq!(event["numeric_fields"][0]["value"], 117);
            assert_eq!(event["generic_reason"], "descriptor_not_registered");
            assert!(event["roles"].as_array().unwrap().is_empty());
            assert!(packet["events"].as_array().unwrap().is_empty());
            assert_eq!(packet["census"].as_array().unwrap().len(), 2);
            assert!(
                !serde_json::to_string(&lines)
                    .unwrap()
                    .contains("PRIVATE CHAT")
            );
            assert!(
                !serde_json::to_string(&lines)
                    .unwrap()
                    .contains("203.0.113.5")
            );
            let summary = lines.last().unwrap();
            assert_eq!(summary["observed_events"], 1);
            let counts = summary["counts"].as_object().unwrap();
            assert_eq!(
                counts
                    .values()
                    .map(|c| c["definition_occurrences"].as_u64().unwrap())
                    .sum::<u64>(),
                2
            );
            assert_eq!(
                counts
                    .values()
                    .filter(|c| c["observed_events"] == 0)
                    .count(),
                1
            );
        }
        #[test]
        fn new_complete_roles_emit_no_schema1_or_raw_payload() {
            let bytes = wire(
                &[
                    healing(),
                    descriptor(
                        1,
                        "player_spawn",
                        &[("userid", Short), ("team", Short), ("class", Short)],
                    ),
                ],
                &[
                    (100, 0, vec![V::Short(10), V::Short(20), V::Short(50)]),
                    (101, 1, vec![V::Short(10), V::Short(2), V::Short(5)]),
                ],
                true,
            );
            let (lines, packet, s) = run(&bytes, people(), true);
            let events = packet["events"].as_array().unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["source_ordinal"], 1);
            assert_eq!(events[0]["participants_complete"], true);
            assert_eq!(
                events[0]["participants"][0],
                json!({"role":"patient","steam_id":"76561197960265739","identity_status":"corroborated"})
            );
            assert_eq!(events[0]["participants"][1]["role"], "healer");
            assert_eq!(
                rows(&lines)[1]["generic_reason"],
                "existing_schema1_kind_excluded"
            );
            assert!(s.events.is_empty(), "audit does not add schema1 output");
            let text = serde_json::to_string(events).unwrap();
            for banned in [
                "handle",
                "userid",
                "native_id",
                "amount",
                "health",
                "PRIVATE-NAME",
                "numeric_fields",
                "safe_primitives",
            ] {
                assert!(!text.contains(banned), "unexpected public field");
            }
        }
        #[test]
        fn reordered_fields_map_by_exact_key_type_and_fingerprint_is_id_independent() {
            let d = descriptor(
                37,
                "player_healed",
                &[("amount", Short), ("healer", Short), ("patient", Short)],
            );
            assert_eq!(d.shape_fingerprint(), healing().shape_fingerprint());
            assert_eq!(
                d.shape_fingerprint(),
                "8a9860824e172a5072113e776d90446713ed8a885b887a797a344e54648511c2"
            );
            assert_ne!(d.fingerprint(), healing().fingerprint());
            let bytes = wire(
                &[d],
                &[(100, 37, vec![V::Short(12), V::Short(20), V::Short(10)])],
                true,
            );
            let (_, packet, _) = run(&bytes, people(), true);
            assert_eq!(
                packet["events"][0]["participants"][0]["steam_id"],
                "76561197960265739"
            );
            assert_eq!(
                packet["events"][0]["participants"][1]["steam_id"],
                "76561197960265749"
            );
        }
        #[test]
        fn extra_duplicate_and_wrong_type_fields_never_attest_completeness() {
            for (d, values) in [
                (
                    descriptor(
                        0,
                        "player_healed",
                        &[
                            ("patient", Short),
                            ("healer", Short),
                            ("amount", Short),
                            ("unknown_actor", Long),
                        ],
                    ),
                    vec![V::Short(10), V::Short(20), V::Short(5), V::Long(30)],
                ),
                (
                    descriptor(
                        0,
                        "player_healed",
                        &[("patient", Short), ("patient", Short), ("amount", Short)],
                    ),
                    vec![V::Short(10), V::Short(20), V::Short(5)],
                ),
                (
                    descriptor(
                        0,
                        "player_healed",
                        &[("patient", Byte), ("healer", Short), ("amount", Short)],
                    ),
                    vec![V::Byte(10), V::Short(20), V::Short(5)],
                ),
            ] {
                let (lines, packet, _) =
                    run(&wire(&[d], &[(100, 0, values)], true), people(), true);
                assert!(packet["events"].as_array().unwrap().is_empty());
                assert_eq!(
                    rows(&lines)[0]["generic_reason"],
                    "descriptor_shape_not_registered"
                );
                assert_eq!(packet["census"][0]["unresolved_count"], 1);
            }
        }
        #[test]
        fn all_registered_roles_require_unique_current_userinfo_evidence() {
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            let mut state = people();
            assert!(state.people.values().all(|p| !p.verified));
            assert!(generic_candidate(&d, &raw, &state, 1, 100).is_ok());
            update_generic(&mut state, 3, 20, 71);
            assert_eq!(
                generic_candidate(&d, &raw, &state, 1, 100).unwrap_err(),
                "duplicate_userid"
            );
            let diconnect = descriptor(1, "player_disconnect", &[("userid", Short)]);
            let bytes = wire(
                &[d, diconnect],
                &[
                    (100, 0, raw.values.clone()),
                    (101, 1, vec![V::Short(20)]),
                    (102, 0, raw.values),
                ],
                true,
            );
            let (lines, packet, _) = run(&bytes, people(), true);
            assert_eq!(packet["events"].as_array().unwrap().len(), 1);
            assert_eq!(rows(&lines)[2]["generic_reason"], "participant_unresolved");
            assert!(
                rows(&lines)[1]["roles"][0]["steam_id"].is_string(),
                "departure resolves before invalidation"
            );
        }
        #[test]
        fn entity_roles_never_fall_back_to_matching_userid_and_world_is_explicit() {
            let d = descriptor(
                0,
                "teamplay_capture_blocked",
                &[("blocker", Byte), ("victim", Byte)],
            );
            let good = event_values(&d, vec![V::Byte(1), V::Byte(2)]);
            let state = people();
            assert_eq!(
                roles(&d, &good, &state).0[0]["steam_id"],
                "76561197960265739"
            );
            let bad = event_values(&d, vec![V::Byte(10), V::Byte(20)]);
            assert_eq!(
                roles(&d, &bad, &state).0[0]["identity_status"],
                "unresolved"
            );
            let hurt = descriptor(1, "player_hurt", &[("attacker", Short), ("userid", Short)]);
            let world = event_values(&hurt, vec![V::Short(0), V::Short(20)]);
            let mapped = roles(&hurt, &world, &state);
            assert_eq!(mapped.0[0]["identity_status"], "world");
            assert_eq!(mapped.0[0]["reason"], "typed_world_zero");
            let server = descriptor(2, "server_shutdown", &[("reason", Text)]);
            assert_eq!(
                roles(
                    &server,
                    &event_values(&server, vec![V::String("private".into())]),
                    &state
                )
                .1,
                "server_context"
            );
        }

        #[test]
        fn typed_capture_wrong_descriptor_type_fails_before_raw_witness() {
            let d = descriptor(0, "teamplay_point_captured", &[("cappers", Byte)]);
            let mut parser = ParserState::new(24, |_| true, true);
            parser.event_definitions.push(d.definition());
            let mut bytes = Vec::new();
            let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
            out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                out.write_int(0u16, 9)?;
                out.write_int(1u8, 8)?;
                Ok(())
            })
            .unwrap();
            let mut data = BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian));
            assert!(Message::from_type(MessageType::GameEvent, &mut data, &parser).is_err());
        }
        #[test]
        fn capture_wire_witness_rejects_trailing_payload_bits() {
            let d = descriptor(0, "teamplay_point_captured", &[("cappers", Text)]);
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "test", false).unwrap();
            audit.register(vec![d]).unwrap();
            let mut bytes = Vec::new();
            let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
            out.reserve_length::<bitbuffer::BitError, _>(11, |out| {
                out.write_int(0u16, 9)?;
                out.write_string("\u{1}", None)?;
                out.write_int(7u8, 8)?; // extra byte after the complete string
                Ok(())
            })
            .unwrap();
            let mut data = BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian));
            let (row, _, _) = audit.observe(&mut data, 100, &people()).unwrap();
            assert_eq!(row["reason"], "capture_wire_malformed");
            assert_eq!(
                audit.capture_witnesses[&1]["reason"],
                "capture_wire_malformed"
            );
        }
        #[test]
        fn production_capture_requires_valid_unsaturated_lifecycle() {
            let d = descriptor(0, "teamplay_point_captured", &[("cappers", Text)]).definition();
            let mut state = people();
            state.outfit_ids = state.generic.take().unwrap();
            state.outfit_ids.begin_tick(100);
            let check = |state: &State, value: &str| {
                state.capture_participants(&value.into(), Some(&d), 100)
            };
            let complete = check(&state, "\u{1}\u{2}");
            assert_eq!(complete["status"], "complete");
            assert_eq!(complete["participants"].as_array().unwrap().len(), 2);
            for value in ["", "\u{1}\u{1}", "\u{2}\u{1}", "A"] {
                assert_eq!(check(&state, value)["status"], "unknown");
            }
            assert_eq!(
                check(&state, "\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}\u{7}\u{8}")["reason"],
                "capture_list_saturated"
            );
            assert_eq!(
                state.capture_participants(&"\u{1}".into(), None, 100)["status"],
                "unknown"
            );
            let duplicate = descriptor(
                0,
                "teamplay_point_captured",
                &[("cappers", Text), ("cappers", Text)],
            )
            .definition();
            assert_eq!(
                state.capture_participants(&"\u{1}".into(), Some(&duplicate), 100)["status"],
                "unknown"
            );
            state.outfit_ids.disconnect(10);
            assert_eq!(
                check(&state, "\u{1}")["reason"],
                "capture_participant_unresolved"
            );
            state.outfit_ids.update(0, &userinfo(0, 40, 41));
            assert_eq!(check(&state, "\u{1}")["status"], "complete");
            state.outfit_ids.update(3, &userinfo(3, 40, 42));
            assert_eq!(check(&state, "\u{1}")["status"], "unknown");
        }
        #[test]
        fn capture_roles_stay_private_across_missing_saturation_and_roster_changes() {
            let d = descriptor(0, "teamplay_point_captured", &[("cappers", Text)]);
            let input = |s: &str| event_values(&d, vec![V::String(s.into())]);
            let mut state = people();
            assert_eq!(
                roles(&d, &input("\u{1}"), &state).2,
                "capture_participant_unresolved"
            );
            state.generic.as_mut().unwrap().begin_tick(100);
            let (mapped, class, reason) = roles(&d, &input("\u{1}\u{2}"), &state);
            assert_eq!(
                (class, reason),
                (
                    "unclassified",
                    "capture_participants_private_completeness_unverified"
                )
            );
            assert_eq!(mapped.len(), 2);
            assert!(
                mapped
                    .iter()
                    .all(|p| p["identity_status"] == "corroborated")
            );
            for s in ["", "\u{1}\u{1}", "\u{2}\u{1}", "\u{0}", "A"] {
                assert_eq!(roles(&d, &input(s), &state).2, "capture_list_invalid");
            }
            assert_eq!(
                roles(
                    &d,
                    &input("\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}\u{7}\u{8}"),
                    &state
                )
                .2,
                "capture_list_saturated"
            );
            let missing = descriptor(0, "teamplay_point_captured", &[("cappers", Byte)]);
            assert_eq!(
                roles(&missing, &event_values(&missing, vec![V::Byte(1)]), &state).2,
                "capture_list_missing_or_invalid"
            );
            let duplicate = descriptor(
                0,
                "teamplay_point_captured",
                &[("cappers", Text), ("cappers", Text)],
            );
            let ambiguous = event_values(
                &duplicate,
                vec![V::String("\u{1}".into()), V::String("\u{2}".into())],
            );
            assert_eq!(
                roles(&duplicate, &ambiguous, &state).2,
                "capture_list_missing_or_invalid"
            );
            let malformed = event_values(&d, vec![V::String(MaybeUtf8String::Invalid(vec![255]))]);
            assert_eq!(
                roles(&d, &malformed, &state).2,
                "capture_list_missing_or_invalid"
            );
            assert_eq!(
                roles(&d, &input("\u{4}"), &state).2,
                "capture_participant_unresolved"
            );
            update_generic(&mut state, 3, 50, 51);
            assert_eq!(
                roles(&d, &input("\u{4}"), &state).0[0]["identity_status"],
                "corroborated"
            );
            state.generic.as_mut().unwrap().disconnect(10);
            assert_eq!(
                roles(&d, &input("\u{1}"), &state).2,
                "capture_participant_unresolved"
            );
            update_generic(&mut state, 0, 40, 41);
            assert_eq!(
                roles(&d, &input("\u{1}"), &state).0[0]["steam_id"],
                "76561197960265769"
            );
            update_generic(&mut state, 3, 40, 42);
            assert_eq!(
                roles(&d, &input("\u{1}"), &state).2,
                "capture_participant_unresolved"
            );
        }
        #[test]
        fn unsafe_values_and_unreviewed_owner_semantics_are_private_only() {
            let d = descriptor(
                0,
                "player_teleported",
                &[("userid", Short), ("builderid", Short), ("dist", Float)],
            );
            for dist in [f32::NAN, f32::INFINITY, -1.0, 1_000_001.0] {
                let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Float(dist)]);
                assert_eq!(
                    generic_candidate(&d, &raw, &people(), 1, 100).unwrap_err(),
                    "unsafe_native_primitive"
                );
            }
            assert!(
                registration("player_upgradedobject").is_none(),
                "third-party builder/owner needs independent semantics"
            );
        }
        #[test]
        fn truncated_message_preserves_only_prior_complete_events() {
            let d = healing();
            let mut bytes = wire(
                &[d],
                &[
                    (100, 0, vec![V::Short(10), V::Short(20), V::Short(5)]),
                    (101, 0, vec![V::Short(10), V::Short(20), V::Short(6)]),
                ],
                false,
            );
            bytes.pop();
            let state = Rc::new(RefCell::new(people()));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "synthetic", true).unwrap();
            let boundary = parse(
                BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian)),
                &mut handler,
                &state,
                &mut audit,
                None,
                true,
            )
            .unwrap();
            assert_eq!(boundary, Some(100));
            assert_eq!(audit.ordinal, 1);
            assert_eq!(audit.generic_events.len(), 1);
            let lines = String::from_utf8(audit.finish(false).unwrap()).unwrap();
            assert!(lines.contains("\"complete\":false"));
        }
        #[test]
        fn complete_truncated_stream_records_only_certain_prefix() {
            let mut bytes = wire(
                &[healing()],
                &[
                    (100, 0, vec![V::Short(10), V::Short(20), V::Short(5)]),
                    (101, 0, vec![V::Short(10), V::Short(20), V::Short(6)]),
                ],
                false,
            );
            bytes.pop();
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.jsonl");
            let state = Rc::new(RefCell::new(people()));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "test", false).unwrap();
            audit
                .enable_complete(
                    Box::new(create(&path).unwrap()),
                    &"a".repeat(64),
                    "test",
                    "synthetic_map",
                )
                .unwrap();
            let boundary = parse(
                BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian)),
                &mut handler,
                &state,
                &mut audit,
                None,
                true,
            )
            .unwrap();
            audit.set_complete_finality(boundary);
            audit.finish(boundary.is_none()).unwrap();
            let records: Vec<Value> = std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let events: Vec<_> = records.iter().filter(|r| r["record"] == "event").collect();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["demo_tick"], 100);
            assert_eq!(records.last().unwrap()["complete"], false);
            assert_eq!(records.last().unwrap()["last_certain_tick"], 100);
        }
        #[test]
        fn incomplete_streams_and_descriptor_resource_excess_fail_without_complete_receipt() {
            let bytes = wire(&[healing()], &[], false);
            let state = Rc::new(RefCell::new(people()));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "synthetic", false).unwrap();
            assert!(
                parse(
                    BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian)),
                    &mut handler,
                    &state,
                    &mut audit,
                    None,
                    false
                )
                .is_err()
            );
            assert!(
                !String::from_utf8(audit.out.inner.clone())
                    .unwrap()
                    .contains("\"complete\":true")
            );
            let huge = descriptor(0, &"x".repeat(MAX_NAME + 1), &[]);
            assert!(audit.register(vec![huge]).is_err());
            let huge = descriptor(0, "synthetic", &vec![("field", Short); MAX_FIELDS + 1]);
            assert!(audit.register(vec![huge]).is_err());
            assert!(audit.register(vec![healing(), healing()]).is_err());
        }
        #[test]
        fn audit_byte_and_record_budgets_fail_before_writing_partial_records() {
            let mut writer = Limited {
                inner: Vec::new(),
                bytes: 0,
                records: 0,
                byte_limit: 64,
                record_limit: 2,
            };
            line(&mut writer, &json!({"record":"header"})).unwrap();
            let before = writer.inner.clone();
            assert!(
                line(
                    &mut writer,
                    &json!({"record":"event","value":"x".repeat(64)})
                )
                .is_err()
            );
            assert_eq!(writer.inner, before);
            line(&mut writer, &json!({"record":"event"})).unwrap();
            let before = writer.inner.clone();
            assert!(line(&mut writer, &json!({"record":"summary"})).is_err());
            assert_eq!(writer.inner, before);
            assert_eq!(writer.records, 2);
        }
        #[test]
        fn tick_regression_cannot_reuse_future_participants() {
            let bytes = wire(
                &[healing()],
                &[
                    (100, 0, vec![V::Short(10), V::Short(20), V::Short(5)]),
                    (99, 0, vec![V::Short(10), V::Short(20), V::Short(5)]),
                ],
                true,
            );
            let (lines, packet, state) = run(&bytes, people(), true);
            assert_eq!(packet["events"].as_array().unwrap().len(), 1);
            assert_eq!(rows(&lines)[1]["generic_reason"], "participant_unresolved");
            assert!(state.people.is_empty());
        }
        #[test]
        fn userinfo_reassignment_and_conflicting_voice_invalidate_corroboration() {
            use tf_demo_parser::demo::{
                data::userinfo::PlayerInfo,
                message::{VoiceDataMessage, VoiceInitMessage},
            };
            let state = Rc::new(RefCell::new(people()));
            let mut analyzer = Analyzer(state.clone());
            let parser = ParserState::new(24, |_| true, false);
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            let before = generic_candidate(&d, &raw, &state.borrow(), 1, 100).unwrap();
            assert!(state.borrow().people.values().all(|p| !p.verified));
            let info = UserInfo {
                entity_id: 1u32.into(),
                player_info: PlayerInfo {
                    user_id: 20u16.into(),
                    name: "synthetic replacement".into(),
                    steam_id: "[U:1:999]".into(),
                    ..Default::default()
                },
            };
            analyzer.handle_string_entry(
                "userinfo",
                1,
                &info.encode_to_string_table().unwrap(),
                &parser,
            );
            let replaced = generic_candidate(&d, &raw, &state.borrow(), 2, 101).unwrap();
            assert_eq!(replaced["participants"][1]["steam_id"], "76561197960266727");
            assert!(!state.borrow().people.get(&1).unwrap().verified);
            analyzer.handle_message(
                &Message::VoiceInit(VoiceInitMessage {
                    codec: "steam".into(),
                    quality: 0,
                    sampling_rate: 11025,
                }),
                101.into(),
                &parser,
            );
            let mut voice = |steam: u64| {
                let mut bytes = steam.to_le_bytes().to_vec();
                let mut crc = 0xffff_ffffu32;
                for byte in &bytes {
                    crc ^= u32::from(*byte);
                    for _ in 0..8 {
                        crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
                    }
                }
                bytes.extend_from_slice(&(!crc).to_le_bytes());
                let bits = bytes.len() * 8;
                analyzer.handle_message(
                    &Message::VoiceData(VoiceDataMessage {
                        client: 1,
                        proximity: 0,
                        length: bits as u16,
                        data: BitReadStream::new(BitReadBuffer::new_owned(bytes, LittleEndian)),
                    }),
                    102.into(),
                    &parser,
                );
            };
            voice(76561197960265728 + 999);
            let after = generic_candidate(&d, &raw, &state.borrow(), 3, 102).unwrap();
            assert_ne!(
                before["participants"][1]["steam_id"],
                after["participants"][1]["steam_id"]
            );
            voice(76561197960265749);
            assert_eq!(
                generic_candidate(&d, &raw, &state.borrow(), 4, 103).unwrap_err(),
                "voice_account_conflict"
            );
            voice(76561197960265728 + 999);
            assert!(
                state.borrow().people.get(&1).unwrap().verified,
                "schema1 may corroborate a later matching wrapper"
            );
            assert_eq!(
                generic_candidate(&d, &raw, &state.borrow(), 5, 104).unwrap_err(),
                "voice_account_conflict",
                "matching later voice must not erase contradictory epoch evidence"
            );
            assert_eq!(
                before["participants"][1]["steam_id"], "76561197960265749",
                "later evidence must not rewrite prior event"
            );
        }
        #[test]
        fn definition_repeats_and_generic_omissions_have_distinct_counts() {
            let d = healing();
            let mut audit = Audit::new(Vec::new(), &"a".repeat(64), "synthetic", false).unwrap();
            audit.register(vec![d.clone()]).unwrap();
            audit.register(vec![d.clone()]).unwrap();
            let bytes = wire(
                &[d],
                &[(100, 0, vec![V::Short(10), V::Short(20), V::Short(5)])],
                true,
            );
            let state = Rc::new(RefCell::new(people()));
            let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
            parse(
                BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian)),
                &mut handler,
                &state,
                &mut audit,
                None,
                false,
            )
            .unwrap();
            let packet = audit.packet(&"a".repeat(64), "synthetic", 1).unwrap();
            assert_eq!(packet["census"][0]["observed_count"], 1);
            assert_eq!(packet["census"][0]["unresolved_count"], 0);
            assert!(packet["events"].as_array().unwrap().is_empty());
            let lines: Vec<Value> = String::from_utf8(audit.finish(true).unwrap())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let counts = lines.last().unwrap()["counts"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap();
            assert_eq!(counts["definition_occurrences"], 3);
            assert_eq!(counts["observed_events"], 1);
            assert_eq!(counts["generic_eligible_not_requested"], 1);
            assert_eq!(counts["generic_emitted"], 0);
        }
        #[test]
        fn never_speaks_actors_emit_from_authoritative_userinfo_only() {
            let state = people();
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            assert!(state.people.values().all(|p| !p.verified));
            let event = generic_candidate(&d, &raw, &state, 1, 100).unwrap();
            assert_eq!(event["participants"][0]["identity_status"], "corroborated");
            assert!(
                state.person(10)["steam_id"].is_null(),
                "legacy schema1 still withholds a never-speaks identity"
            );
            let (_, packet, _) = run(
                &wire(&[d.clone()], &[(100, 0, raw.values)], true),
                state,
                true,
            );
            assert_eq!(packet["events"].as_array().unwrap().len(), 1);
            let fresh = people();
            let private = roles(
                &d,
                &event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]),
                &fresh,
            )
            .0;
            assert_eq!(private[0]["identity_basis"], IDENTITY_BASIS);
            assert!(private[0]["identity_epoch"].as_u64().is_some());
            assert_eq!(private[0]["userinfo_tick"], 0);
            assert!(
                !serde_json::to_string(&event)
                    .unwrap()
                    .contains("identity_basis"),
                "evidence stays private"
            );
        }
        #[test]
        fn missing_evidence_differs_from_conflict_and_voice_alone_cannot_create_evidence() {
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            let mut state = people();
            state.generic = Some(Identities::default());
            state.generic.as_mut().unwrap().voice(0, 76561197960265739);
            assert_eq!(
                generic_candidate(&d, &raw, &state, 1, 100).unwrap_err(),
                "participant_unresolved"
            );
            update_generic(&mut state, 0, 10, 11);
            update_generic(&mut state, 1, 20, 21);
            let before = generic_candidate(&d, &raw, &state, 1, 100).unwrap();
            state.generic.as_mut().unwrap().voice(1, 76561197960265749);
            assert_eq!(
                before,
                generic_candidate(&d, &raw, &state, 1, 100).unwrap(),
                "future matching voice is unnecessary"
            );
            state.generic.as_mut().unwrap().voice(1, 76561197960265799);
            assert_eq!(
                generic_candidate(&d, &raw, &state, 2, 101).unwrap_err(),
                "voice_account_conflict"
            );
            update_generic(&mut state, 1, 20, 21);
            assert_eq!(
                generic_candidate(&d, &raw, &state, 3, 102).unwrap_err(),
                "voice_account_conflict",
                "same tuple update cannot erase a contradiction"
            );
        }
        #[test]
        fn duplicate_userid_account_and_entity_mappings_invalidate_both_epochs() {
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            for (user, account, reason) in
                [(20, 99, "duplicate_userid"), (99, 21, "duplicate_account")]
            {
                let mut state = people();
                update_generic(&mut state, 3, user, account);
                assert_eq!(
                    generic_candidate(&d, &raw, &state, 1, 100).unwrap_err(),
                    reason
                );
                state.generic.as_mut().unwrap().disconnect(user);
                if user != 20 {
                    assert_eq!(
                        generic_candidate(&d, &raw, &state, 2, 101).unwrap_err(),
                        reason,
                        "removing other mapping must not revive a tainted epoch"
                    );
                }
                update_generic(&mut state, 1, 20, 21);
                assert!(generic_candidate(&d, &raw, &state, 3, 102).is_ok());
            }
            let mut state = people();
            let entry = userinfo(1, 20, 21);
            state.generic.as_mut().unwrap().update(3, &entry);
            assert_eq!(
                generic_candidate(&d, &raw, &state, 1, 100).unwrap_err(),
                "duplicate_entity_mapping"
            );
        }
        #[test]
        fn disconnect_and_reuse_require_new_observation_without_voice() {
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            let mut state = people();
            let before = generic_candidate(&d, &raw, &state, 1, 100).unwrap();
            let old_epoch = state
                .generic
                .as_ref()
                .unwrap()
                .resolve(20, 100)
                .unwrap()
                .epoch;
            let departure = descriptor(1, "player_disconnect", &[("userid", Short)]);
            disconnect(
                &departure,
                &event_values(&departure, vec![V::Short(20)]),
                &mut state,
            );
            assert_eq!(
                generic_candidate(&d, &raw, &state, 2, 101).unwrap_err(),
                "participant_unresolved"
            );
            state.generic.as_mut().unwrap().begin_tick(102);
            update_generic(&mut state, 1, 20, 999);
            assert_eq!(
                generic_candidate(&d, &raw, &state, 2, 101).unwrap_err(),
                "identity_outside_observation_scope"
            );
            let after = generic_candidate(&d, &raw, &state, 3, 102).unwrap();
            assert_ne!(
                before["participants"][1]["steam_id"],
                after["participants"][1]["steam_id"]
            );
            assert!(
                state
                    .generic
                    .as_ref()
                    .unwrap()
                    .resolve(20, 102)
                    .unwrap()
                    .epoch
                    > old_epoch
            );
        }
        #[test]
        fn malformed_userinfo_replacements_invalidate_prior_generic_accounts() {
            use tf_demo_parser::demo::packet::stringtable::ExtraData;
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            for case in 1..4 {
                let mut state = people();
                let mut entry = userinfo(1, 20, 21);
                match case {
                    1 => entry.text = Some("bad-slot".into()),
                    2 => {
                        entry.extra_data = Some(ExtraData::new(BitReadStream::new(
                            BitReadBuffer::new_owned(vec![0; 8], LittleEndian),
                        )))
                    }
                    _ => {
                        let mut data = entry.extra_data.as_ref().unwrap().data.clone();
                        let mut bytes = data.read_bytes(data.bits_left() / 8).unwrap().to_vec();
                        bytes[32..36].copy_from_slice(&65556u32.to_le_bytes()); // would narrow to userid20
                        entry.extra_data = Some(ExtraData::new(BitReadStream::new(
                            BitReadBuffer::new_owned(bytes, LittleEndian),
                        )));
                    }
                }
                let shared = Rc::new(RefCell::new(state));
                let mut analyzer = Analyzer(shared.clone());
                analyzer.handle_string_entry(
                    "userinfo",
                    1,
                    &entry,
                    &ParserState::new(24, |_| true, false),
                );
                assert_eq!(
                    generic_candidate(&d, &raw, &shared.borrow(), 2, 101).unwrap_err(),
                    "participant_unresolved"
                );
                drop(analyzer);
                state = Rc::try_unwrap(shared).ok().unwrap().into_inner();
                // A later complete authoritative observation can establish a new epoch.
                update_generic(&mut state, 1, 20, 21);
                assert!(generic_candidate(&d, &raw, &state, 3, 102).is_ok());
            }
        }
        #[test]
        fn bots_replays_observers_and_noncanonical_accounts_are_not_generic_actors() {
            use tf_demo_parser::demo::data::userinfo::PlayerInfo;
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            for (fake, tv, replay, account) in [
                (1, 0, 0, "[U:1:21]"),
                (0, 1, 0, "[U:1:21]"),
                (0, 0, 1, "[U:1:21]"),
                (0, 0, 0, "[U:1:00021]"),
                (0, 0, 0, "[U:1:0]"),
                (0, 0, 0, "BOT"),
            ] {
                let mut state = people();
                let entry = UserInfo {
                    entity_id: 1u32.into(),
                    player_info: PlayerInfo {
                        user_id: 20u16.into(),
                        steam_id: account.into(),
                        is_fake_player: fake,
                        is_hl_tv: tv,
                        is_replay: replay,
                        ..Default::default()
                    },
                }
                .encode_to_string_table()
                .unwrap();
                state.generic.as_mut().unwrap().update(1, &entry);
                assert!(matches!(
                    generic_candidate(&d, &raw, &state, 1, 100).unwrap_err(),
                    "bot_or_observer_account" | "canonical_account_unavailable"
                ));
            }
        }
        #[test]
        fn ineligible_parsed_slots_still_invalidate_duplicate_human_mappings() {
            use tf_demo_parser::demo::data::userinfo::PlayerInfo;
            let d = healing();
            let raw = event_values(&d, vec![V::Short(10), V::Short(20), V::Short(5)]);
            for (user, account, reason) in [
                (20, "BOT", "duplicate_userid"),
                (99, "[U:1:21]", "duplicate_account"),
            ] {
                let mut state = people();
                let entry = UserInfo {
                    entity_id: 3u32.into(),
                    player_info: PlayerInfo {
                        user_id: (user as u16).into(),
                        steam_id: account.into(),
                        is_fake_player: 1,
                        ..Default::default()
                    },
                }
                .encode_to_string_table()
                .unwrap();
                state.generic.as_mut().unwrap().update(3, &entry);
                assert_eq!(
                    generic_candidate(&d, &raw, &state, 1, 100).unwrap_err(),
                    reason
                );
            }
        }
        #[test]
        fn registry_covers_every_expected_native_type_and_is_deterministic() {
            for name in [
                "player_healed",
                "player_hurt",
                "player_builtobject",
                "player_carryobject",
                "player_dropobject",
                "player_teleported",
                "player_stunned",
            ] {
                let mapping = registration(name).unwrap();
                let d = descriptor(0, name, mapping.fields);
                // Pinned generated writer independently knows exact native key
                // hashes/types. Nonzero values expose wrong key spellings.
                let values = mapping
                    .fields
                    .iter()
                    .map(|(_, kind)| match kind {
                        Short => V::Short(10),
                        Byte => V::Byte(1),
                        Boolean => V::Boolean(true),
                        Float => V::Float(10.0),
                        _ => unreachable!(),
                    })
                    .collect::<Vec<_>>();
                let raw = event_values(&d, values);
                let mut bytes = Vec::new();
                {
                    let mut out = BitWriteStream::new(&mut bytes, LittleEndian);
                    for value in &raw.values {
                        out.write(value).unwrap();
                    }
                }
                let event = GameEvent::read(
                    &mut BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian)),
                    &d.definition(),
                )
                .unwrap();
                let mut encoded = Vec::new();
                {
                    let mut out = BitWriteStream::new(&mut encoded, LittleEndian);
                    event.write(&mut out, &d.definition()).unwrap();
                }
                assert_eq!(
                    bytes, encoded,
                    "pinned generated schema disagrees with registry"
                );
                let safe_values = mapping
                    .fields
                    .iter()
                    .map(|(key, kind)| match (*key, *kind) {
                        ("object", Short) => V::Short(2),
                        ("index", Short) => V::Short(100),
                        ("healer" | "victim" | "builderid", Short) => V::Short(20),
                        (_, Short) => V::Short(10),
                        (_, Byte) => V::Byte(1),
                        (_, Boolean) => V::Boolean(true),
                        (_, Float) => V::Float(10.0),
                        _ => unreachable!(),
                    })
                    .collect();
                let event =
                    generic_candidate(&d, &event_values(&d, safe_values), &people(), 1, 100)
                        .expect("complete registry mapping must emit");
                assert_eq!(
                    event["participants"].as_array().unwrap().len(),
                    mapping.roles.len()
                );
            }
            let bytes = wire(
                &[healing()],
                &[(100, 0, vec![V::Short(10), V::Short(20), V::Short(5)])],
                true,
            );
            let (_, first, _) = run(&bytes, people(), true);
            let (_, second, _) = run(&bytes, people(), true);
            assert_eq!(
                serde_json::to_vec(&first).unwrap(),
                serde_json::to_vec(&second).unwrap()
            );
        }
    }
}
fn main() -> Result<()> {
    let args = Args::parse();
    if args.include_condition_rises
        && (args.parser_revision.len() != 64
            || !args
                .parser_revision
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        bail!("condition mode requires an immutable binary SHA-256 revision")
    }
    if args.output.is_none()
        && args.private_native_audit.is_none()
        && args.private_complete_events.is_none()
    {
        bail!("an output path is required")
    }
    if args
        .player_events_generation
        .is_some_and(|n| n == 0 || n > 9_007_199_254_740_991)
    {
        bail!("player-event generation must be positive and JS-safe")
    }
    if args.private_complete_events.is_some()
        && (args.parser_revision.len() != 64
            || !args
                .parser_revision
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        bail!("complete native events require an immutable binary SHA-256 revision")
    }
    if args.private_complete_events.is_some() {
        let executable = std::env::current_exe().context("resolve event extractor executable")?;
        let actual = format!("{:x}", Sha256::digest(fs::read(executable)?));
        if actual != args.parser_revision {
            bail!("complete native events require the executing binary SHA-256")
        }
    }
    if args.player_events_output.is_some()
        && (args.parser_revision.is_empty()
            || args.parser_revision.len() > 200
            || args.parser_revision.chars().any(char::is_control))
    {
        bail!("invalid immutable extractor revision")
    }
    if fs::metadata(&args.input)?.len() > 512 * 1024 * 1024 {
        bail!("demo exceeds size limit")
    }
    let bytes = fs::read(&args.input)?;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    if args.expected_sha256.as_ref().is_some_and(|h| h != &hash) {
        bail!("demo hash mismatch")
    }
    let demo = Demo::new(&bytes);
    let mut raw = demo.get_stream();
    let header = Header::read(&mut raw).context("invalid demo header")?;
    if header.demo_type != "HL2DEMO" || header.version != 3 || header.protocol != 24 {
        bail!("unsupported demo format")
    }
    let fallback = header.duration as f64 / f64::from(header.ticks.max(1));
    let make_state = || {
        Rc::new(RefCell::new(State {
            hash: hash.clone(),
            interval: (fallback.is_finite() && fallback > 0.0).then_some(fallback),
            basis: (fallback.is_finite() && fallback > 0.0)
                .then_some("header_duration_over_ticks_estimate"),
            ..Default::default()
        }))
    };
    let state = make_state();
    if args.include_condition_rises {
        let mut s = state.borrow_mut();
        s.conditions = Some(conditions::Collector::default());
        s.generic = Some(native_audit::Identities::default());
    }
    if args.outfit_aggregate_output.is_some() {
        state.borrow_mut().outfit_diagnostics = Some(outfit_diagnostics::Diagnostics::default());
    }
    let mut schema1_ordinals = None;
    let mut gameplay_terminal = None;
    let mut gameplay_truncated = false;
    if args.output.is_some() {
        let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
        handler.handle_header(&header);
        let mut packets = RawPacketStream::new(raw.clone());
        loop {
            let mut probe = raw.clone();
            probe.set_pos(packets.pos())?;
            if args.allow_truncated && prefix::ends_before_frame(&probe)? {
                if gameplay_terminal.is_none() {
                    bail!("no complete command before truncated payload")
                }
                gameplay_truncated = true;
                break;
            }
            let packet = match packets.next(&handler.state_handler) {
                Ok(Some(packet)) => packet,
                result => {
                    let (next, tick) =
                        recover_malformed_capture_packet(probe, &mut handler, &state)
                            .with_context(|| format!("corrupt demo packet: {result:?}"))?;
                    packets = RawPacketStream::new(next);
                    gameplay_terminal = Some(tick);
                    continue;
                }
            };
            let stop = matches!(&packet, tf_demo_parser::demo::packet::Packet::Stop(_));
            let tick = u32::from(packet.tick());
            gameplay_packet(&mut handler, &state, packet)?;
            if stop {
                break;
            }
            gameplay_terminal = Some(tick);
        }
        schema1_ordinals = Some(
            state
                .borrow()
                .events
                .iter()
                .map(|e| e["source_ordinal"].as_u64().unwrap())
                .collect(),
        );
    }
    if args.output.is_some()
        || args.private_native_audit.is_some()
        || args.private_complete_events.is_some()
    {
        let audit_state = make_state();
        audit_state.borrow_mut().generic = Some(native_audit::Identities::default());
        let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(audit_state.clone()));
        handler.handle_header(&header);
        let writer: Box<dyn Write> = match &args.private_native_audit {
            Some(path) => Box::new(native_audit::create(path)?),
            None => Box::new(std::io::sink()),
        };
        let mut audit = native_audit::Audit::new(
            writer,
            &hash,
            &args.parser_revision,
            args.player_events_output.is_some(),
        )?;
        if let Some(path) = &args.private_complete_events {
            let output: Box<dyn Write> = if path == Path::new("-") {
                Box::new(std::io::stdout())
            } else {
                Box::new(native_audit::create(path)?)
            };
            audit.enable_complete(output, &hash, &args.parser_revision, &header.map)?;
        }
        // Errors leave an artifact without complete=true. A partial inventory
        // must never be accepted as a complete descriptor/event census.
        let last_certain_tick = native_audit::parse(
            raw,
            &mut handler,
            &audit_state,
            &mut audit,
            schema1_ordinals.as_ref(),
            args.allow_truncated,
        )?;
        audit.set_complete_finality(last_certain_tick);
        if args.output.is_some() {
            let mut gameplay = state.borrow_mut();
            for event in &mut gameplay.events {
                if event["kind"] != "teamplay_point_captured" {
                    continue;
                }
                let witness = event["source_ordinal"]
                    .as_u64()
                    .and_then(|n| audit.capture_witnesses.get(&n));
                if witness.is_some_and(|w| w["reason"] == "capture_wire_malformed") {
                    event["capture_participant_status"] = json!("unknown");
                    event["capture_participant_reason"] = json!("capture_wire_malformed");
                    event["participants"] = json!([]);
                    continue;
                }
                if event["capture_participant_status"] != "complete" {
                    continue;
                }
                let verified = witness.is_some_and(|w| {
                    w["reason"] == "capture_participants_private_completeness_unverified"
                        && w["roles"]
                            .as_array()
                            .zip(event["participants"].as_array())
                            .is_some_and(|(a, b)| {
                                a.len() == b.len()
                                    && a.iter().zip(b).all(|(x, y)| {
                                        x["identity_status"] == y["identity_status"]
                                            && x["steam_id"] == y["steam_id"]
                                    })
                            })
                });
                if !verified {
                    event["capture_participant_status"] = json!("unknown");
                    event["capture_participant_reason"] = json!("capture_wire_witness_mismatch");
                }
            }
        }
        let mut packet = args
            .player_events_generation
            .map(|generation| audit.packet(&hash, &args.parser_revision, generation))
            .transpose()?;
        if let Some(packet) = &mut packet {
            packet["source"]["completeness"] = json!(if last_certain_tick.is_some() {
                "truncated"
            } else {
                "complete"
            });
            packet["source"]["last_certain_tick"] = json!(last_certain_tick);
        }
        drop(audit.finish(last_certain_tick.is_none())?);
        if let Some(path) = &args.private_complete_events
            && path != Path::new("-")
        {
            std::fs::File::open(path)?.sync_all()?;
        }
        if let Some(path) = &args.private_native_audit {
            std::fs::File::open(path)?.sync_all()?;
        }
        if let (Some(path), Some(packet)) = (&args.player_events_output, packet) {
            let bytes = serde_json::to_vec(&packet)?;
            if bytes.len() + 1 > 32 * 1024 * 1024 {
                bail!("player-event packet exceeds 32 MiB")
            }
            let mut output = native_audit::create(path)?;
            output.write_all(&bytes)?;
            output.write_all(b"\n")?;
            output.flush()?;
            output.get_ref().sync_all()?;
        }
    }
    let mut state = Rc::try_unwrap(state)
        .map_err(|_| anyhow::anyhow!("state still borrowed"))?
        .into_inner();
    let Some(output) = &args.output else {
        return Ok(());
    };
    if let Some(path) = &args.outfit_aggregate_output {
        let mut file = native_audit::create(path)?;
        serde_json::to_writer(&mut file, &state.outfit_diagnostics)?;
        file.flush()?;
        file.get_ref().sync_all()?;
    }
    let summary = if let Some(c) = state.conditions.take() {
        Some(c.finish(&mut state.events, &hash)?)
    } else {
        None
    };
    let mut result = json!({"schema_version":1,"source":{"sha256":hash,"parser_revision":args.parser_revision,"completeness":if gameplay_truncated {"truncated"} else {"complete"},"last_certain_tick":if gameplay_truncated {gameplay_terminal} else {None}},"map":header.map,"map_observations":state.map_observations,"events":state.events,"round_intervals":[]});
    if let Some((summary, event_order)) = summary {
        result["schema_version"] = json!(2);
        result["source"]["condition_policy_sha256"] = json!(conditions::POLICY);
        result["source"]["ordering"] = json!("native-game-event-gap-1048576-v1");
        result["condition_summary"] = summary;
        result["event_order"] = json!(event_order);
    }
    let condition_bytes = if args.include_condition_rises {
        let data = serde_json::to_vec(&result)?;
        if data.len() + 1 > 32 * 1024 * 1024 {
            bail!("condition gameplay sidecar exceeds 32 MiB")
        }
        Some(data)
    } else {
        None
    };
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    if args.include_condition_rises {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(output)?;
    if let Some(bytes) = condition_bytes {
        file.write_all(&bytes)?;
    } else {
        serde_json::to_writer(&mut file, &result)?;
    }
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn definition(event: GameEvent, fields: &[(&str, GameEventValueType)]) -> GameEventDefinition {
        GameEventDefinition {
            id: serde_json::from_value(json!(0)).unwrap(),
            event_type: event.event_type(),
            entries: fields
                .iter()
                .map(|(name, kind)| GameEventEntry::new(name, *kind))
                .collect(),
        }
    }
    fn object() -> ObjectDestroyedEvent {
        ObjectDestroyedEvent {
            user_id: 20,
            attacker: 10,
            assister: 30,
            weapon: "synthetic".into(),
            weapon_id: 1,
            object_type: 2,
            index: 100,
            was_building: false,
        }
    }
    fn people() -> State {
        let mut s = State {
            interval: Some(0.01),
            ..Default::default()
        };
        for (slot, id) in [(0, 10), (1, 20), (2, 30)] {
            s.people.insert(
                slot,
                Person {
                    user_id: id,
                    handle: format!("synthetic-{id}"),
                    steam: Some(76561197960265729 + u64::from(id)),
                    verified: true,
                },
            );
        }
        s.positions.insert(
            0,
            Position {
                xy: Some((1.0, 2.0, 100)),
                z: Some((3.0, 100)),
            },
        );
        s
    }
    #[test]
    fn object_roles_include_owner_and_gated_assist() {
        use GameEventValueType::Short;
        let e = object();
        let def = definition(
            GameEvent::ObjectDestroyed(e.clone()),
            &[
                ("userid", Short),
                ("attacker", Short),
                ("assister", Short),
                ("objecttype", Short),
            ],
        );
        let mut s = people();
        s.people.get_mut(&2).unwrap().verified = false;
        s.add_object_destroyed(100, &e, Some(&def));
        let event = &s.events[0];
        assert_eq!(event["actor"]["handle"], "synthetic-10");
        assert_eq!(event["target"]["handle"], "synthetic-20");
        assert_eq!(event["target_status"], "present");
        assert_eq!(event["assist_status"], "present");
        assert_eq!(event["participants"][0]["role"], "assist");
        assert_eq!(event["participants"][0]["identity_status"], "userinfo_only");
        assert!(event["participants"][0]["steam_id"].is_null());
        assert_eq!(event["object_type"], "sentrygun");
        assert_eq!(event["location"]["z"], 3.0);
        assert_eq!(event["actor_is_world"], false);
    }
    #[test]
    fn object_missing_or_wrong_fields_do_not_attest_default_values() {
        let mut e = object();
        e.attacker = 0;
        e.user_id = 0;
        e.assister = 0;
        e.object_type = 0;
        let mut s = people();
        let wrong = definition(
            GameEvent::ObjectDestroyed(e.clone()),
            &[
                ("userid", GameEventValueType::Byte),
                ("attacker", GameEventValueType::Byte),
                ("assister", GameEventValueType::Byte),
                ("objecttype", GameEventValueType::Byte),
            ],
        );
        for def in [None, Some(&wrong)] {
            s.add_object_destroyed(100, &e, def);
            let event = s.events.last().unwrap();
            assert_eq!(event["actor"]["identity_status"], "unresolved");
            assert_eq!(event["actor_is_world"], false);
            assert_eq!(event["target_status"], "unknown");
            assert_eq!(event["assist_status"], "unknown");
            assert!(event["target"].is_null());
            assert!(event["participants"].is_null());
            assert!(event["object_type"].is_null());
            assert!(event["location"].is_null());
        }
        use GameEventValueType::Short;
        let def = definition(
            GameEvent::ObjectDestroyed(e.clone()),
            &[
                ("userid", Short),
                ("attacker", Short),
                ("assister", Short),
                ("objecttype", Short),
            ],
        );
        s.add_object_destroyed(100, &e, Some(&def));
        assert_eq!(s.events.last().unwrap()["target_status"], "unknown");
        assert_eq!(s.events.last().unwrap()["assist_status"], "unknown");
        assert_eq!(s.events.last().unwrap()["object_type"], "dispenser");
        assert_eq!(
            (0..5).map(object_type).collect::<Vec<_>>(),
            [
                Some("dispenser"),
                Some("teleporter"),
                Some("sentrygun"),
                Some("sapper"),
                None
            ]
        );
    }
    #[test]
    fn optional_object_roles_never_attest_unproven_absence_sentinels() {
        use GameEventValueType::{Byte, Short};
        for owner in [0, 20] {
            for assister in [0, u16::MAX, 30] {
                let mut e = object();
                e.user_id = owner;
                e.assister = assister;
                let typed = definition(
                    GameEvent::ObjectDestroyed(e.clone()),
                    &[("attacker", Short), ("userid", Short), ("assister", Short)],
                );
                let wrong = definition(
                    GameEvent::ObjectDestroyed(e.clone()),
                    &[("attacker", Short), ("userid", Byte), ("assister", Byte)],
                );
                for (def, verified) in [(Some(&typed), true), (Some(&wrong), false), (None, false)]
                {
                    let mut s = people();
                    s.add_object_destroyed(100, &e, def);
                    let event = &s.events[0];
                    assert_eq!(
                        event["target_status"],
                        if verified && owner == 20 {
                            "present"
                        } else {
                            "unknown"
                        }
                    );
                    assert_eq!(
                        event["assist_status"],
                        if verified && assister == 30 {
                            "present"
                        } else {
                            "unknown"
                        }
                    );
                    if verified && owner == 20 {
                        assert_eq!(event["target"]["handle"], "synthetic-20");
                    } else {
                        assert!(event["target"].is_null());
                    }
                    if verified && assister == 30 {
                        assert_eq!(event["participants"][0]["handle"], "synthetic-30");
                        assert_eq!(event["participants"][0]["role"], "assist");
                    } else {
                        assert!(event["participants"].is_null());
                    }
                    if verified {
                        assert_eq!(event["actor"]["handle"], "synthetic-10");
                    }
                }
            }
        }
        // Death assists deliberately keep their own rule.
        assert_eq!(assist_status(true, 0), "none");
        assert_eq!(assist_status(true, u16::MAX), "none");
    }
    #[test]
    fn capture_indices_resolve_slots_without_user_id_fallback() {
        let e = TeamPlayCaptureBlockedEvent {
            cp: 0,
            cp_name: "synthetic".into(),
            blocker: 1,
            victim: 2,
        };
        let def = definition(
            GameEvent::TeamPlayCaptureBlocked(e.clone()),
            &[
                ("blocker", GameEventValueType::Byte),
                ("victim", GameEventValueType::Byte),
            ],
        );
        let mut s = people();
        s.add_capture_blocked(100, &e, Some(&def));
        assert_eq!(s.events[0]["actor"]["handle"], "synthetic-10");
        assert_eq!(s.events[0]["target"]["handle"], "synthetic-20");
        assert_eq!(s.events[0]["target_status"], "present");
        assert_eq!(s.events[0]["location"]["z"], 3.0);
        let mut unknown = e.clone();
        unknown.blocker = 10;
        unknown.victim = 20;
        s.add_capture_blocked(100, &unknown, Some(&def));
        assert_eq!(s.events[1]["actor"]["identity_status"], "unresolved");
        assert_eq!(s.events[1]["target"]["identity_status"], "unresolved");
        assert_eq!(s.events[1]["target_status"], "present");
        assert!(s.events[1]["location"].is_null());
        s.people.get_mut(&1).unwrap().user_id = 10;
        s.add_capture_blocked(100, &e, Some(&def));
        assert_eq!(s.events[2]["actor"]["identity_status"], "unresolved");
        assert!(s.events[2]["location"].is_null());
    }
    #[test]
    fn capture_target_requires_typed_native_presence() {
        let e = TeamPlayCaptureBlockedEvent {
            cp: 0,
            cp_name: "synthetic".into(),
            blocker: 0,
            victim: 0,
        };
        let mut s = people();
        let wrong = definition(
            GameEvent::TeamPlayCaptureBlocked(e.clone()),
            &[
                ("blocker", GameEventValueType::Short),
                ("victim", GameEventValueType::Short),
            ],
        );
        for def in [None, Some(&wrong)] {
            s.add_capture_blocked(100, &e, def);
            let event = s.events.last().unwrap();
            assert_eq!(event["actor"]["identity_status"], "unresolved");
            assert_eq!(event["target_status"], "unknown");
            assert!(event["target"].is_null());
            assert!(event["location"].is_null());
        }
        let def = definition(
            GameEvent::TeamPlayCaptureBlocked(e.clone()),
            &[
                ("blocker", GameEventValueType::Byte),
                ("victim", GameEventValueType::Byte),
            ],
        );
        s.add_capture_blocked(100, &e, Some(&def));
        assert_eq!(s.events.last().unwrap()["target_status"], "unknown");
        assert!(s.events.last().unwrap()["target"].is_null());
    }
    #[test]
    fn capture_blocked_records_only_descriptor_confirmed_point_fields() {
        let e = TeamPlayCaptureBlockedEvent {
            cp: 2,
            cp_name: "Synthetic checkpoint".into(),
            blocker: 0,
            victim: 0,
        };
        let mut s = people();
        s.add_capture_blocked(100, &e, None);
        assert!(s.events[0]["evidence"]["point_index"].is_null());
        assert!(s.events[0]["evidence"]["point_name"].is_null());
        assert!(s.events[0]["evidence"].get("point_name_basis").is_none());
        let wrong = definition(
            GameEvent::TeamPlayCaptureBlocked(e.clone()),
            &[
                ("cp", GameEventValueType::Short),
                ("cpname", GameEventValueType::Byte),
            ],
        );
        s.add_capture_blocked(100, &e, Some(&wrong));
        assert!(s.events[1]["evidence"]["point_index"].is_null());
        assert!(s.events[1]["evidence"]["point_name"].is_null());
        assert!(s.events[1]["evidence"].get("point_name_basis").is_none());
        let def = definition(
            GameEvent::TeamPlayCaptureBlocked(e.clone()),
            &[
                ("cp", GameEventValueType::Byte),
                ("cpname", GameEventValueType::String),
            ],
        );
        s.add_capture_blocked(101, &e, Some(&def));
        assert_eq!(s.events[2]["evidence"]["point_index"], 2);
        assert_eq!(
            s.events[2]["evidence"]["point_name_basis"],
            "game_event_descriptor"
        );
        assert_eq!(
            s.events[2]["evidence"]["point_name"],
            "Synthetic checkpoint"
        );
        let captured = checkpoint_evidence(
            "teamplay_point_captured",
            e.cp,
            e.cp_name.as_ref(),
            Some(&def),
        );
        assert_eq!(captured["event"], "teamplay_point_captured");
        assert_eq!(captured["point_index"], 2);
        assert_eq!(captured["point_name"], "Synthetic checkpoint");
        assert_eq!(captured["point_name_basis"], "game_event_descriptor");
        assert!(
            checkpoint_evidence(
                "teamplay_point_captured",
                e.cp,
                e.cp_name.as_ref(),
                Some(&wrong)
            )["point_name"]
                .is_null()
        );
    }
    #[test]
    fn optional_capture_victim_keeps_known_blocker_without_attesting_absence() {
        use GameEventValueType::{Byte, Short};
        for victim in [0, 2] {
            let e = TeamPlayCaptureBlockedEvent {
                cp: 0,
                cp_name: "synthetic".into(),
                blocker: 1,
                victim,
            };
            for (fields, typed_victim) in [
                (vec![("blocker", Byte)], false),
                (vec![("blocker", Byte), ("victim", Short)], false),
                (vec![("blocker", Byte), ("victim", Byte)], true),
            ] {
                let def = definition(GameEvent::TeamPlayCaptureBlocked(e.clone()), &fields);
                let mut s = people();
                s.add_capture_blocked(100, &e, Some(&def));
                let event = &s.events[0];
                assert_eq!(event["actor"]["handle"], "synthetic-10");
                assert_eq!(event["location"]["z"], 3.0);
                assert_eq!(event["actor_is_world"], false);
                if typed_victim && victim == 2 {
                    assert_eq!(event["target_status"], "present");
                    assert_eq!(event["target"]["handle"], "synthetic-20");
                } else {
                    assert_eq!(event["target_status"], "unknown");
                    assert!(event["target"].is_null());
                }
            }
        }
    }
    #[test]
    fn analyzer_routes_native_actions_and_does_not_trust_untyped_nonzero_ids() {
        use tf_demo_parser::demo::message::gameevent::GameEventMessage;
        let object = object();
        let block = TeamPlayCaptureBlockedEvent {
            cp: 0,
            cp_name: "synthetic".into(),
            blocker: 1,
            victim: 2,
        };
        let state = Rc::new(RefCell::new(people()));
        let mut analyzer = Analyzer(state.clone());
        let mut parser = ParserState::new(24, |_| true, false);
        for event in [
            GameEvent::ObjectDestroyed(object),
            GameEvent::TeamPlayCaptureBlocked(block),
        ] {
            let message = Message::GameEvent(GameEventMessage {
                event_type_id: serde_json::from_value(json!(0)).unwrap(),
                event_type: event.event_type(),
                event: event.clone(),
            });
            parser.event_definitions = vec![definition(event, &[])];
            analyzer.handle_message(&message, 100.into(), &parser);
        }
        let s = state.borrow();
        assert_eq!(s.events.len(), 2);
        assert_eq!(s.events[0]["kind"], "object_destroyed");
        assert_eq!(s.events[1]["kind"], "teamplay_capture_blocked");
        assert_ne!(s.events[0]["event_id"], s.events[1]["event_id"]);
        assert_eq!(s.events[0]["source_ordinal"], 1);
        assert_eq!(s.events[1]["source_ordinal"], 2);
        for event in &s.events {
            assert_eq!(event["actor"]["identity_status"], "unresolved");
            assert!(event["actor"]["handle"].is_null());
            assert!(event["location"].is_null());
            assert_eq!(event["target_status"], "unknown");
            assert!(event["target"].is_null());
            assert!(event["participants"].is_null());
        }
        assert_eq!(s.events[0]["assist_status"], "unknown");
    }
    #[test]
    fn unknown_and_duplicate_identities_are_not_attributed() {
        let mut s = State::default();
        assert!(s.person(0).is_null());
        assert_eq!(s.person(12)["identity_status"], "unresolved");
        s.people.insert(
            0,
            Person {
                user_id: 12,
                handle: "a".into(),
                steam: None,
                verified: false,
            },
        );
        assert_eq!(s.person(12)["handle"], "a");
        assert!(s.person(12)["steam_id"].is_null());
        s.people.insert(
            1,
            Person {
                user_id: 12,
                handle: "b".into(),
                steam: None,
                verified: false,
            },
        );
        assert_eq!(s.person(12)["identity_status"], "unresolved");
    }
    #[test]
    fn weapon_evidence_requires_native_types_and_bounded_ascii() {
        let good = MaybeUtf8String::Valid("awper_hand".into());
        assert_eq!(recorded_weapon(&good, true), Some("awper_hand"));
        assert_eq!(recorded_weapon(&good, false), None);
        for value in ["", "bad-name", "bad name", "<script>", "é"] {
            assert_eq!(
                recorded_weapon(&MaybeUtf8String::Valid(value.into()), true),
                None
            );
        }
        assert_eq!(
            recorded_weapon(&MaybeUtf8String::Valid("a".repeat(97)), true),
            None
        );
        assert_eq!(
            recorded_weapon(&MaybeUtf8String::Invalid(vec![255]), true),
            None
        );
        assert_eq!(recorded_weapon_index(851, true), Some(851));
        assert_eq!(recorded_weapon_index(851, false), None);
        assert_eq!(recorded_weapon_index(0, true), Some(0));
        assert_eq!(recorded_weapon_index(0, false), None);
        assert_eq!(recorded_weapon_index(65534, true), Some(65534));
        assert_eq!(recorded_weapon_index(u32::MAX, true), None);
        assert_eq!(recorded_weapon_index(65535, true), None);
        assert_eq!(recorded_weapon_index(65536, true), None);
    }
    #[test]
    fn missing_fields_never_attest_world_or_no_assist() {
        assert!(!verified_world_attacker(false, 0));
        assert!(verified_world_attacker(true, 0));
        assert!(!verified_world_attacker(true, 5));
        assert_eq!(assist_status(false, 0), "unknown");
        assert_eq!(assist_status(true, 0), "none");
        assert_eq!(assist_status(true, u16::MAX), "none");
        assert_eq!(assist_status(true, 5), "present");
    }
    #[test]
    fn death_roles_never_retain_identity_without_typed_native_fields() {
        let mut event = json!({"actor":{"steam_id":"synthetic"}, "target":{"steam_id":"synthetic"}, "actor_is_world":true, "location":{"x":1}});
        protect_death_roles(&mut event, false, false);
        assert!(event["actor"]["steam_id"].is_null());
        assert!(event["target"]["steam_id"].is_null());
        assert_eq!(event["actor_is_world"], false);
        assert!(event["location"].is_null());
    }
    #[test]
    fn death_detail_requires_correct_native_descriptor_types() {
        let typed = definition(
            GameEvent::ObjectDestroyed(object()),
            &[
                ("customkill", GameEventValueType::Short),
                ("death_flags", GameEventValueType::Short),
            ],
        );
        let wrong = definition(
            GameEvent::ObjectDestroyed(object()),
            &[
                ("customkill", GameEventValueType::Byte),
                ("death_flags", GameEventValueType::Byte),
            ],
        );
        for name in ["customkill", "death_flags"] {
            assert!(has_field(Some(&typed), name, GameEventValueType::Short));
            assert!(!has_field(Some(&wrong), name, GameEventValueType::Short));
            assert!(!has_field(None, name, GameEventValueType::Short));
        }
        assert_eq!(
            kill_detail(
                has_field(Some(&wrong), "customkill", GameEventValueType::Short),
                2
            ),
            None
        );
    }
    #[test]
    fn deaths_distinguish_feigns_and_exact_native_headshots() {
        assert_eq!(death_kind(0), "player_death");
        assert_eq!(death_kind(1 << 5), "player_feign_death");
        assert_eq!(is_headshot(true, 1), Some(true));
        assert_eq!(is_headshot(true, 51), Some(true));
        assert_eq!(is_headshot(true, 0), None);
        assert_eq!(is_headshot(true, 20), None);
        assert_eq!(is_headshot(false, 1), None);
        assert_eq!(kill_detail(true, 2), Some("backstab"));
        assert_eq!(kill_detail(false, 2), None);
        assert_eq!(kill_detail(true, 20), None);
        assert_eq!(kill_detail(true, u16::MAX), None);
    }
    #[test]
    fn positions_need_observed_recent_finite_components_and_unique_identity() {
        let mut s = State {
            interval: Some(0.01),
            ..Default::default()
        };
        s.people.insert(
            0,
            Person {
                user_id: 1,
                handle: "a".into(),
                steam: None,
                verified: false,
            },
        );
        s.positions.insert(
            0,
            Position {
                xy: Some((1.0, 2.0, 100)),
                z: None,
            },
        );
        assert!(s.location(1, 100).is_null());
        s.positions.get_mut(&0).unwrap().z = Some((3.0, 100));
        assert_eq!(s.location(1, 150)["z"], 3.0);
        assert!(s.location(1, 201).is_null());
        assert!(s.location(1, 99).is_null());
        s.positions.get_mut(&0).unwrap().z = Some((f32::NAN, 100));
        assert!(s.location(1, 100).is_null());
    }
    #[test]
    fn events_preserve_order_roles_time_and_unknowns() {
        let mut s = State {
            hash: "abc".into(),
            interval: Some(0.015),
            basis: Some("server_info_interval_per_tick"),
            source_ordinal: 2,
            ..Default::default()
        };
        s.add(
            100,
            "player_death",
            0,
            5,
            None,
            None,
            json!({"event":"player_death"}),
        );
        s.source_ordinal = 7;
        s.add(
            100,
            "player_spawn",
            5,
            0,
            Some(2),
            Some(3),
            json!({"event":"player_spawn"}),
        );
        assert_eq!(s.events[0]["demo_time_ms"], 1500);
        assert!(s.events[0]["actor"].is_null());
        assert_eq!(s.events[0]["target"]["identity_status"], "unresolved");
        assert_eq!(s.events[1]["team"], "red");
        assert_eq!(s.events[1]["player_class"], "soldier");
        assert_eq!(s.events[1]["source_ordinal"], 7);
        assert_ne!(s.events[0]["event_id"], s.events[1]["event_id"]);
        assert!(s.events[1]["location"].is_null());
        assert_eq!(class_name(99), None);
    }
}
