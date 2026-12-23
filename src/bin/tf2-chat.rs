//! Text chat extraction. Does not decode voice or look up names online.
#[path = "chat/model.rs"]
mod model;
#[path = "shared/prefix.rs"]
mod prefix;
#[path = "chat/presence.rs"]
mod presence;
#[path = "chat/wire.rs"]
mod wire;
use anyhow::{Result, bail};
use bitbuffer::BitRead;
use clap::Parser;
use model::{Candidate, Identities, Person, Row, Rows};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    rc::Rc,
};
use tf_demo_parser::{
    Demo, ParserState,
    demo::{
        data::{DemoTick, MaybeUtf8String, UserInfo},
        gameevent_gen::GameEvent,
        gamevent::{GameEventDefinition, GameEventEntry, GameEventValueType},
        header::Header,
        message::{Message, MessageType},
        packet::{Packet, stringtable::StringTableEntry},
        parser::{DemoHandler, MessageHandler},
    },
};
use wire::{Cursor, UserPayload};

/// Extract text chat from a TF2 demo.
#[derive(Parser)]
struct Args {
    /// Demo file.
    input: PathBuf,
    /// New output file. It must not exist yet.
    #[arg(long)]
    output: PathBuf,
    /// Label for the parser build, copied into the output so results can be traced.
    #[arg(long, default_value = concat!("tf2-extract ", env!("CARGO_PKG_VERSION")))]
    parser_revision: String,
    /// Stop unless the demo has this SHA-256.
    #[arg(long)]
    expected_sha256: Option<String>,
    /// Print counts to standard error.
    #[arg(long)]
    stats: bool,
    /// Accept a demo that was cut off (for example by a server crash) and use everything up to the last complete command.
    #[arg(long)]
    allow_truncated: bool,
    /// Leave out messages by this SteamID64. Can be repeated.
    #[arg(long)]
    exclude_steam_id: Vec<u64>,
    /// Also write when each human player was connected, for matching chat that
    /// came from somewhere else, such as server logs.
    #[arg(long)]
    presence: Option<PathBuf>,
}
struct State {
    ids: Identities,
    hash: String,
    ordinal: u64,
    rows: Rows,
    interval: Option<f64>,
    round_start: Option<u32>,
    raw: VecDeque<UserPayload>,
    counts: BTreeMap<&'static str, u64>,
    error: Option<&'static str>,
    presence: Option<presence::Presence>,
}
impl State {
    fn new(hash: String, excluded: BTreeSet<u64>) -> Self {
        Self {
            ids: Identities::default(),
            hash,
            ordinal: 0,
            rows: Rows::new(excluded),
            interval: None,
            round_start: None,
            raw: VecDeque::new(),
            counts: [
                "player_say",
                "saytext2",
                "saytext",
                "wire_human_identity_match",
                "colored_author_match",
                "structured_author_match",
                "player_say_identity_match",
                "recognized_chat_key",
                "recognized_status_key",
                "colored_identity_literal_present",
            ]
            .into_iter()
            .map(|key| (key, 0))
            .collect(),
            error: None,
            presence: None,
        }
    }
    fn count(&mut self, label: &'static str) {
        *self.counts.entry(label).or_default() += 1;
    }
    fn source(&mut self) {
        self.ordinal += 1;
        if self.ordinal > i32::MAX as u64 {
            self.error = Some("source ordinal limit exceeded");
        }
    }
    fn emit(
        &mut self,
        tick: u32,
        author: Person,
        text: &str,
        channel: &str,
        dead: Option<bool>,
        source: u8,
    ) {
        let Some(text) = model::displayed(text) else {
            self.count("text_rejected");
            return;
        };
        let Some(steam) = author.steam else { return };
        if self.rows.excluded.contains(&steam) {
            self.count("author_excluded");
            return;
        }
        let time = |t: u32| {
            self.interval
                .map(|i| (f64::from(t) * i * 1000.0).round() as u64)
        };
        let row = Row {
            chat_id: model::id(&self.hash, self.ordinal),
            source_ordinal: self.ordinal,
            demo_tick: tick,
            demo_time_ms: time(tick),
            round_number: None,
            round_time_ms: self
                .round_start
                .and_then(|s| tick.checked_sub(s))
                .and_then(time),
            steam_id: steam.to_string(),
            handle: author.handle,
            channel: channel.into(),
            is_dead: dead,
            text,
        };
        if let Err(e) = self.rows.add(Candidate {
            row,
            epoch: author.epoch,
            sources: source,
        }) {
            self.error = Some(e);
        }
    }
    fn wire_author(&mut self, client: u8) -> Option<Person> {
        let Some(slot) = usize::from(client).checked_sub(1) else {
            self.count("wire_client_zero");
            return None;
        };
        if let Some(p) = self.ids.people.get(&slot) {
            if p.relay {
                self.count("wire_slot_relay");
            } else if !p.human {
                self.count("wire_slot_nonhuman");
            }
        } else {
            self.count("wire_slot_missing");
        }
        let author = self.ids.resolve_slot(slot);
        self.count(if author.is_some() {
            "wire_human_identity_match"
        } else {
            "wire_author_rejected"
        });
        author
    }
    fn usermessage(&mut self, tick: u32, payload: UserPayload) {
        if payload.kind != 3 && payload.kind != 4 {
            return;
        }
        self.source();
        self.count(if payload.kind == 4 {
            "saytext2"
        } else {
            "saytext"
        });
        if !payload.byte_aligned {
            self.count("nonbyte_payload_rejected");
            return;
        }
        let mut cursor = Cursor::new(&payload.bytes);
        let Some(client) = cursor.byte() else {
            self.count("malformed_envelope");
            return;
        };
        let bchat = if payload.kind == 4 {
            cursor.byte()
        } else {
            None
        };
        let Some(first) = cursor.string() else {
            self.count("malformed_envelope");
            return;
        };
        let bchat = bchat.or_else(|| cursor.byte());
        self.count(match bchat {
            Some(0) => "bchat_0",
            Some(1) => "bchat_1",
            _ => "bchat_invalid",
        });
        let colored = first.starts_with(|c: char| ('\x01'..='\x09').contains(&c));
        self.count(if colored {
            "colored_envelope"
        } else {
            "key_or_plain_envelope"
        });
        if colored && (first.contains("[U:") || first.contains("STEAM_")) {
            self.count("colored_identity_literal_present");
        }
        if !colored {
            self.count(match first.strip_prefix('#').unwrap_or(first) {
                "TF_Chat_All" | "TF_Chat_Team" | "TF_Chat_AllDead" | "TF_Chat_Team_Dead"
                | "TF_Chat_AllSpec" => "recognized_chat_key",
                "TF_Name_Change" | "HL_Name_Change" => "recognized_status_key",
                _ => "unknown_key_or_plain",
            });
        }
        let author = self.wire_author(client);
        if bchat != Some(1) {
            self.count("status_flag_rejected");
            return;
        }
        if payload.kind == 4 && !colored {
            // Recover the original key instead of trusting ChatMessageKind's fallback.
            let scope = match first.strip_prefix('#').unwrap_or(first) {
                "TF_Chat_All" => Some(("global", Some(false))),
                "TF_Chat_Team" => Some(("team", Some(false))),
                "TF_Chat_AllDead" => Some(("global", Some(true))),
                "TF_Chat_Team_Dead" => Some(("team", Some(true))),
                "TF_Chat_AllSpec" => Some(("global", None)),
                _ => None,
            };
            let Some((channel, dead)) = scope else {
                self.count("unknown_or_status_key_rejected");
                return;
            };
            self.count("authored_key");
            let (Some(from), Some(text), Some(extra1), Some(extra2)) = (
                cursor.string(),
                cursor.string(),
                cursor.string(),
                cursor.string(),
            ) else {
                self.count("malformed_envelope");
                return;
            };
            if !cursor.done() || !extra1.is_empty() || !extra2.is_empty() {
                self.count("malformed_envelope");
                return;
            }
            let Some(author) = author else { return };
            if from != author.handle {
                self.count("sender_envelope_mismatch");
                return;
            }
            self.count("structured_author_match");
            self.emit(tick, author, text, channel, dead, 2);
        } else {
            // The SDK uses four empty params; preformatted plugins may omit all four.
            let mut trailing = 0;
            while !cursor.done() {
                if cursor.string() != Some("") {
                    self.count("malformed_envelope");
                    return;
                }
                trailing += 1;
            }
            if payload.kind == 3 && trailing != 0
                || payload.kind == 4 && trailing != 0 && trailing != 4
            {
                self.count("malformed_envelope");
                return;
            }
            self.count(if trailing == 4 {
                "colored_four_empty_params"
            } else {
                "colored_no_params"
            });
            let Some(author) = author else { return };
            let Some((text, channel, dead)) = model::envelope(first, &author.handle) else {
                self.count("sender_envelope_mismatch");
                return;
            };
            self.count("colored_author_match");
            self.emit(
                tick,
                author,
                text,
                channel,
                dead,
                if payload.kind == 4 { 2 } else { 4 },
            );
        }
    }
}
fn typed(def: Option<&GameEventDefinition>, name: &str, ty: GameEventValueType) -> bool {
    def.and_then(|d| d.get_entry(GameEventEntry::new(name, ty).hash))
        .is_some_and(|e| e.kind == ty)
}
#[derive(Clone)]
struct Analyzer(Rc<RefCell<State>>);
impl MessageHandler for Analyzer {
    type Output = ();
    fn does_handle(_: MessageType) -> bool {
        true
    }
    fn handle_message(&mut self, message: &Message, tick: DemoTick, parser: &ParserState) {
        let tick = u32::from(tick);
        let mut guard = self.0.borrow_mut();
        let s = &mut *guard;
        if let Some(p) = s.presence.as_mut() {
            if let Err(e) = p.observe(tick, &s.ids, &s.rows.excluded) {
                s.error = Some(e);
            }
        }
        s.rows.advance(tick);
        match message {
            Message::ServerInfo(v)
                if v.interval_per_tick.is_finite() && v.interval_per_tick > 0.0 =>
            {
                s.interval = Some(v.interval_per_tick as f64)
            }
            Message::UserMessage(u) => match s.raw.pop_front() {
                Some(raw) if raw.kind == u.message_type() => s.usermessage(tick, raw),
                _ => s.error = Some("raw usermessage correspondence failure"),
            },
            Message::GameEvent(v) => {
                let def = parser.event_definitions.get(usize::from(v.event_type_id));
                match &v.event {
                    GameEvent::PlayerSay(e) => {
                        s.source();
                        s.count("player_say");
                        if !typed(def, "userid", GameEventValueType::Short)
                            || !typed(def, "text", GameEventValueType::String)
                        {
                            s.count("player_say_schema_rejected");
                            return;
                        }
                        let Some(author) = s.ids.resolve_userid(e.user_id) else {
                            s.count("player_say_author_rejected");
                            return;
                        };
                        s.count("player_say_identity_match");
                        if let MaybeUtf8String::Valid(text) = &e.text {
                            s.emit(tick, author, text, "unknown", None, 1);
                        } else {
                            s.count("text_rejected");
                        }
                    }
                    GameEvent::PlayerDisconnect(e)
                        if typed(def, "userid", GameEventValueType::Short) =>
                    {
                        s.ids.disconnect(e.user_id)
                    }
                    GameEvent::PlayerConnectClient(e)
                        if typed(def, "index", GameEventValueType::Byte)
                            && typed(def, "userid", GameEventValueType::Short) =>
                    {
                        if s.ids.people.get(&(e.index as usize)).is_some_and(|p| {
                            p.user_id != e.user_id
                                || p.steam.is_none()
                                || p.steam != model::individual_steam(e.network_id.as_ref())
                                || e.bot != 0
                        }) {
                            s.ids.retire(e.index as usize);
                        }
                    }
                    GameEvent::PlayerConnect(e)
                        if typed(def, "index", GameEventValueType::Byte)
                            && typed(def, "userid", GameEventValueType::Short) =>
                    {
                        if s.ids.people.get(&(e.index as usize)).is_some_and(|p| {
                            p.user_id != e.user_id
                                || p.steam.is_none()
                                || p.steam != model::individual_steam(e.network_id.as_ref())
                                || e.bot != 0
                        }) {
                            s.ids.retire(e.index as usize);
                        }
                    }
                    GameEvent::PlayerInfo(e)
                        if typed(def, "index", GameEventValueType::Byte)
                            && typed(def, "userid", GameEventValueType::Short) =>
                    {
                        if s.ids.people.get(&(e.index as usize)).is_some_and(|p| {
                            p.user_id != e.user_id
                                || p.steam.is_none()
                                || p.steam != model::individual_steam(e.network_id.as_ref())
                                || e.bot
                        }) {
                            s.ids.retire(e.index as usize);
                        }
                    }
                    GameEvent::PlayerChangeName(e)
                        if typed(def, "userid", GameEventValueType::Short)
                            && typed(def, "oldname", GameEventValueType::String)
                            && typed(def, "newname", GameEventValueType::String) =>
                    {
                        if let (
                            Some(author),
                            MaybeUtf8String::Valid(old),
                            MaybeUtf8String::Valid(new),
                        ) = (s.ids.resolve_userid(e.user_id), &e.old_name, &e.new_name)
                        {
                            if author.handle == *old && model::valid_handle(new) {
                                for p in
                                    s.ids.people.values_mut().filter(|p| p.user_id == e.user_id)
                                {
                                    p.handle = new.clone();
                                }
                            }
                        }
                    }
                    GameEvent::TeamPlayRoundStart(_) => s.round_start = Some(tick),
                    GameEvent::TeamPlayRoundWin(_) => s.round_start = None,
                    _ => (),
                }
            }
            _ => (),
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
        let slot = match &e.text {
            Some(t) => t.parse::<usize>().ok().filter(|n| *n < 256),
            None => (index < 256).then_some(index),
        };
        let person = u16::try_from(index)
            .ok()
            .and_then(|index| {
                UserInfo::parse_from_string_table(
                    index,
                    e.text.as_deref(),
                    e.extra_data.as_ref().map(|d| d.data.clone()),
                )
                .ok()
                .flatten()
            })
            .map(|u| {
                let p = u.player_info;
                Person {
                    user_id: u16::from(p.user_id),
                    steam: model::individual_steam(&p.steam_id),
                    handle: p.name,
                    human: p.is_fake_player == 0 && p.is_hl_tv == 0 && p.is_replay == 0,
                    relay: p.is_hl_tv != 0 || p.is_replay != 0,
                    epoch: 0,
                }
            });
        let mut s = self.0.borrow_mut();
        s.ids.update(index, slot, person);
    }
    fn into_output(self, _: &ParserState) {}
}
fn main() -> Result<()> {
    let args = Args::parse();
    if fs::metadata(&args.input)?.len() > 512 * 1024 * 1024 {
        bail!("demo exceeds size limit");
    }
    if args
        .exclude_steam_id
        .iter()
        .any(|n| !(76561197960265729..=76561202255233023).contains(n))
    {
        bail!("invalid exclusion SteamID");
    }
    let bytes = fs::read(&args.input)?;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    if args.expected_sha256.as_ref().is_some_and(|h| h != &hash) {
        bail!("demo hash mismatch");
    }
    let demo = Demo::new(&bytes);
    let mut stream = demo.get_stream();
    let header = Header::read(&mut stream).map_err(|_| anyhow::anyhow!("invalid demo header"))?;
    if header.demo_type != "HL2DEMO" || header.version != 3 || header.protocol != 24 {
        bail!("unsupported demo format");
    }
    let state = Rc::new(RefCell::new(State::new(
        hash.clone(),
        args.exclude_steam_id.into_iter().collect(),
    )));
    if args.presence.is_some() {
        state.borrow_mut().presence = Some(presence::Presence::default());
    }
    let fallback = header.duration as f64 / f64::from(header.ticks.max(1));
    state.borrow_mut().interval = (fallback.is_finite() && fallback > 0.0).then_some(fallback);
    let mut handler = DemoHandler::parse_all_with_analyser(Analyzer(state.clone()));
    handler.handle_header(&header);
    let mut last_tick = None;
    let mut truncated = false;
    loop {
        if args.allow_truncated && prefix::ends_before_frame(&stream)? {
            if last_tick.is_none() {
                bail!("no complete command before truncated payload");
            }
            truncated = true;
            break;
        }
        let (packet, raw) = wire::next_packet(&mut stream, &handler.state_handler)?;
        let ended = matches!(packet, Packet::Stop(_));
        let packet_tick = u32::from(packet.tick());
        state.borrow_mut().raw = raw;
        handler
            .handle_packet(packet)
            .map_err(|_| anyhow::anyhow!("invalid packet state transition"))?;
        if !state.borrow().raw.is_empty() {
            bail!("unconsumed raw usermessages");
        }
        if let Some(error) = state.borrow().error {
            bail!("{error}");
        }
        if ended {
            break;
        }
        last_tick = Some(packet_tick);
    }
    if handler
        .state_handler
        .event_definitions
        .iter()
        .any(|d| d.event_type == tf_demo_parser::demo::gameevent_gen::GameEventType::PlayerSay)
    {
        state.borrow_mut().count("player_say_defined");
    }
    drop(handler);
    let mut state = Rc::try_unwrap(state)
        .map_err(|_| anyhow::anyhow!("state still borrowed"))?
        .into_inner();
    state.rows.flush();
    if args.stats {
        eprintln!(
            "{}",
            json!({"demo_sha256":hash,"parser_revision":args.parser_revision,"counts":state.counts,"duplicates":state.rows.duplicates,"emitted":state.rows.output.len()})
        );
    }
    let result = json!({"schema_version":1,"demo_sha256":hash,"parser_revision":args.parser_revision,"completeness":if truncated {"truncated"} else {"complete"},"last_certain_tick":if truncated {last_tick} else {None},"entries":state.rows.output});
    let encoded = serde_json::to_vec(&result)?;
    if encoded.len() >= 32 * 1024 * 1024 {
        bail!("chat sidecar exceeds size limit");
    }
    if let (Some(path), Some(presence)) = (&args.presence, state.presence.as_mut()) {
        presence.finish().map_err(|e| anyhow::anyhow!(e))?;
        let private = json!({"schema_version":1,"kind":"human_presence","demo_sha256":hash,"parser_revision":args.parser_revision,"completeness":if truncated {"truncated"} else {"complete"},"last_certain_tick":if truncated {last_tick} else {None},"interval_per_tick":state.interval,"last_tick":presence.last_tick(),"intervals":presence.intervals});
        write_new(path, &serde_json::to_vec(&private)?)?;
    }
    write_new(&args.output, &encoded)
}
fn write_new(path: &PathBuf, encoded: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(encoded)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}
#[cfg(test)]
#[path = "chat/tests.rs"]
mod tests;
