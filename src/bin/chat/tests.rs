use super::*;
fn person(id: u16, account: u64, name: &str) -> Person {
    Person {
        user_id: id,
        steam: Some(76561197960265728 + account),
        handle: name.into(),
        human: true,
        relay: false,
        epoch: 0,
    }
}
fn state() -> State {
    let mut s = State::new("a".repeat(64), BTreeSet::new());
    s.interval = Some(0.01);
    s.ids.update(0, Some(0), Some(person(11, 1, "synthetic")));
    s
}
fn payload(kind: u8, client: u8, bchat: u8, strings: &[&str]) -> UserPayload {
    let mut bytes = vec![client];
    if kind == 4 {
        bytes.push(bchat);
    }
    for s in strings {
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
    }
    if kind == 3 {
        bytes.push(bchat);
    }
    UserPayload {
        kind,
        bytes,
        byte_aligned: true,
    }
}
#[test]
fn structured_original_key_and_colored_sender_are_validated() {
    let mut s = state();
    s.usermessage(
        10,
        payload(
            4,
            1,
            1,
            &["TF_Chat_All", "synthetic", "  hello: world  ", "", ""],
        ),
    );
    s.usermessage(
        11,
        payload(4, 1, 1, &["\x01*DEAD* (TEAM) \x03synthetic\x01 :  hi\n"]),
    );
    s.rows.flush();
    assert_eq!(s.rows.output.len(), 2);
    assert_eq!(s.rows.output[0].text, "  hello: world  ");
    assert_eq!(s.rows.output[0].channel, "global");
    assert_eq!(s.rows.output[1].channel, "team");
    assert_eq!(s.rows.output[1].is_dead, Some(true));
}

#[test]
fn controlled_wire_chat_reaches_private_order_linker() {
    use bitbuffer::{BitReadBuffer, BitReadStream, BitWriteStream, LittleEndian};
    use std::{fs, process::Command};
    let mut payload = vec![1u8, 1u8];
    for text in ["TF_Chat_All", "synthetic", "hello", "", ""] {
        payload.extend_from_slice(text.as_bytes());
        payload.push(0);
    }
    let mut network = Vec::new();
    {
        let mut writer = BitWriteStream::new(&mut network, LittleEndian);
        writer.write_int(23u8, 6).unwrap();
        writer.write_int(4u8, 8).unwrap();
        writer.write_int((payload.len() * 8) as u16, 11).unwrap();
        writer.write_bytes(&payload).unwrap();
    }
    let mut bytes = vec![2];
    bytes.extend_from_slice(&42u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 84]);
    bytes.extend_from_slice(&(network.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&network);
    let parser = ParserState::new(24, |_| true, false);
    let mut stream = BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian));
    let (packet, raw) = wire::next_packet(&mut stream, &parser).unwrap();
    let Packet::Message(packet) = packet else {
        panic!("message packet expected")
    };
    let state = Rc::new(RefCell::new(state()));
    state.borrow_mut().raw = raw;
    for message in &packet.messages {
        Analyzer(state.clone()).handle_message(message, 42u32.into(), &parser);
    }
    let mut state = state.borrow_mut();
    state.rows.flush();
    assert_eq!(state.rows.output.len(), 1);
    assert_eq!(state.rows.output[0].text, "hello");
    let chat_id = &state.rows.output[0].chat_id;

    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("events.jsonl");
    let order = dir.path().join("order.json");
    let output = dir.path().join("linked.jsonl");
    let demo = "a".repeat(64);
    let rows = [
        json!({"record":"header","format":"tf2-private-native-events-v1","wire_encoding":"hex-lsb-first-with-bit-length","source":{"sha256":demo,"parser_revision":"b".repeat(64),"map":"test"}}),
        json!({"record":"summary","complete":true,"last_certain_tick":null,"observed_events":0,"inventory":{"outer_commands":{},"network_messages":{},"usermessage_types":{},"created_string_tables":{},"entity_updates":{}}}),
    ];
    fs::write(
        &events,
        rows.iter().map(|x| format!("{x}\n")).collect::<String>(),
    )
    .unwrap();
    let witness = json!({"schema_version":1,"demo_sha256":demo,"completeness":"complete","last_certain_tick":null,"coordinate_basis":"one_based_outer_command_and_non_nop_message_vector","entries":[{"family":"chat","id":chat_id,"basis":"native_message","coordinate":{"packet_index":1,"message_index":1,"demo_tick":42,"packet_start_bit":0,"packet_end_bit":bytes.len()*8}}]});
    fs::write(&order, witness.to_string()).unwrap();
    let hash = |p: &std::path::Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
    let status = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tools/link_complete_event_order.py"
        ))
        .args([
            "--events",
            events.to_str().unwrap(),
            "--order",
            order.to_str().unwrap(),
            "--event-sha256",
            &hash(&events),
            "--order-sha256",
            &hash(&order),
            "--output",
            output.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let linked = fs::read_to_string(output).unwrap();
    assert!(linked.contains(chat_id));
    assert!(linked.contains("\"family\":\"chat\""));
}

fn event(s: &Rc<RefCell<State>>, tick: u32, e: GameEvent, fields: &[(&str, GameEventValueType)]) {
    use tf_demo_parser::demo::message::gameevent::GameEventMessage;
    let id = serde_json::from_value(json!(0)).unwrap();
    let mut parser = ParserState::new(24, |_| true, false);
    parser.event_definitions = vec![GameEventDefinition {
        id,
        event_type: e.event_type(),
        entries: fields
            .iter()
            .map(|(name, ty)| GameEventEntry::new(name, *ty))
            .collect(),
    }];
    Analyzer(s.clone()).handle_message(
        &Message::GameEvent(GameEventMessage {
            event_type_id: id,
            event_type: e.event_type(),
            event: e,
        }),
        tick.into(),
        &parser,
    );
}
fn say(s: &Rc<RefCell<State>>, tick: u32, userid: u16, text: &str) {
    event(
        s,
        tick,
        GameEvent::PlayerSay(tf_demo_parser::demo::gameevent_gen::PlayerSayEvent {
            user_id: userid,
            text: text.into(),
        }),
        &[
            ("userid", GameEventValueType::Short),
            ("text", GameEventValueType::String),
        ],
    );
}
#[test]
fn player_say_uses_typed_userid_at_tick_and_unknown_scope() {
    let s = Rc::new(RefCell::new(state()));
    say(&s, 100, 11, "  synthetic text  ");
    say(&s, 101, 1, "wrong: entity index is not userid");
    event(
        &s,
        102,
        GameEvent::PlayerSay(tf_demo_parser::demo::gameevent_gen::PlayerSayEvent {
            user_id: 11,
            text: "untyped".into(),
        }),
        &[
            ("userid", GameEventValueType::Long),
            ("text", GameEventValueType::String),
        ],
    );
    let mut s = s.borrow_mut();
    s.rows.flush();
    assert_eq!(s.rows.output.len(), 1);
    let row = &s.rows.output[0];
    assert_eq!(row.text, "  synthetic text  ");
    assert_eq!(row.channel, "unknown");
    assert_eq!(row.is_dead, None);
    assert_eq!(row.round_number, None);
    assert_eq!(row.demo_time_ms, Some(1000));
    assert_eq!(row.source_ordinal, 1);
}
#[test]
fn system_unknown_keys_bot_and_name_only_envelopes_are_rejected() {
    let mut s = state();
    for key in ["#TF_Name_Change", "#TF_Notice", "TF_Chat_Unknown", ""] {
        s.usermessage(10, payload(4, 1, 1, &[key, "synthetic", "text", "", ""]));
    }
    s.usermessage(
        10,
        payload(4, 1, 0, &["TF_Chat_All", "synthetic", "text", "", ""]),
    );
    s.usermessage(10, payload(4, 0, 1, &["\x01\x03synthetic\x01 :  text"]));
    s.usermessage(10, payload(4, 2, 1, &["\x01\x03synthetic\x01 :  text"]));
    let mut relay = person(22, 0, "relay");
    relay.steam = None;
    relay.human = false;
    relay.relay = true;
    s.ids.update(1, Some(1), Some(relay));
    s.usermessage(10, payload(4, 2, 1, &["\x01\x03synthetic\x01 :  text"]));
    s.usermessage(
        10,
        payload(4, 1, 1, &["TF_Chat_All", "another player", "text", "", ""]),
    );
    s.usermessage(10, payload(3, 1, 1, &["server status"]));
    s.rows.flush();
    assert!(s.rows.output.is_empty());
    assert_eq!(s.counts["wire_slot_relay"], 1);
}
#[test]
fn legacy_saytext_is_sender_bound_and_preserves_colons_in_handle() {
    let mut s = state();
    s.ids
        .update(0, Some(0), Some(person(11, 1, "synthetic: handle")));
    s.usermessage(
        10,
        payload(3, 1, 1, &["\x01\x03synthetic: handle\x01 :  text: tail\n"]),
    );
    s.usermessage(
        11,
        payload(3, 1, 1, &["\x01\x03synthetic\x01 :  wrong handle"]),
    );
    s.rows.flush();
    assert_eq!(s.rows.output.len(), 1);
    assert_eq!(s.rows.output[0].handle, "synthetic: handle");
    assert_eq!(s.rows.output[0].text, "text: tail");
}
#[test]
fn malformed_colors_utf8_params_and_nonbyte_payloads_fail_closed() {
    let mut s = state();
    s.usermessage(
        1,
        payload(4, 1, 1, &["TF_Chat_All", "synthetic", "\x07bad", "", ""]),
    );
    s.usermessage(
        1,
        payload(
            4,
            1,
            1,
            &["TF_Chat_All", "synthetic", "text", "unexpected", ""],
        ),
    );
    s.usermessage(1, payload(4, 1, 1, &["TF_Chat_All", "synthetic", "text"]));
    let mut p = payload(4, 1, 1, &["\x01\x03synthetic\x01 :  text"]);
    p.bytes.pop();
    s.usermessage(1, p);
    let mut p = payload(4, 1, 1, &["\x01\x03synthetic\x01 :  text"]);
    p.bytes[3] = 255;
    s.usermessage(1, p);
    let mut p = payload(4, 1, 1, &["TF_Chat_All", "synthetic", "text", "", ""]);
    p.byte_aligned = false;
    s.usermessage(1, p);
    s.rows.flush();
    assert!(s.rows.output.is_empty());
    assert_eq!(
        model::displayed(" \x07aabbcccolored\x01 ").as_deref(),
        Some(" colored ")
    );
    assert!(model::displayed("text\nforged line").is_none());
}
#[test]
fn slot_reuse_renames_disconnect_and_duplicate_identity_preserve_authorship() {
    let s = Rc::new(RefCell::new(state()));
    say(&s, 1, 11, "first");
    s.borrow_mut()
        .ids
        .update(0, Some(0), Some(person(11, 1, "renamed")));
    say(&s, 2, 11, "renamed text");
    s.borrow_mut()
        .ids
        .update(0, Some(0), Some(person(12, 2, "replacement")));
    say(&s, 3, 11, "stale");
    say(&s, 3, 12, "replacement text");
    s.borrow_mut()
        .ids
        .update(1, Some(1), Some(person(12, 3, "ambiguous")));
    say(&s, 4, 12, "duplicate userid");
    s.borrow_mut().ids.update(1, Some(1), None);
    event(
        &s,
        5,
        GameEvent::PlayerDisconnect(tf_demo_parser::demo::gameevent_gen::PlayerDisconnectEvent {
            user_id: 12,
            reason: "synthetic".into(),
            name: "replacement".into(),
            network_id: "[U:1:2]".into(),
            bot: 0,
        }),
        &[("userid", GameEventValueType::Short)],
    );
    say(&s, 6, 12, "after disconnect");
    let mut s = s.borrow_mut();
    s.rows.flush();
    assert_eq!(s.rows.output.len(), 3);
    assert_eq!(s.rows.output[0].handle, "synthetic");
    assert_eq!(s.rows.output[1].handle, "renamed");
    assert_eq!(s.rows.output[2].handle, "replacement");
    assert_ne!(s.rows.output[0].steam_id, s.rows.output[2].steam_id);
}
#[test]
fn same_tick_dedup_pairs_mixed_sources_but_preserves_repeated_messages_and_epochs() {
    let s = Rc::new(RefCell::new(state()));
    say(&s, 10, 11, "repeat");
    say(&s, 10, 11, "repeat");
    for _ in 0..2 {
        s.borrow_mut().usermessage(
            10,
            payload(
                4,
                1,
                1,
                &["TF_Chat_Team_Dead", "synthetic", "repeat", "", ""],
            ),
        );
    }
    s.borrow_mut().usermessage(
        10,
        payload(3, 1, 1, &["\x01*DEAD* (TEAM) \x03synthetic\x01 :  repeat"]),
    );
    say(&s, 11, 11, "repeat");
    s.borrow_mut().ids.disconnect(11);
    s.borrow_mut()
        .ids
        .update(0, Some(0), Some(person(11, 1, "synthetic")));
    s.borrow_mut().usermessage(
        11,
        payload(4, 1, 1, &["TF_Chat_All", "synthetic", "repeat", "", ""]),
    );
    let mut s = s.borrow_mut();
    s.rows.flush();
    assert_eq!(s.rows.output.len(), 4);
    assert_eq!(s.rows.duplicates, 3);
    assert_eq!(s.rows.output[0].channel, "team");
    assert_eq!(s.rows.output[0].is_dead, Some(true));
    assert_eq!(s.rows.output[0].source_ordinal, 1);
    assert_eq!(s.rows.output[1].source_ordinal, 2);
}
#[test]
fn author_exclusion_filters_all_sources_without_changing_other_ids() {
    let mut s = state();
    s.rows.excluded.insert(76561197960265729);
    s.usermessage(
        1,
        payload(4, 1, 1, &["TF_Chat_All", "synthetic", "hidden", "", ""]),
    );
    s.ids.update(1, Some(1), Some(person(12, 2, "other")));
    s.usermessage(
        1,
        payload(4, 2, 1, &["TF_Chat_All", "other", "visible", "", ""]),
    );
    s.rows.flush();
    assert_eq!(s.rows.output.len(), 1);
    assert_eq!(s.rows.output[0].source_ordinal, 2);
    assert_eq!(s.rows.output[0].chat_id, model::id(&s.hash, 2));
    assert_eq!(s.counts["author_excluded"], 1);
}
#[test]
fn upstream_packet_semantics_and_raw_unknown_key_are_both_preserved() {
    use bitbuffer::{BitReadBuffer, BitReadStream, BitWriteStream, LittleEndian};
    use tf_demo_parser::Parse;
    let p = payload(4, 1, 1, &["#TF_Server_Status", "synthetic", "text", "", ""]);
    let mut network = Vec::new();
    {
        let mut writer = BitWriteStream::new(&mut network, LittleEndian);
        writer.write_int(23u8, 6).unwrap();
        writer.write_int(p.kind, 8).unwrap();
        writer.write_int((p.bytes.len() * 8) as u16, 11).unwrap();
        writer.write_bytes(&p.bytes).unwrap();
    }
    let mut bytes = vec![2]; // ordinary message packet
    bytes.extend_from_slice(&10u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 84]); // default packet metadata
    bytes.extend_from_slice(&(network.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&network);
    let parser = ParserState::new(24, |_| true, false);
    let mut stream = BitReadStream::new(BitReadBuffer::new(&bytes, LittleEndian));
    let native = Packet::parse(&mut stream.clone(), &parser).unwrap();
    let (actual, mut raw) = wire::next_packet(&mut stream, &parser).unwrap();
    assert_eq!(actual, native);
    assert_eq!(raw.len(), 1);
    assert_eq!(raw.pop_front().unwrap().bytes, p.bytes);
    assert!(
        wire::next_packet(
            &mut BitReadStream::new(BitReadBuffer::new(&bytes[..bytes.len() - 1], LittleEndian)),
            &parser
        )
        .is_err()
    );
}

#[test]
fn relay_envelope_cannot_borrow_adjacent_human_slot() {
    let mut s = state();
    let mut relay = person(1, 0, "relay");
    relay.steam = None;
    relay.human = false;
    relay.relay = true;
    s.ids.update(0, Some(0), Some(relay));
    s.ids.update(1, Some(1), Some(person(11, 1, "synthetic")));
    s.usermessage(
        1,
        payload(4, 1, 1, &["\x01\x03synthetic\x01 :  authored-looking text"]),
    );
    s.rows.flush();
    assert!(s.rows.output.is_empty());
    assert_eq!(s.counts["wire_slot_relay"], 1);
    s.usermessage(
        2,
        payload(4, 2, 1, &["\x01\x03synthetic\x01 :  sender-bound text"]),
    );
    s.rows.flush();
    assert_eq!(s.rows.output.len(), 1);
    assert_eq!(s.rows.output[0].text, "sender-bound text");
}
#[test]
fn connection_with_same_userid_but_different_account_invalidates_slot_immediately() {
    let s = Rc::new(RefCell::new(state()));
    say(&s, 1, 11, "before");
    let fields = [
        ("index", GameEventValueType::Byte),
        ("userid", GameEventValueType::Short),
        ("networkid", GameEventValueType::String),
    ];
    event(
        &s,
        2,
        GameEvent::PlayerConnectClient(
            tf_demo_parser::demo::gameevent_gen::PlayerConnectClientEvent {
                index: 0,
                user_id: 11,
                name: "replacement".into(),
                network_id: "[U:1:2]".into(),
                bot: 0,
            },
        ),
        &fields,
    );
    say(&s, 2, 11, "stale identity");
    s.borrow_mut()
        .ids
        .update(0, Some(0), Some(person(11, 2, "replacement")));
    say(&s, 3, 11, "after");
    let mut s = s.borrow_mut();
    s.rows.flush();
    assert_eq!(s.rows.output.len(), 2);
    assert_ne!(s.rows.output[0].steam_id, s.rows.output[1].steam_id);
    assert_eq!(s.rows.output[0].handle, "synthetic");
}
#[test]
fn individual_identity_formats_are_bounded_and_do_not_admit_group_or_bot_ids() {
    assert_eq!(model::individual_steam("[U:1:3]"), Some(76561197960265731));
    assert_eq!(
        model::individual_steam("STEAM_0:1:1"),
        Some(76561197960265731)
    );
    assert_eq!(
        model::individual_steam("STEAM_1:1:1"),
        Some(76561197960265731)
    );
    for text in [
        "BOT",
        "[U:1:0]",
        "[U:2:3]",
        "[U:1:+3]",
        "STEAM_2:1:1",
        "STEAM_1:2:1",
        "STEAM_1:0:0",
        "STEAM_1:1:2147483648",
        "STEAM_1:1:1:1",
    ] {
        assert!(model::individual_steam(text).is_none());
    }
}
#[test]
fn presence_intervals_follow_identity_lifecycle_renames_and_exclusions() {
    let mut s = state();
    let mut p = presence::Presence::default();
    let excluded: BTreeSet<u64> = [76561197960265731].into_iter().collect();
    let mut tv = person(1, 0, "relay");
    tv.steam = None;
    tv.human = false;
    tv.relay = true;
    s.ids.update(1, Some(1), Some(tv));
    s.ids.update(2, Some(2), Some(person(12, 3, "excluded")));
    p.observe(5, &s.ids, &excluded).unwrap();
    p.observe(5, &s.ids, &excluded).unwrap();
    s.ids.people.get_mut(&0).unwrap().handle = "renamed".into();
    p.observe(10, &s.ids, &excluded).unwrap();
    s.ids.disconnect(11);
    p.observe(20, &s.ids, &excluded).unwrap();
    s.ids.update(3, Some(3), Some(person(13, 4, "late")));
    p.observe(30, &s.ids, &excluded).unwrap();
    p.finish().unwrap();
    let got: Vec<_> = p
        .intervals
        .iter()
        .map(|i| {
            (
                i.steam_id.as_str(),
                i.handle.as_str(),
                i.start_tick,
                i.end_tick,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("76561197960265729", "synthetic", 5, 5),
            ("76561197960265729", "renamed", 10, 10),
            ("76561197960265732", "late", 30, 30),
        ]
    );
    assert_eq!(p.last_tick(), Some(30));
}
