#!/usr/bin/env python3
"""Validate the private native-event stream without exposing its contents."""
import argparse
import gzip
import hashlib
import json
import re

HEX = re.compile(r"(?:[0-9a-f]{2})*\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON key")
        value[key] = item
    return value


def open_records(path):
    with open(path, "rb") as source:
        compressed = source.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rb") if compressed else open(path, "rb")


def validate(path):
    descriptors = {}
    ordinal = 0
    previous_coordinate = None
    state = "header"
    with open_records(path) as source:
        for number, raw in enumerate(iter(lambda: source.readline(1024 * 1024 + 1), b""), 1):
            require(len(raw) <= 1024 * 1024, f"line {number}: record too large")
            require(raw.endswith(b"\n"), f"line {number}: incomplete line")
            record = json.loads(raw, object_pairs_hook=unique_object)
            require(isinstance(record, dict), f"line {number}: not an object")
            kind = record.get("record")
            if state == "header":
                require(kind == "header" and record.get("format") == "tf2-private-native-events-v1", "invalid header")
                require(record.get("wire_encoding") == "hex-lsb-first-with-bit-length", "invalid wire encoding")
                require(SHA.fullmatch(record.get("source", {}).get("sha256", "")) is not None, "invalid source digest")
                require(SHA.fullmatch(record.get("source", {}).get("parser_revision", "")) is not None, "invalid parser digest")
                require(isinstance(record.get("source", {}).get("map"), str), "invalid map")
                state = "body"
            elif state == "body" and kind == "descriptor":
                digest = record.get("descriptor")
                require(isinstance(digest, str) and SHA.fullmatch(digest), "invalid descriptor")
                native = record.get("native")
                require(isinstance(native, dict) and type(native.get("id")) is int and isinstance(native.get("name"), str) and isinstance(native.get("fields"), list), "invalid descriptor definition")
                for field in native["fields"]:
                    require(isinstance(field, dict) and isinstance(field.get("name"), str) and field.get("kind") in ("String", "Float", "Long", "Short", "Byte", "Boolean", "Local"), "invalid descriptor field")
                canonical = {"id": native["id"], "name": native["name"], "fields": [{"name": field["name"], "kind": field["kind"]} for field in native["fields"]]}
                encoded = json.dumps(canonical, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                require(hashlib.sha256(encoded).hexdigest() == digest, "descriptor fingerprint mismatch")
                require(digest not in descriptors or descriptors[digest] == native, "descriptor collision")
                descriptors[digest] = native
            elif state == "body" and kind == "event":
                ordinal += 1
                require(type(record.get("source_ordinal")) is int and record["source_ordinal"] == ordinal, "event order mismatch")
                require(type(record.get("demo_tick")) is int and 0 <= record["demo_tick"] <= 0xffffffff, "invalid tick")
                require(type(record.get("native_id")) is int and 0 <= record["native_id"] < 512, "invalid native id")
                coordinate = record.get("coordinate")
                require(isinstance(coordinate, dict) and set(coordinate) == {"packet_index", "message_index", "packet_start_bit", "packet_end_bit"}, "invalid coordinate")
                require(all(type(coordinate[key]) is int and coordinate[key] >= 1 for key in ("packet_index", "message_index")), "invalid coordinate index")
                require(all(type(coordinate[key]) is int and coordinate[key] >= 0 for key in ("packet_start_bit", "packet_end_bit")) and coordinate["packet_start_bit"] < coordinate["packet_end_bit"], "invalid packet offsets")
                position = (coordinate["packet_index"], coordinate["message_index"])
                require(previous_coordinate is None or position > previous_coordinate, "event coordinate order mismatch")
                previous_coordinate = position
                wire = record.get("wire")
                require(isinstance(wire, dict), "missing wire")
                bits, data = wire.get("bit_length"), wire.get("hex")
                require(type(bits) is int and 9 <= bits <= 2047 and isinstance(data, str) and HEX.fullmatch(data), "invalid wire")
                require(len(data) == ((bits + 7) // 8) * 2, "wire length mismatch")
                require(int.from_bytes(bytes.fromhex(data[:4]), "little") & 0x1ff == record["native_id"], "wire id mismatch")
                if bits % 8:
                    require(int(data[-2:], 16) >> (bits % 8) == 0, "nonzero padding")
                descriptor = record.get("descriptor")
                if descriptor is None:
                    require(record.get("resolution") == "descriptor_unavailable" and record.get("decoded") is None, "invalid unknown descriptor")
                else:
                    require(descriptor in descriptors, "descriptor not previously recorded")
                    native = descriptors[descriptor]
                    require(native["id"] == record["native_id"], "descriptor id mismatch")
                    decoded = record.get("decoded")
                    if record.get("resolution") == "malformed_payload":
                        require(decoded is None, "invalid malformed payload")
                    else:
                        require(isinstance(decoded, list) and len(decoded) == len(native["fields"]), "missing decoded fields")
                        for index, (field, expected) in enumerate(zip(decoded, native["fields"])):
                            require(isinstance(field, dict) and field.get("field_index") == index and field.get("name") == expected["name"] and field.get("type") == expected["kind"], "decoded descriptor mismatch")
                            value = field.get("recorded")
                            require(isinstance(value, dict), "invalid typed value")
                            kind = field["type"]
                            if kind == "String":
                                require(set(value) == {"bytes_hex"} and isinstance(value["bytes_hex"], str) and HEX.fullmatch(value["bytes_hex"]), "invalid string bytes")
                            elif kind == "Float":
                                require(set(value) == {"ieee754_bits_hex"} and isinstance(value["ieee754_bits_hex"], str) and re.fullmatch(r"[0-9a-f]{8}", value["ieee754_bits_hex"]), "invalid float bits")
                            elif kind == "Local":
                                require(not value, "invalid local value")
                            else:
                                require(set(value) == {"value"}, "invalid primitive")
                                v = value["value"]
                                require(type(v) is bool if kind == "Boolean" else type(v) is int and 0 <= v < {"Byte": 256, "Short": 65536, "Long": 4294967296}[kind], "invalid primitive value")
            elif state == "body" and kind == "source_message":
                require(record.get("message_kind") in ("UserMessage", "CreateStringTable", "UpdateStringTable", "PacketEntities"), "invalid source message kind")
                coordinate = record.get("coordinate")
                require(isinstance(coordinate, dict) and set(coordinate) == {"packet_index", "message_index", "packet_start_bit", "packet_end_bit"}, "invalid source coordinate")
                require(all(type(coordinate[key]) is int and coordinate[key] > 0 for key in ("packet_index", "message_index")), "invalid source coordinate index")
                require(all(type(coordinate[key]) is int and coordinate[key] >= 0 for key in ("packet_start_bit", "packet_end_bit")), "invalid source packet offsets")
                start, end = record.get("message_start_bit"), record.get("message_end_bit")
                require(type(start) is int and type(end) is int and coordinate["packet_start_bit"] <= start and start + 6 <= end <= coordinate["packet_end_bit"], "invalid source message interval")
                require(type(record.get("demo_tick")) is int and 0 <= record["demo_tick"] <= 0xffffffff and isinstance(record.get("metadata"), dict), "invalid source message metadata")
                position = (coordinate["packet_index"], coordinate["message_index"])
                require(previous_coordinate is None or position > previous_coordinate, "source coordinate order mismatch")
                previous_coordinate = position
            elif state == "body" and kind == "source_command":
                require(record.get("command_kind") == "StringTables", "invalid source command kind")
                require(type(record.get("packet_index")) is int and record["packet_index"] > 0, "invalid source command index")
                require(type(record.get("demo_tick")) is int and 0 <= record["demo_tick"] <= 0xffffffff, "invalid source command tick")
                require(type(record.get("packet_start_bit")) is int and type(record.get("packet_end_bit")) is int and 0 <= record["packet_start_bit"] < record["packet_end_bit"], "invalid source command interval")
                position = (record["packet_index"], 0)
                require(previous_coordinate is None or position > previous_coordinate, "source command order mismatch")
                previous_coordinate = position
            elif state == "body" and kind == "summary":
                require(type(record.get("complete")) is bool and record.get("observed_events") == ordinal, "invalid summary")
                inventory = record.get("inventory")
                require(isinstance(inventory, dict) and set(inventory) == {"outer_commands", "network_messages", "usermessage_types", "created_string_tables", "entity_updates"}, "invalid inventory")
                for counts in inventory.values():
                    require(isinstance(counts, dict) and all(isinstance(k, str) and type(v) is int and v >= 0 for k, v in counts.items()), "invalid inventory counts")
                tick = record.get("last_certain_tick")
                require((record["complete"] and tick is None) or (not record["complete"] and type(tick) is int and 0 <= tick <= 0xffffffff), "invalid finality")
                state = "done"
            else:
                raise ValueError(f"line {number}: unexpected record")
    require(state == "done", "missing summary")
    return ordinal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    args = parser.parse_args()
    try:
        count = validate(args.path)
    except (OSError, ValueError, TypeError, EOFError, json.JSONDecodeError) as exc:
        parser.exit(1, f"invalid private event log: {exc}\n")
    print(json.dumps({"ok": True, "events": count}))


if __name__ == "__main__":
    main()
