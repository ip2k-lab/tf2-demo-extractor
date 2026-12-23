import importlib.util
import hashlib
import gzip
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("validate_complete_events", Path(__file__).parents[1] / "tools" / "validate_complete_events.py")
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)


class CompleteEventValidation(unittest.TestCase):
    def check(self, records):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in records))
            return validator.validate(path)

    def test_unknown_descriptor_and_non_byte_aligned_wire(self):
        records = [
            {"record": "header", "format": "tf2-private-native-events-v1", "wire_encoding": "hex-lsb-first-with-bit-length", "source": {"sha256": "a" * 64, "parser_revision": "b" * 64, "map": "synthetic_map"}},
            {"record": "event", "source_ordinal": 1, "demo_tick": 42, "native_id": 17, "descriptor": None, "resolution": "descriptor_unavailable", "coordinate": {"packet_index": 3, "message_index": 2, "packet_start_bit": 100, "packet_end_bit": 200}, "wire": {"bit_length": 12, "hex": "110a"}, "decoded": None},
            {"record": "summary", "complete": True, "last_certain_tick": None, "observed_events": 1, "inventory": {"outer_commands": {}, "network_messages": {}, "usermessage_types": {}, "created_string_tables": {}, "entity_updates": {}}},
        ]
        self.assertEqual(self.check(records), 1)
        duplicate = dict(records[1], source_ordinal=2)
        duplicated_records = [records[0], records[1], duplicate, dict(records[2], observed_events=2)]
        with self.assertRaisesRegex(ValueError, "coordinate order"):
            self.check(duplicated_records)
        records[1]["wire"]["hex"] = "11fa"
        with self.assertRaisesRegex(ValueError, "padding"):
            self.check(records)

    def test_incomplete_stream_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, "missing summary"):
            self.check([{"record": "header", "format": "tf2-private-native-events-v1", "wire_encoding": "hex-lsb-first-with-bit-length", "source": {"sha256": "a" * 64, "parser_revision": "b" * 64, "map": "synthetic_map"}}])

    def test_descriptor_fingerprint_detects_tampering(self):
        native = {"id": 7, "name": "test", "fields": [{"name": "value", "kind": "Byte"}]}
        digest = hashlib.sha256(json.dumps(native, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        records = [
            {"record": "header", "format": "tf2-private-native-events-v1", "wire_encoding": "hex-lsb-first-with-bit-length", "source": {"sha256": "a" * 64, "parser_revision": "b" * 64, "map": "synthetic_map"}},
            {"record": "descriptor", "descriptor": digest, "native": native},
            {"record": "summary", "complete": True, "last_certain_tick": None, "observed_events": 0, "inventory": {"outer_commands": {}, "network_messages": {}, "usermessage_types": {}, "created_string_tables": {}, "entity_updates": {}}},
        ]
        self.assertEqual(self.check(records), 0)
        native["fields"][0]["name"] = "other"
        with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
            self.check(records)

    def test_duplicate_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text('{"record":"header","record":"summary"}\n')
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                validator.validate(path)

    def test_truncated_gzip_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.gz"
            rows = [
                {"record": "header", "format": "tf2-private-native-events-v1", "wire_encoding": "hex-lsb-first-with-bit-length", "source": {"sha256": "a" * 64, "parser_revision": "b" * 64, "map": "synthetic_map"}},
                {"record": "summary", "complete": True, "last_certain_tick": None, "observed_events": 0, "inventory": {"outer_commands": {}, "network_messages": {}, "usermessage_types": {}, "created_string_tables": {}, "entity_updates": {}}},
            ]
            path.write_bytes(gzip.compress("".join(json.dumps(row) + "\n" for row in rows).encode())[:-4])
            with self.assertRaises((EOFError, OSError)):
                validator.validate(path)

    def test_unknown_user_message_source_interval_is_bounded(self):
        records = [
            {"record": "header", "format": "tf2-private-native-events-v1", "wire_encoding": "hex-lsb-first-with-bit-length", "source": {"sha256": "a" * 64, "parser_revision": "b" * 64, "map": "synthetic_map"}},
            {"record": "source_message", "demo_tick": 42, "coordinate": {"packet_index": 3, "message_index": 2, "packet_start_bit": 100, "packet_end_bit": 200}, "message_kind": "UserMessage", "message_start_bit": 120, "message_end_bit": 180, "metadata": {"type_id": 251, "parser_unknown": True}},
            {"record": "summary", "complete": True, "last_certain_tick": None, "observed_events": 0, "inventory": {"outer_commands": {}, "network_messages": {}, "usermessage_types": {}, "created_string_tables": {}, "entity_updates": {}}},
        ]
        self.assertEqual(self.check(records), 0)
        records[1]["message_end_bit"] = 201
        with self.assertRaisesRegex(ValueError, "message interval"):
            self.check(records)


if __name__ == "__main__":
    unittest.main()
