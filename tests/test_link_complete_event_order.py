import hashlib
import gzip
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

tools = Path(__file__).parents[1] / "tools"
sys.path.insert(0, str(tools))
spec = importlib.util.spec_from_file_location("link_complete_event_order", tools / "link_complete_event_order.py")
linker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linker)


class LinkedOrder(unittest.TestCase):
    def test_shared_timeline_and_mismatched_source(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            events, order, output = (base / name for name in ("events", "order", "linked"))
            coord = {"packet_index": 3, "message_index": 2, "packet_start_bit": 100, "packet_end_bit": 200}
            rows = [
                {"record": "header", "format": "tf2-private-native-events-v1", "wire_encoding": "hex-lsb-first-with-bit-length", "source": {"sha256": "a" * 64, "parser_revision": "b" * 64, "map": "test"}},
                {"record": "event", "source_ordinal": 1, "demo_tick": 42, "native_id": 17, "descriptor": None, "resolution": "descriptor_unavailable", "coordinate": coord, "wire": {"bit_length": 12, "hex": "110a"}, "decoded": None},
                {"record": "summary", "complete": True, "last_certain_tick": None, "observed_events": 1, "inventory": {"outer_commands": {}, "network_messages": {}, "usermessage_types": {}, "created_string_tables": {}, "entity_updates": {}}},
            ]
            events.write_text("".join(json.dumps(row) + "\n" for row in rows))
            witness = {"schema_version": 1, "demo_sha256": "a" * 64, "completeness": "complete", "last_certain_tick": None,
                       "coordinate_basis": "one_based_outer_command_and_non_nop_message_vector", "entries": [
                           {"family": "voice", "id": "voice1", "basis": "packet_arrival_not_speech_onset", "coordinate": dict(coord, message_index=1, demo_tick=42)},
                           {"family": "chat", "id": "chat1", "basis": "native_message", "coordinate": dict(coord, message_index=2, demo_tick=42)},
                       ]}
            order.write_text(json.dumps(witness))
            sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
            linker.link(events, order, output, sha(events), sha(order))
            linked = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual([row["family"] for row in linked[1:-1]], ["voice", "complete_native", "chat"])
            self.assertEqual(os.stat(output).st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                linker.link(events, order, output, sha(events), sha(order))
            compressed = base / "events.gz"
            compressed.write_bytes(gzip.compress(events.read_bytes()))
            linker.link(compressed, order, base / "linked-gzip", sha(compressed), sha(order))
            self.assertEqual(len((base / "linked-gzip").read_text().splitlines()), len(linked))
            witness["demo_sha256"] = "c" * 64
            order.write_text(json.dumps(witness))
            with self.assertRaisesRegex(ValueError, "demo digest mismatch"):
                linker.link(events, order, base / "bad", sha(events), sha(order))
            self.assertFalse((base / "bad").exists())


if __name__ == "__main__":
    unittest.main()
