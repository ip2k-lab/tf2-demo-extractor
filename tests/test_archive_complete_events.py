import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

tools = Path(__file__).parents[1] / "tools"
sys.path.insert(0, str(tools))
spec = importlib.util.spec_from_file_location("archive_complete_events", tools / "archive_complete_events.py")
archiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archiver)


class ArchiveEvents(unittest.TestCase):
    def test_signal_is_not_reported_as_a_decode_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            demo, binary, output = (base / name for name in ('demo', 'extractor', 'events.jsonl.gz'))
            demo.write_bytes(b'demo')
            binary.write_text('#!/bin/sh\nkill -KILL $$\n')
            binary.chmod(0o700)
            with self.assertRaisesRegex(RuntimeError, 'terminated by signal'):
                archiver.archive(binary, demo, output)
            self.assertEqual(sorted(p.name for p in base.iterdir()), ['demo', 'extractor'])

    def test_source_key_mismatch_stops_before_extractor_and_seal(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            demo, binary, output = (base / name for name in ('demo', 'extractor', 'events.jsonl.gz'))
            demo.write_bytes(b'wrong source')
            binary.write_text('#!/bin/sh\nexit 1\n')
            binary.chmod(0o700)
            with self.assertRaisesRegex(ValueError, 'demo digest mismatch'):
                archiver.archive(binary, demo, output, expected_demo_sha='a' * 64)
            self.assertEqual(sorted(p.name for p in base.iterdir()), ['demo', 'extractor'])

    def test_streamed_gzip_is_validated_and_receipted(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            demo, binary, output = (base / name for name in ("demo", "extractor", "events.jsonl.gz"))
            demo.write_bytes(b"synthetic demo")
            binary.write_text('''#!/usr/bin/env python3
import hashlib,json,sys
source=hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest()
revision=sys.argv[sys.argv.index("--parser-revision")+1]
print(json.dumps({"record":"header","format":"tf2-private-native-events-v1","wire_encoding":"hex-lsb-first-with-bit-length","source":{"sha256":source,"parser_revision":revision,"map":"synthetic"}}))
print(json.dumps({"record":"summary","complete":True,"last_certain_tick":None,"observed_events":0,"inventory":{"outer_commands":{},"network_messages":{},"usermessage_types":{},"created_string_tables":{},"entity_updates":{}}}))
''')
            binary.chmod(0o700)
            archiver.archive(binary, demo, output)
            receipt = output.with_name(output.name + ".receipt.json")
            proof = json.loads(receipt.read_text())
            self.assertEqual(proof["gzip_sha256"], hashlib.sha256(output.read_bytes()).hexdigest())
            self.assertEqual(proof["demo_sha256"], hashlib.sha256(demo.read_bytes()).hexdigest())
            self.assertTrue(proof["complete"])
            self.assertEqual(os.stat(output).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(receipt).st_mode & 0o777, 0o600)
            with gzip.open(output, "rt") as source:
                self.assertEqual(json.loads(source.readline())["record"], "header")
            with self.assertRaises(FileExistsError):
                archiver.archive(binary, demo, output)
            self.assertEqual(sorted(p.name for p in base.iterdir()), ["demo", "events.jsonl.gz", "events.jsonl.gz.receipt.json", "extractor"])

    def test_failed_extractor_leaves_no_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            demo, binary, output = (base / name for name in ("demo", "extractor", "events.jsonl.gz"))
            demo.write_bytes(b"demo")
            binary.write_text("#!/bin/sh\nprintf bad\nexit 1\n")
            binary.chmod(0o700)
            with self.assertRaisesRegex(ValueError, "extractor failed"):
                archiver.archive(binary, demo, output)
            self.assertEqual(sorted(p.name for p in base.iterdir()), ["demo", "extractor"])


if __name__ == "__main__":
    unittest.main()
