#!/usr/bin/env python3
"""Stream a private native-event extraction into a sealed gzip artifact."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import validate_complete_events


def digest_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


STDERR_TAIL_BYTES = 1024
STDERR_TAIL_CHARS = 160


def stderr_tail(errfile):
    """Bounded read of the extractor's stderr: the first 'Error:' line (if any) and the last line.

    'note:' lines (a Rust panic's RUST_BACKTRACE hint) are dropped. Collapsed, 160 characters at most.
    """
    size = errfile.seek(0, os.SEEK_END)
    errfile.seek(max(0, size - STDERR_TAIL_BYTES))
    text = errfile.read().decode('utf-8', 'replace')
    lines = [' '.join(line.split()) for line in text.splitlines() if line.strip()]
    lines = [line for line in lines if not line.startswith('note:')]
    if not lines:
        return ''
    first = next((line for line in lines if line.startswith('Error:')), None)
    if first is None or first == lines[-1]:
        return lines[-1][-STDERR_TAIL_CHARS:]
    head = first[:STDERR_TAIL_CHARS // 2]
    return head + ' | ' + lines[-1][-(STDERR_TAIL_CHARS - len(head) - 3):]


def archive(binary, demo, output, allow_truncated=False, expected_demo_sha=None, expected_binary_sha=None):
    output = Path(output)
    receipt = output.with_name(output.name + ".receipt.json")
    if output.exists() or receipt.exists():
        raise FileExistsError("artifact or receipt already exists")
    binary_sha = digest_file(binary)
    demo_sha = digest_file(demo)
    if expected_demo_sha is not None and demo_sha != expected_demo_sha:
        raise ValueError('demo digest mismatch')
    if expected_binary_sha is not None and binary_sha != expected_binary_sha:
        raise ValueError('extractor digest mismatch')
    stage_paths = []
    committed_artifact = False
    completed = False
    artifact_inode = None
    process = None
    # stderr goes to a file, not a pipe: stdout is streamed to completion first, and an
    # undrained stderr pipe would stall a chatty extractor at 64 KiB. Only a bounded tail is read.
    errfile = tempfile.TemporaryFile()
    try:
        fd, name = tempfile.mkstemp(prefix=".native-events-", dir=output.parent)
        stage = Path(name)
        stage_paths.append(stage)
        command = [str(binary), str(demo), "--parser-revision", binary_sha, "--private-complete-events", "-"]
        if allow_truncated:
            command.append("--allow-truncated")
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errfile)
        except BaseException:
            os.close(fd)
            raise
        try:
            with os.fdopen(fd, "wb") as raw:
                with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
                    shutil.copyfileobj(process.stdout, compressed, 1024 * 1024)
                raw.flush()
                os.fsync(raw.fileno())
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            process.stdout.close()
        returncode = process.wait()
        if returncode < 0:
            raise RuntimeError('event extractor terminated by signal')
        if returncode != 0:
            tail = stderr_tail(errfile)
            raise ValueError("event extractor failed" + (": " + tail if tail else ""))
        count = validate_complete_events.validate(stage)
        with gzip.open(stage, "rb") as source:
            header = json.loads(source.readline(), object_pairs_hook=validate_complete_events.unique_object)
            summary = None
            for line in source:
                row = json.loads(line, object_pairs_hook=validate_complete_events.unique_object)
                if row.get("record") == "summary":
                    summary = row
        if header["source"]["sha256"] != demo_sha or header["source"]["parser_revision"] != binary_sha:
            raise ValueError("source or executable digest mismatch")
        if digest_file(demo) != demo_sha or digest_file(binary) != binary_sha:
            raise ValueError("input changed during extraction")
        info = {"format": "tf2-private-native-events-receipt-v1", "demo_sha256": demo_sha,
                "extractor_sha256": binary_sha, "gzip_sha256": digest_file(stage),
                "gzip_bytes": stage.stat().st_size, "events": count,
                "complete": summary["complete"], "last_certain_tick": summary["last_certain_tick"]}
        receipt_fd, receipt_name = tempfile.mkstemp(prefix=".native-events-receipt-", dir=output.parent)
        receipt_stage = Path(receipt_name)
        stage_paths.append(receipt_stage)
        with os.fdopen(receipt_fd, "w", encoding="utf-8") as target:
            json.dump(info, target, separators=(",", ":"))
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        artifact_inode = stage.stat().st_ino
        os.link(stage, output)
        committed_artifact = True
        os.link(receipt_stage, receipt)  # The receipt is the commit marker.
        completed = True
        directory = os.open(output.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        errfile.close()
        if committed_artifact and not completed:
            try:
                if output.stat().st_ino == artifact_inode:
                    output.unlink()
            except FileNotFoundError:
                pass
        for path in stage_paths:
            path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--demo", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--allow-truncated", action="store_true")
    args = parser.parse_args()
    try:
        archive(args.binary, args.demo, args.output, args.allow_truncated)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, EOFError) as exc:
        parser.exit(1, f"private event archive failed: {exc}\n")


if __name__ == "__main__":
    main()
