#!/usr/bin/env python3
"""Join private native-event coordinates to an existing tf2-order witness."""
import argparse
import hashlib
import heapq
import json
import os
from pathlib import Path

import validate_complete_events


def digest_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def position(row):
    coordinate = row["coordinate"]
    return coordinate["packet_index"], coordinate["message_index"]


def link(events_path, order_path, output_path, event_sha, order_sha):
    require = validate_complete_events.require
    require(digest_file(events_path) == event_sha, "event digest mismatch")
    require(digest_file(order_path) == order_sha, "order digest mismatch")
    event_count = validate_complete_events.validate(events_path)
    with open(order_path, "rb") as source:
        data = source.read(64 * 1024 * 1024 + 1)
    require(len(data) <= 64 * 1024 * 1024, "order witness too large")
    order = json.loads(data, object_pairs_hook=validate_complete_events.unique_object)
    require(order.get("schema_version") == 1 and isinstance(order.get("entries"), list), "invalid order witness")
    require(order.get("coordinate_basis") == "one_based_outer_command_and_non_nop_message_vector", "incompatible coordinate basis")
    witnesses = order["entries"]
    last = (0, 0)
    for row in witnesses:
        require(row.get("family") in ("voice", "chat", "native", "gameplay"), "invalid witness family")
        require(isinstance(row.get("id"), str) and row["id"], "invalid witness ID")
        coordinate = row.get("coordinate")
        require(isinstance(coordinate, dict), "invalid witness coordinate")
        for key in ("packet_index", "message_index", "demo_tick", "packet_start_bit", "packet_end_bit"):
            require(type(coordinate.get(key)) is int and coordinate[key] >= 0, "invalid witness coordinate")
        here = position(row)
        require(here >= last and min(here) > 0, "witness order mismatch")
        last = here

    def native_rows(source):
        for line in source:
            row = json.loads(line, object_pairs_hook=validate_complete_events.unique_object)
            if row.get("record") == "event":
                yield {"family": "complete_native", "id": str(row["source_ordinal"]),
                       "coordinate": dict(row["coordinate"], demo_tick=row["demo_tick"]),
                       "basis": "native_message"}

    def witness_rows():
        for row in witnesses:
            yield {key: row[key] for key in ("family", "id", "coordinate", "basis")}

    output = Path(output_path)
    created = False
    try:
        with validate_complete_events.open_records(events_path) as source:
            header = json.loads(source.readline(), object_pairs_hook=validate_complete_events.unique_object)
            require(header["source"]["sha256"] == order.get("demo_sha256"), "demo digest mismatch")
            # Validate summary finality separately without loading event bodies into memory.
            summary = None
            for line in source:
                row = json.loads(line, object_pairs_hook=validate_complete_events.unique_object)
                if row.get("record") == "summary":
                    summary = row
            require(summary is not None, "missing event summary")
            require(order.get("completeness") == ("complete" if summary["complete"] else "truncated"), "completeness mismatch")
            require(order.get("last_certain_tick") == summary["last_certain_tick"], "prefix boundary mismatch")
            source.seek(0)
            fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            with os.fdopen(fd, "w", encoding="utf-8") as target:
                def write(row):
                    target.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
                write({"record": "header", "format": "tf2-private-linked-order-v1", "demo_sha256": order["demo_sha256"],
                       "events_sha256": event_sha, "order_sha256": order_sha,
                       "completeness": order["completeness"], "last_certain_tick": order["last_certain_tick"],
                       "basis": "packet_and_message_order_not_acoustic_start"})
                previous = None
                for ordinal, row in enumerate(heapq.merge(native_rows(source), witness_rows(), key=position), 1):
                    coordinate = row["coordinate"]
                    if previous and coordinate["packet_index"] == previous["packet_index"]:
                        require((coordinate["packet_start_bit"], coordinate["packet_end_bit"], coordinate["demo_tick"]) ==
                                (previous["packet_start_bit"], previous["packet_end_bit"], previous["demo_tick"]), "packet witness mismatch")
                    write({"record": "position", "ordinal": ordinal, **row})
                    previous = coordinate
                write({"record": "summary", "native_events": event_count, "other_witnesses": len(witnesses)})
                target.flush()
                os.fsync(target.fileno())
        require(digest_file(events_path) == event_sha and digest_file(order_path) == order_sha, "input changed during linkage")
    except BaseException:
        if created:
            output.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True)
    parser.add_argument("--order", required=True)
    parser.add_argument("--event-sha256", required=True)
    parser.add_argument("--order-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        link(args.events, args.order, args.output, args.event_sha256, args.order_sha256)
    except (OSError, ValueError, TypeError, KeyError, EOFError) as exc:
        parser.exit(1, f"private order linkage failed: {exc}\n")


if __name__ == "__main__":
    main()
