import argparse
import hmac
import json
from pathlib import Path
import re
import socket
import sqlite3
import time

from telemetry_protocol import DEVICES, FIELDS, read_key, sign


def check(message, keys, received_ms):
    if not isinstance(message, dict):
        return "bad_schema"
    if "tag" not in message:
        return "missing_tag"
    if message.keys() != set(FIELDS) | {"tag"}:
        return "bad_schema"
    device, seq = message["device"], message["seq"]
    sent_at, temp = message["sent_at"], message["temp_c"]
    if (
        not isinstance(device, str) or type(seq) is not int or not 1 <= seq < 2**63
        or type(sent_at) is not int or type(temp) not in (int, float)
        or not -50 <= temp <= 150
    ):
        return "bad_schema"
    if device not in keys:
        return "unknown_device"
    tag = message["tag"]
    if not isinstance(tag, str) or not re.fullmatch(r"[0-9a-f]{64}", tag):
        return "bad_tag_format"
    if not hmac.compare_digest(sign(message, keys[device]), tag):
        return "bad_hmac"
    age_ms = received_ms - sent_at
    if age_ms > 30_000:
        return "stale_timestamp"
    if age_ms < -2_000:
        return "future_timestamp"
    return None


def accept_sequence(state, device, seq):
    with state:
        update = state.execute(
            "INSERT INTO seen VALUES (?, ?) ON CONFLICT(device) DO UPDATE "
            "SET seq = excluded.seq WHERE excluded.seq > seen.seq",
            (device, seq),
        )
    return update.rowcount == 1


def main():
    parser = argparse.ArgumentParser(description="Authenticated UDP gateway")
    parser.add_argument("--private-dir", required=True, type=Path)
    parser.add_argument("--log", required=True, type=Path)
    args = parser.parse_args()
    keys = {device: read_key(args.private_dir / f"{device}.key") for device in DEVICES}
    with sqlite3.connect(args.private_dir / "gateway.sqlite") as state, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gateway, \
            args.log.open("a", encoding="utf-8", buffering=1) as log:
        state.execute("CREATE TABLE IF NOT EXISTS seen (device TEXT PRIMARY KEY, seq INTEGER NOT NULL)")
        gateway.bind(("10.0.0.2", 56830))
        print("HMAC GATEWAY READY on 10.0.0.2:56830", flush=True)
        while True:
            wire, source = gateway.recvfrom(65535)
            received_ms = time.time_ns() // 1_000_000
            started = time.perf_counter_ns()
            message = {}
            reason = "oversized_message"
            if len(wire) <= 4096:
                try:
                    message = json.loads(wire.decode("utf-8"))
                    reason = check(message, keys, received_ms)
                except (UnicodeError, ValueError, RecursionError):
                    reason = "invalid_json"
            verify_ns = time.perf_counter_ns() - started
            if reason is None and not accept_sequence(state, message["device"], message["seq"]):
                reason = "old_or_repeated_sequence"
            record = {
                "received_ms": received_ms, "src_ip": source[0],
                "wire_bytes": len(wire), "verification_ns": verify_ns,
                "decision": "accepted" if reason is None else "rejected",
                "reason": reason,
            }
            if reason is None:
                record.update({field: message[field] for field in FIELDS})
                record["latency_ms"] = received_ms - message["sent_at"]
            line = json.dumps(record, sort_keys=True)
            log.write(line + "\n")
            print(line, flush=True)


if __name__ == "__main__":
    main()
