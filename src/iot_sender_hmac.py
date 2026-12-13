import argparse
import json
from pathlib import Path
import socket
import sqlite3
import time

from telemetry_protocol import DEVICES, read_key, sign


def main():
    parser = argparse.ArgumentParser(description="Authenticated IoT sensor")
    parser.add_argument("--device", required=True, choices=DEVICES)
    parser.add_argument("--private-dir", required=True, type=Path)
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--interval", type=float, default=0.4)
    parser.add_argument("--temp", type=float, default=22)
    args = parser.parse_args()
    if not (1 <= args.count <= 100 and 0.01 <= args.interval <= 5):
        parser.error("count must be 1..100 and interval 0.01..5 seconds")
    if not -50 <= args.temp <= 150:
        parser.error("temperature must be between -50 and 150")

    key = read_key(args.private_dir / f"{args.device}.key")
    with sqlite3.connect(args.private_dir / f"{args.device}.sqlite") as state, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        state.execute("CREATE TABLE IF NOT EXISTS counter (id INTEGER PRIMARY KEY, seq INTEGER NOT NULL)")
        for _ in range(args.count):
            with state:
                cursor = state.execute(
                    "INSERT INTO counter VALUES (1, 1) "
                    "ON CONFLICT(id) DO UPDATE SET seq = seq + 1 RETURNING seq"
                )
                sequence = cursor.fetchone()[0]
                cursor.close()
            message = {
                "device": args.device, "seq": sequence,
                "sent_at": time.time_ns() // 1_000_000, "temp_c": args.temp,
            }
            message["tag"] = sign(message, key)
            wire = json.dumps(message, separators=(",", ":"), allow_nan=False).encode("utf-8")
            sender.sendto(wire, ("10.0.0.2", 56830))
            print(f"SENT {args.device} seq={sequence} bytes={len(wire)}", flush=True)
            time.sleep(args.interval)


if __name__ == "__main__":
    main()
