import json
from pathlib import Path
import sqlite3

from iot_gateway_hmac import accept_sequence, check
from telemetry_protocol import sign


NOW_MS = 1_800_000_000_000
KEYS = {"sensor-A": b"\x01" * 32, "sensor-B": b"\x02" * 32}


def signed(device, seq, sent_at=NOW_MS, key=None):
    message = {"device": device, "seq": seq, "sent_at": sent_at, "temp_c": 22.0}
    message["tag"] = sign(message, KEYS[device] if key is None else key)
    return message


def main():
    valid_a = signed("sensor-A", 5)
    valid_b = signed("sensor-B", 1)
    no_tag = signed("sensor-A", 6)
    no_tag.pop("tag")
    cases = [
        ("valid_sensor_a", valid_a, "accepted"),
        ("valid_sensor_b", valid_b, "accepted"),
        ("changed_reading", dict(signed("sensor-A", 6), temp_c=24.0), "bad_hmac"),
        ("wrong_key", signed("sensor-A", 6, key=KEYS["sensor-B"]), "bad_hmac"),
        ("missing_tag", no_tag, "missing_tag"),
        ("repeated_message", valid_a, "old_or_repeated_sequence"),
        ("stale_timestamp", signed("sensor-A", 6, NOW_MS - 31_000), "stale_timestamp"),
        ("reset_sequence_to_one", signed("sensor-A", 1), "old_or_repeated_sequence"),
        ("valid_sequence_continues", signed("sensor-A", 6), "accepted"),
    ]
    destination = Path.home() / "rss-capstone" / "evidence" / "hmac-rejection-tests.jsonl"
    all_passed = True
    with sqlite3.connect(":memory:") as state, destination.open("w", encoding="utf-8") as log:
        state.execute("CREATE TABLE seen (device TEXT PRIMARY KEY, seq INTEGER NOT NULL)")
        for name, message, expected in cases:
            actual = check(message, KEYS, NOW_MS)
            if actual is None:
                accepted = accept_sequence(state, message["device"], message["seq"])
                actual = "accepted" if accepted else "old_or_repeated_sequence"
            passed = actual == expected
            all_passed = all_passed and passed
            line = json.dumps({
                "test": name, "device": message["device"], "seq": message["seq"],
                "expected": expected, "actual": actual, "passed": passed,
            }, sort_keys=True)
            log.write(line + "\n")
            print(line)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
