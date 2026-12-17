"""Prepare isolated demo state and print concise, evidence-based output."""

import argparse
import csv
import json
from pathlib import Path
from secrets import token_hex
import subprocess
import sys
from tempfile import TemporaryDirectory

from final_checks import verify_gateway_log
from telemetry_protocol import DEVICES


def create_keys(run):
    private = run / "private"
    private.mkdir(mode=0o700)
    for device in DEVICES:
        key = private / f"{device}.key"
        with key.open("x", encoding="ascii") as output:
            output.write(token_hex(32) + "\n")
        key.chmod(0o600)


def show_gateway(run):
    with (run / "gateway.jsonl").open(encoding="utf-8") as readings:
        records = [json.loads(line) for line in readings]
    print("LIVE GATEWAY LOG")
    accepted = 0
    for device in DEVICES:
        sequences = [row["seq"] for row in records
                     if row["decision"] == "accepted" and row["device"] == device]
        accepted += len(sequences)
        print(f"{device}: {len(sequences)} accepted, sequences {sequences}")
    rejected = sum(row["decision"] == "rejected" for row in records)
    print(f"Total: {accepted} accepted, {rejected} rejected")


def show_tests(run):
    console = run / "fixture-console.log"
    with TemporaryDirectory(dir=run) as fixture, console.open("w", encoding="utf-8") as output:
        # The child closes the gateway database before removing the fixture directory.
        subprocess.run(
            [sys.executable, __file__, "gateway-fixtures", str(run), "--fixture-dir", fixture],
            stdout=output, check=True,
        )
    summary = json.loads((run / "hmac-gateway-fixtures-summary.json").read_text())
    print("GATEWAY LOGGING TEST: SYNTHETIC INPUTS")
    for case in summary["cases"]:
        reason = case["logged_reason"] or "accepted"
        print(f"{case['case']:<26} {reason:<26} {'PASS' if case['passed'] else 'FAIL'}")
    print(f"Passed: {summary['passed']}/{summary['total']}")


def show_results(results):
    print("SAVED MININET BENCHMARK RESULTS")
    print(f"{'Run':<10} {'Accepted':>8} {'PCAP':>5} {'UDP B':>7} {'Valid us':>9} {'Delay ms':>9}")
    with (results / "benchmark-summary.csv").open(newline="", encoding="utf-8") as file:
        for row in csv.DictReader(file):
            print(f"{row['run']:<10} {row['accepted']:>8} {row['captured_packets']:>5} "
                  f"{float(row['median_udp_payload_bytes']):>7.0f} "
                  f"{float(row['median_validation_us']):>9.2f} {float(row['median_latency_ms']):>9.1f}")
    tls = json.loads((results / "tls-stretch.json").read_text())
    record_bytes = sorted(set(tls["tls_record_bytes"]))
    print(f"Saved {tls['protocol']}: {tls['application_payload_bytes']} application B, "
          f"{', '.join(map(str, record_bytes))} B per record")
    print(f"Verified TLS handshake: {tls['handshake_total_bytes']} B")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = {"keys": create_keys, "status": show_gateway, "tests": show_tests, "results": show_results}
    parser.add_argument("action", choices=(*actions, "gateway-fixtures"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--fixture-dir", type=Path)
    args = parser.parse_args()
    if args.action == "gateway-fixtures":
        if args.fixture_dir is None:
            parser.error("gateway-fixtures requires --fixture-dir")
        verify_gateway_log(args.fixture_dir, args.directory)
        return
    actions[args.action](args.directory)


if __name__ == "__main__":
    main()
