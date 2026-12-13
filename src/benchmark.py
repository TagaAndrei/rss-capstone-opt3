import argparse
import csv
import json
from math import ceil
from pathlib import Path
import socket
import sqlite3
from statistics import median
import subprocess
import sys
import time

from iot_gateway_hmac import accept_sequence, check
from telemetry_protocol import DEVICES, read_key, sign


ADDRESS = ("10.0.0.2", 56831)
PER_SENSOR = 20
EXPECTED = len(DEVICES) * PER_SENSOR


def send(mode, private, device):
    key = read_key(private / f"{device}.key") if mode == "hmac" else None
    reading = 22.0 if device == "sensor-A" else 24.0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for seq in range(1, PER_SENSOR + 1):
            record = {"device": device, "seq": seq, "temp_c": reading,
                      "sent_at": time.time_ns() // 1_000_000}
            if key is not None:
                record["tag"] = sign(record, key)
            wire = json.dumps(record, separators=(",", ":"), allow_nan=False).encode()
            sender.sendto(wire, ADDRESS)
            print(f"{device} seq={seq} bytes={len(wire)}", flush=True)
            time.sleep(0.1)


def receive(mode, private):
    keys = {dev: read_key(private / f"{dev}.key") for dev in DEVICES} if mode == "hmac" else {}
    with sqlite3.connect(":memory:") as state, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gateway:
        state.execute("CREATE TABLE seen (device TEXT PRIMARY KEY, seq INTEGER NOT NULL)")
        gateway.bind(ADDRESS)
        gateway.settimeout(8)
        print("READY", file=sys.stderr, flush=True)
        for _ in range(EXPECTED):
            wire, source = gateway.recvfrom(4096)
            received_ms = time.time_ns() // 1_000_000
            start_ns = time.perf_counter_ns()
            message = json.loads(wire.decode())
            device, seq = message["device"], message["seq"]
            sent_at, temp = message["sent_at"], message["temp_c"]
            if (not isinstance(device, str) or type(seq) is not int or type(sent_at) is not int
                    or type(temp) not in (int, float) or not -50 <= temp <= 150):
                reason = "bad_schema"
            elif mode == "hmac":
                reason = check(message, keys, received_ms)
            else:
                reason = None
            verification_ns = time.perf_counter_ns() - start_ns
            if mode == "hmac" and reason is None and not accept_sequence(state, device, seq):
                reason = "old_or_repeated_sequence"
            processing_ns = time.perf_counter_ns() - start_ns
            print(json.dumps({
                "mode": mode, "device": device, "seq": seq, "src_ip": source[0],
                "sent_at_ms": sent_at, "received_at_ms": received_ms,
                "latency_ms": received_ms - sent_at, "wire_bytes": len(wire),
                "verification_ns": verification_ns, "processing_ns": processing_ns,
                "decision": "accepted" if reason is None else "rejected", "reason": reason,
            }), flush=True)


def wait_for_marker(process, path, marker):
    end = time.monotonic() + 5
    while time.monotonic() < end:
        if marker in path.read_text(encoding="utf-8", errors="replace"):
            return
        if process.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError(f"Missing {marker!r}. Check {path}")


def require_success(process, name):
    if process.wait(timeout=12) != 0:
        raise RuntimeError(f"{name} failed. Check its log in the benchmark folder.")


def run_trial(nodes, root, folder, mode):
    sensor_a, gateway, sensor_b = nodes
    folder.mkdir()
    processes = []
    handles = []

    def launch(node, command, stdout_name, stderr_name):
        stdout = (folder / stdout_name).open("wb")
        stderr = (folder / stderr_name).open("wb")
        handles.extend([stdout, stderr])
        process = node.popen(command, stdout=stdout, stderr=stderr)
        processes.append(process)
        return process

    receiver = ["python3", str(root / "src" / "benchmark.py"), mode, str(root / "private")]
    try:
        listener = launch(gateway, receiver, "gateway.jsonl", "gateway-stderr.log")
        wait_for_marker(listener, folder / "gateway-stderr.log", "READY")
        capture = launch(gateway, ["tcpdump", "-i", "any", "-nn", "-U", "-Z", "root", "-c", str(EXPECTED),
                                   "-w", str(folder / "telemetry.pcap"), "udp and dst host 10.0.0.2 and dst port 56831"],
                         "tcpdump-stdout.log", "tcpdump-stderr.log")
        wait_for_marker(capture, folder / "tcpdump-stderr.log", "listening on")
        for station, device in ((sensor_a, "sensor-A"), (sensor_b, "sensor-B")):
            sender = launch(station, receiver + [device], f"{device}.log", f"{device}-stderr.log")
            require_success(sender, device)
        require_success(listener, "gateway")
        require_success(capture, "tcpdump")
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for handle in handles:
            handle.close()


def summarize(folder, mode):
    records = [json.loads(line) for line in (folder / "gateway.jsonl").read_text().splitlines()]
    expected = {(device, seq) for device in DEVICES for seq in range(1, PER_SENSOR + 1)}
    actual = {(record["device"], record["seq"]) for record in records if record["decision"] == "accepted"}
    if len(records) != EXPECTED or actual != expected:
        raise RuntimeError(f"Missing, duplicate or rejected readings in {folder}")
    with (folder / "capture-count.txt").open("w") as output:
        trace = subprocess.run(["tcpdump", "-nn", "-r", str(folder / "telemetry.pcap")],
                               capture_output=True, text=True, check=True)
        packet_count = len(trace.stdout.splitlines())
        print(packet_count, file=output)
    if packet_count != EXPECTED:
        raise RuntimeError(f"Capture count differs from gateway count in {folder}")
    delays = sorted(row["latency_ms"] for row in records)
    return {
        "run": folder.name, "mode": mode, "accepted": len(records), "captured_packets": packet_count,
        "median_udp_payload_bytes": median(row["wire_bytes"] for row in records),
        "median_validation_us": median(row["verification_ns"] for row in records) / 1000,
        "median_processing_us": median(row["processing_ns"] for row in records) / 1000,
        "median_latency_ms": median(delays), "p95_latency_ms": delays[ceil(0.95 * len(delays)) - 1],
        "gateway_source": f"{folder.name}/gateway.jsonl", "capture_source": f"{folder.name}/telemetry.pcap",
    }


def run_suite(nodes, root):
    evidence = root / "evidence" / "benchmark-01"
    evidence.mkdir()
    rows = []
    for number, mode in enumerate(("plain", "hmac", "hmac", "plain"), start=1):
        folder = evidence / f"{number:02d}-{mode}"
        run_trial(nodes, root, folder, mode)
        row = summarize(folder, mode)
        rows.append(row)
        print(f"{folder.name}: {row['accepted']} accepted, {row['captured_packets']} captured", flush=True)
    with (evidence / "benchmark-summary.csv").open("w", newline="") as output:
        table = csv.DictWriter(output, fieldnames=list(rows[0]))
        table.writeheader()
        table.writerows(rows)
    print(evidence / "benchmark-summary.csv", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("plain", "hmac"))
    parser.add_argument("private", type=Path)
    parser.add_argument("device", nargs="?", choices=DEVICES)
    args = parser.parse_args()
    if args.device is None:
        receive(args.mode, args.private)
    else:
        send(args.mode, args.private, args.device)


if __name__ == "__main__":
    main()
