import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import iot_gateway_hmac as gateway
from telemetry_protocol import canonical, sign


def verify_gateway_log(root, evidence):
    keys = {"sensor-A": b"A" * 32, "sensor-B": b"B" * 32}
    for device, key in keys.items():
        (root / f"{device}.key").write_text(key.hex(), encoding="ascii")
    now = time.time_ns() // 1_000_000

    def signed(device, seq, timestamp=now, key=None):
        entry = {"device": device, "seq": seq, "sent_at": timestamp, "temp_c": 22.0}
        entry["tag"] = sign(entry, key if key is not None else keys[device])
        return entry

    good_a = signed("sensor-A", 5)
    missing = signed("sensor-A", 6)
    del missing["tag"]
    cases = [
        ("valid_sensor_a", good_a, None),
        ("valid_sensor_b", signed("sensor-B", 1), None),
        ("changed_reading", dict(signed("sensor-A", 6), temp_c=24.0), "bad_hmac"),
        ("wrong_key", signed("sensor-A", 6, key=keys["sensor-B"]), "bad_hmac"),
        ("missing_tag", missing, "missing_tag"),
        ("repeated_message", good_a, "old_or_repeated_sequence"),
        ("stale_timestamp", signed("sensor-A", 6, now - 31_000), "stale_timestamp"),
        ("reset_sequence_to_one", signed("sensor-A", 1), "old_or_repeated_sequence"),
        ("valid_sequence_continues", signed("sensor-A", 6), None),
    ]
    packets = [(json.dumps(message).encode(), ("10.0.0.3" if message["device"] == "sensor-B" else "10.0.0.1", 40000))
               for _, message, _ in cases]
    path = evidence / "hmac-gateway-fixtures.jsonl"
    path.write_text("", encoding="utf-8")
    with patch.object(gateway.socket, "socket") as mocked_socket:
        mocked_socket.return_value.__enter__.return_value.recvfrom.side_effect = [*packets, KeyboardInterrupt()]
        with patch.object(sys, "argv", ["gateway", "--private-dir", str(root), "--log", str(path)]):
            try:
                gateway.main()
            except KeyboardInterrupt:
                pass
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    results = []
    for (name, _, expected), row in zip(cases, rows, strict=True):
        decision = "accepted" if expected is None else "rejected"
        results.append({"case": name, "expected_reason": expected, "logged_reason": row["reason"],
                        "logged_decision": row["decision"], "passed": row["reason"] == expected and row["decision"] == decision})
    summary = {"input": "synthetic datagrams injected at the socket API in the VM", "network_traffic": False,
               "passed": sum(row["passed"] for row in results), "total": len(results), "cases": results}
    (evidence / "hmac-gateway-fixtures-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    if summary["passed"] != summary["total"]:
        raise SystemExit("Gateway logging test failed")
    print(f"Gateway logging tests: {summary['passed']}/{summary['total']}")


def compare_tls(root, evidence):
    cert, key = root / "certificate.pem", root / "certificate-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=10.0.0.2", "-addext", "subjectAltName=IP:10.0.0.2",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client_ctx = ssl.create_default_context(cafile=str(cert))
    for ctx in (server_ctx, client_ctx):
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.num_tickets = 0
    server_ctx.load_cert_chain(cert, key)
    ci, co, si, so = [ssl.MemoryBIO() for _ in range(4)]
    client = client_ctx.wrap_bio(ci, co, server_hostname="10.0.0.2")
    server = server_ctx.wrap_bio(si, so, server_side=True)
    peers = [(client, co, si), (server, so, ci)]
    done, handshake = [False, False], [0, 0]
    for _ in range(20):
        for index, (peer, outgoing, incoming) in enumerate(peers):
            if not done[index]:
                try:
                    peer.do_handshake()
                    done[index] = True
                except ssl.SSLWantReadError:
                    pass
            wire = outgoing.read()
            handshake[index] += len(wire)
            if wire:
                incoming.write(wire)
        if all(done):
            break
    if not all(done):
        raise RuntimeError("TLS handshake did not finish")
    message = {"device": "sensor-A", "seq": 1, "sent_at": time.time_ns() // 1_000_000, "temp_c": 22.0}
    payload = canonical(message)
    tls_lengths = []
    for _ in range(20):
        client.write(payload)
        record = co.read()
        tls_lengths.append(len(record))
        si.write(record)
        if server.read(len(payload)) != payload:
            raise RuntimeError("Received TLS payload differed from the original")
    hmac_lengths = sorted({int(float(row["median_udp_payload_bytes"])) for row in
                           __import__("csv").DictReader((evidence / "benchmark-01" / "benchmark-summary.csv").open())
                           if row["mode"] == "hmac"})
    sample = {"protocol": client.version(), "cipher": client.cipher()[0], "certificate_verified": True,
              "verified_ip": "10.0.0.2", "application_payload_bytes": len(payload), "tls_record_bytes": tls_lengths,
              "handshake_client_to_server_bytes": handshake[0], "handshake_server_to_client_bytes": handshake[1],
              "handshake_total_bytes": sum(handshake), "hmac_udp_payload_medians_bytes": hmac_lengths,
              "limits": "MemoryBIO record-layer test. Excludes TCP/IP and Wi-Fi headers, live network latency and session resumption."}
    (evidence / "tls-stretch.json").write_text(json.dumps(sample, indent=2) + "\n")
    table = f"""# Stretch goal — HMAC versus TLS 1.3

| Aspect | HMAC-SHA256 over UDP in this project | Verified TLS 1.3 using the Session 4 trust model |
| --- | --- | --- |
| Integrity and authentication | Per-device key authenticates each reading and protects its integrity. | AEAD protects records. The verified server certificate authenticates the gateway. Sensor identity would require client authentication, such as mTLS, or application credentials. |
| Confidentiality | Readings remain visible. | Application records are encrypted. Size and timing metadata remain visible. |
| Replay | Persistent per-sensor sequence and freshness checks reject duplicate and stale application messages. | Record protection applies within the connection. Application-level duplicate handling is a separate concern. This test used a fresh connection with no early data or resumption. |
| Measured bytes | {hmac_lengths} bytes median UDP payload per trial, from benchmark-01/benchmark-summary.csv. | {len(payload)} application bytes produced TLS records of {sorted(set(tls_lengths))} bytes. The one full handshake used {sum(handshake)} bytes in both directions. Source: tls-stretch.json. |
| Operational cost | Per-device secret provisioning and persistent sender/gateway sequence state. | Certificate trust, issuance and rotation, an initial handshake and connection state. A persistent connection amortizes the handshake across messages. |

TLS records were measured with OpenSSL MemoryBIO in the Ubuntu VM, using a local test certificate and verified IP identity. This is a byte comparison at the indicated layers. It excludes transport and link headers and does not compare network latency or cryptographic CPU time across HMAC and TLS.

References: RSS Session 4 Scenario 2. RFC 9846, Sections 4 and 5, https://www.rfc-editor.org/rfc/rfc9846.html
"""
    (evidence / "hmac-vs-tls.md").write_text(table, encoding="utf-8")
    print(json.dumps(sample, indent=2))


def main():
    evidence = Path.home() / "rss-capstone" / "evidence"
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        verify_gateway_log(root, evidence)
        compare_tls(root, evidence)


if __name__ == "__main__":
    main()
