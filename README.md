# Authenticated IoT Telemetry

Radio Systems Security capstone, Option 3. Two simulated sensors send JSON readings to a gateway in the Ubuntu Mininet-WiFi course VM. The project compares telemetry with and without HMAC-SHA256 and includes a small verified TLS 1.3 experiment.

## What the gateway verifies

A distinct secret for each sensor authenticates the device ID, sequence number, timestamp and temperature. The gateway checks the tag, freshness and sequence. The sender and gateway persist their sequence state in SQLite. Gateway decisions and rejection reasons are recorded in JSON Lines.

## Measured results

| Experiment | Result | Source |
| --- | --- | --- |
| Normal HMAC traffic | 10 of 10 readings accepted, five per sensor | [Acceptance summary](results/hmac-01-counts.json) |
| Gateway rejection tests | All nine synthetic cases logged the expected decision | [Fixture summary](results/hmac-gateway-fixtures-summary.json) |
| Sensor restart | Sequences 6 and 7 accepted across two sender processes | [Restart summary](results/hmac-restart-summary.json) |
| Mininet-WiFi benchmark | Four runs, 40 accepted and captured per run. Median UDP payload grew from 68 to 141 bytes. | [Benchmark CSV](results/benchmark-summary.csv) |
| TLS 1.3 stretch goal | A 67-byte reading produced an 89-byte record. The full handshake used 1,657 bytes across both directions. | [TLS results](results/tls-stretch.json) and [comparison](results/hmac-vs-tls.md) |

The rejection test substitutes synthetic datagrams at the gateway's socket API. The benchmark measures traffic in the simulated WLAN and uses an in-memory replay table. The TLS experiment measures record and handshake bytes in memory and excludes TCP/IP and Wi-Fi headers.

## Video demo

Use the configured Lab 3 Ubuntu VM and the existing project at `~/rss-capstone`. Open three terminal tabs. Enter the commands below individually with their output visible.

**1. Terminal A — start POX.**

```bash
cd /opt/pox
python3 pox.py openflow.of_01 --address=127.0.0.1 --port=6633 sdwn_learning
```

Leave this terminal running.

**2. Terminal B — start Mininet-WiFi.**

```bash
cd ~/rss-capstone
sudo env PYTHONPATH=/opt/mininet-wifi ~/mininet-wifi-venv/bin/python /opt/sdwn-lab/topology.py
```

**3. Terminal B, at `mininet-wifi>` — start the gateway and send readings.**

```text
nodes
sta2 python3 -u src/iot_gateway_hmac.py --private-dir private --log /tmp/rss-demo.jsonl >/tmp/rss-demo.log 2>&1 &
sta2 head -n 1 /tmp/rss-demo.log
sta1 python3 src/iot_sender_hmac.py --private-dir private --device sensor-A
sta3 python3 src/iot_sender_hmac.py --private-dir private --device sensor-B
```

Wait for `HMAC GATEWAY READY` before sending. Each sensor sends five messages by default.

**4. Terminal C — show what the gateway accepted.**

```bash
cd ~/rss-capstone
tail -n 10 /tmp/rss-demo.jsonl | jq -c '{device,seq,decision}'
```

Show ten accepted messages from both sensors.

**5. Terminal B, at `mininet-wifi>` — send one reading without a tag.**

```text
sta1 python3 /opt/sdwn-lab/scripts/iot_sender.py --device sensor-A --count 1
```

This is the original Lab 3 sender. Keep the authenticated gateway running.

**6. Terminal C — show the live rejection and run the test vectors.**

```bash
tail -n 1 /tmp/rss-demo.jsonl | jq -c '{decision,reason}'
python3 src/test_hmac_rejections.py
```

The live gateway log should show `{"decision":"rejected","reason":"missing_tag"}`. The test script should then show nine lines with `"passed": true`.

**7. Terminal B — run the sender twice as separate processes.**

```text
sta1 python3 src/iot_sender_hmac.py --private-dir private --device sensor-A --count 1
sta1 python3 src/iot_sender_hmac.py --private-dir private --device sensor-A --count 1
```

**8. Terminal C — show the two consecutive sequences and the saved comparison.**

```bash
tail -n 2 /tmp/rss-demo.jsonl | jq -c '{device,seq,decision}'
cut -d, -f1-8 evidence/benchmark-01/benchmark-summary.csv | column -s, -t
```

Show two accepted readings from sensor A with consecutive sequence numbers. The starting number depends on the existing sensor state. Then show the saved 68-byte plain and 141-byte HMAC payload medians.

**9. Terminal B — stop the demo gateway and exit Mininet.**

```text
sta2 pkill -TERM -f '[i]ot_gateway_hmac.py.*--log /tmp/rss-demo.jsonl'
exit
```

Press Ctrl+C in terminal A to stop POX.

## Reproduce in the course VM

Use the course-supplied Lab 3 Scenario 4 topology and POX application. The original course materials and raw evidence are distributed separately with the submission.

1. Clone this project into `~/rss-capstone` on a fresh course VM and create the output directory.

   ```bash
   cd "$HOME/rss-capstone"
   mkdir -p evidence
   python3 src/init_keys.py
   python3 src/test_hmac_rejections.py
   ```

2. Start the Scenario 4 topology and POX. At the `mininet-wifi>` prompt, set the project path for the rest of the session. Replace `STUDENT` with the Ubuntu login.

   ```text
   py __import__('os').environ.update(RSS_PROJECT='/home/STUDENT/rss-capstone')
   py __import__('sys').path.insert(0, __import__('os').environ['RSS_PROJECT'] + '/src')
   py __import__('benchmark').run_suite((sta1, sta2, sta3), __import__('pathlib').Path(__import__('os').environ['RSS_PROJECT']))
   ```

   The benchmark creates a new `evidence/benchmark-01` directory and expects it to be absent on startup. It writes one gateway log and one PCAP per run.

3. Back in the normal Ubuntu shell, verify the production gateway logger with controlled inputs and measure TLS overhead. This step uses `openssl` and the benchmark summary.

   ```bash
   cd "$HOME/rss-capstone"
   python3 src/final_checks.py
   ```

Generate fresh keys locally. The `private/` directory, packet captures and full submitted logs are outside this repository.
