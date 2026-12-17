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

Use the configured Lab 3 Ubuntu VM with no previous POX or Mininet session running. Before recording, clone this repo once and open three terminal tabs. In each tab, run `cd ~/rss-demo`.

```bash
git clone https://github.com/TagaAndrei/rss-capstone-opt3.git ~/rss-demo
```

| Terminal | Commands in order | What to show |
| --- | --- | --- |
| A, Ubuntu shell | `bash demo pox` | POX starts. Leave this terminal running. |
| B, Ubuntu shell | `bash demo net` | Mininet-WiFi opens. Enter the sudo password if prompted. |
| B, Mininet prompt | `nodes`, then `sta2 bash demo gw` | The three stations and `HMAC GATEWAY READY`. |
| B, Mininet prompt | `sta1 bash demo a`, then `sta3 bash demo b` | Both sensors send five signed readings. |
| C, Ubuntu shell | `bash demo status` | Ten live acceptances, five per sensor. |
| C, Ubuntu shell | `bash demo tests` | The gateway logs the expected decisions for all nine synthetic cases, including all five required rejection cases. |
| B, Mininet prompt | `sta1 bash demo restart` | Two separate sender processes transmit sequences 6 and 7. |
| C, Ubuntu shell | `bash demo status` | Sensor A now has seven accepted readings. Sensor B still has five. |
| C, Ubuntu shell | `bash demo results` | Saved benchmark results, including the 68 and 141 byte UDP payload medians, and the saved TLS measurement. |
| B, Mininet prompt | `sta2 bash demo stop`, then `exit` | The demo gateway and topology stop. Press Ctrl+C in terminal A to stop POX. |

Run each command separately and keep the output visible in the recording. Every `bash demo net` invocation creates a separate demo run under `.demo/` in this clone, with fresh keys and sequence state. The original submission logs and keys remain in the original project directory.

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
