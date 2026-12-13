# Stretch goal — HMAC versus TLS 1.3

| Aspect | HMAC-SHA256 over UDP in this project | Verified TLS 1.3 using the Session 4 trust model |
| --- | --- | --- |
| Integrity and authentication | Per-device key authenticates each reading and protects its integrity. | AEAD protects records. The verified server certificate authenticates the gateway. Sensor identity would require client authentication, such as mTLS, or application credentials. |
| Confidentiality | Readings remain visible. | Application records are encrypted. Size and timing metadata remain visible. |
| Replay | Persistent per-sensor sequence and freshness checks reject duplicate and stale application messages. | Record protection applies within the connection. Application-level duplicate handling is a separate concern. This test used a fresh connection with no early data or resumption. |
| Measured bytes | [141] bytes median UDP payload per trial, from [benchmark-summary.csv](benchmark-summary.csv). | 67 application bytes produced TLS records of [89] bytes. The one full handshake used 1657 bytes in both directions. Source: tls-stretch.json. |
| Operational cost | Per-device secret provisioning and persistent sender/gateway sequence state. | Certificate trust, issuance and rotation, an initial handshake and connection state. A persistent connection amortizes the handshake across messages. |

TLS records were measured with OpenSSL MemoryBIO in the Ubuntu VM, using a local test certificate and verified IP identity. This is a byte comparison at the indicated layers. It excludes transport and link headers and does not compare network latency or cryptographic CPU time across HMAC and TLS.

References: RSS Session 4 Scenario 2. RFC 9846, Sections 4 and 5, https://www.rfc-editor.org/rfc/rfc9846.html
