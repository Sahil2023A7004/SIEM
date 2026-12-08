# TLS MITRE ATT&CK SIEM (JA4 Network Monitor)

A real-time, cross-platform Security Information and Event Management (SIEM) system that inspects live network metadata across HTTPS (`TLS`), HTTP/3 (`QUIC`), HTTP, and DNS without decrypting payloads. It extracts **JA4** and **JA4S** TLS fingerprints, correlates DNS queries to encrypted connections (dual-stack IPv4 and IPv6), detects behavioural threats mapped to **MITRE ATT&CK**, and serves an interactive analyst dashboard on `http://127.0.0.1:8431/`.

---

## 1. Architecture & Data Flow

```text
Live Traffic (TCP 443, 8443, 80, 8080, 8000 | UDP 443 | Port 53 DNS)
   │
   ▼
Network Sensing Layer
   ├── capture.py             (IPv4/IPv6 Scapy packet gatekeeper, loopback filter)
   ├── ja4.py                 (TLS ClientHello JA4 w/ sig_algs, ServerHello JA4S, QUIC, HTTP, GREASE)
   ├── main.py                (5-tuple session tracker & request/response capture)
   ├── flow_dns_collector.py  (DNS resolution parser & TCP SYN/IPFIX flow orientation)
   ├── network_utils.py       (Cross-platform active network adapter auto-detection)
   └── shipper.py             (Async 1,000-event Queue & persistent HTTP worker)
   │
   ▼  HTTP POST http://127.0.0.1:8431/api/v1/logs/ingest
Backend Ingestion, Validation & Storage
   ├── server.py              (Flask REST API + Dashboard server on port 8431)
   ├── siem_validation.py     (Strict indicator, .md/.txt JA4 import & rule validation)
   └── database.py            (Persistent local SQLite at data/siem_local.db or MongoDB)
   │
   ▼
Analysis Engines & Analyst UI
   ├── engine/detector.py     (Orchestrates DNS -> TLS/Flow correlation -> persistence -> alerts)
   ├── engine/correlation.py  (Dual-stack DNS, SNI/JA4 propagation & 5-tuple flow matching)
   ├── engine/behaviour.py    (Splunk ES/RBA/RITA behavioural rules, subdomain whitelist, risk ledger)
   ├── engine/mitre_mapper.py (Enriches alerts with MITRE ATT&CK techniques & tactics)
   └── frontend/standalone_dashboard.html (Light-default UI, Investigation, History, Settings)
```

> **Note:** Node.js is **not** required to run the dashboard. `server.py` serves `frontend/standalone_dashboard.html` directly out of the box.

---

## 2. Installation & Startup Guide (Windows, macOS & Linux)

Packet sniffing requires administrator/root access and Python `3.9` or newer. Each platform installer builds an isolated `.venv`, installs dependencies from `requirements.txt`, prepares `data/`, and creates a clickable **SIEM Monitor** launcher on your Desktop.

### Windows

1. Ensure **Python 3.9+** is installed and added to `PATH`.
2. Install **Npcap** from <https://npcap.com/#download> and check **Install Npcap in WinPcap API-compatible Mode** during setup (the installer also checks `C:\Windows\System32\Npcap\wpcap.dll` and opens the download page if missing).
3. Clone this repository and double-click **`Install_SIEM.bat`** (or run `python setup_siem.py` in PowerShell). Confirm `y` when prompted.
4. **To run:** Double-click the **SIEM Monitor** shortcut on your Desktop. Accept the Windows UAC Admin prompt; the launcher detects your active adapter, starts the backend and live sensors, and opens `http://127.0.0.1:8431/`.

### macOS

1. Ensure **Python 3** is available (`python3 --version` in Terminal; BSD `libpcap` is built into macOS).
2. Clone the repository and run the setup script in Terminal:
   ```bash
   chmod +x install_siem.sh
   ./install_siem.sh
   ```
   Confirm `y` when prompted to create `.venv` and install packages.
3. **To run:** Double-click **`SIEM Monitor.command`** on `~/Desktop` (or run `.venv/bin/python3 launcher.py` in Terminal), enter your macOS administrator password when prompted, and open `http://127.0.0.1:8431/`.

### Linux (Ubuntu / Debian / Fedora)

1. Ensure Python 3, `venv`, and `libpcap` are installed:
   ```bash
   # Debian / Ubuntu example:
   sudo apt update && sudo apt install -y python3 python3-venv libpcap-dev
   ```
2. Clone the repository and run the setup script:
   ```bash
   chmod +x install_siem.sh
   ./install_siem.sh
   ```
3. **To run:** Run `.venv/bin/python3 launcher.py` in your terminal (or right-click `SIEM-Monitor.desktop` on `~/Desktop` and choose **Allow Launching**), enter your `sudo` password, and browse to `http://127.0.0.1:8431/` (on some Wayland setups `pkexec`/`sudo` drops desktop session variables for automatic browser opening, so opening the URL manually in your browser works immediately).

---

## 3. Manual / Headless Run & Live Traffic Verification

If you prefer running components in separate terminals (for example during debugging or evaluation), use `.venv`'s Python binary directly:

```bash
# Terminal 1: Start Backend API & Analyst Dashboard (http://127.0.0.1:8431/)
.venv/bin/python3 server.py          # Windows: .venv\Scripts\python.exe server.py

# Terminal 2: Start Live JA4 / QUIC / HTTP Sensor (requires root / Admin)
sudo .venv/bin/python3 main.py       # Windows Admin PS: .venv\Scripts\python.exe main.py

# Terminal 3: Start DNS & TCP Flow Collector (requires root / Admin)
sudo .venv/bin/python3 flow_dns_collector.py
```

**Testing with real traffic:**
Once `launcher.py` (or the 3 commands above) is running, browse any HTTPS or HTTP website (`google.com`, `github.com`, YouTube over QUIC, or `curl http://example.com`). Within 2 seconds, refresh or watch the live feed in `http://127.0.0.1:8431/` populate with:
- Outbound `TLS_CLIENT_HELLO` / `QUIC_HANDSHAKE` events (`ja4`, `sni` / correlated DNS hostname, destination IP, port)
- Server `TLS_SERVER_HELLO` / `HTTP_RESPONSE` events (`ja4s`, cipher, status code, response IP)
- Completed `network_flows` (`bytes_sent`, `bytes_received`, `duration_seconds`)

---

## 4. Dashboard User Guide & Filter Syntax

The dashboard opens in **Light Mode** by default (with a Dark Mode toggle in the top header). Click any row in the live event feed, alerts list, or Threat Intel list to open the **Investigation** view with correlated DNS, flow, JA4/JA4S, port, protocol, and MITRE evidence details.

### Expandable Filter Bar

Click the **Use filter syntax** toggle below the Search bar to expand the horizontal syntax chips alongside **Category** (`TLS_CLIENT_HELLO`, `TLS_SERVER_HELLO`, `QUIC_HANDSHAKE`, `HTTP_REQUEST`, `alerts_only`), **Criticality** (`critical`, `high`, `medium`, `info`), and **Time Range** (`15m`, `1h`, `24h`, `all`).

### Supported Query Syntax

Combine directional or generic fields with `=`, `==`, `!=`, `~` (contains), `>`, `<`, `>=`, `<=`, comma lists (`a, b`), logical `and` / `or`, and parentheses `(...)`.

| Scope | Supported Field Names |
| :--- | :--- |
| **Request (`req.*`)** | `req.ip`, `req.ipv4`, `req.ipv6`, `req.port`, `req.sport`, `req.dport`, `req.hostname`, `req.host`, `req.sni`, `req.domain`, `req.ja4`, `req.method`, `req.path`, `req.ua`, `req.browser`, `req.tls`, `req.alpn` |
| **Response (`res.*`)** | `res.ip`, `res.ipv4`, `res.ipv6`, `res.port`, `res.hostname`, `res.status`, `res.ja4s`, `res.cipher`, `res.server`, `res.bytes` |
| **Generic (matches either side)** | `ip`, `ipv4`, `ipv6`, `port`, `hostname`, `host`, `sni`, `domain`, `ja4`, `ja4s`, `method`, `browser`, `protocol`, `proto`, `type`, `connection`, `severity`, `criticality`, `mitre`, `alert` |

**Examples:**
```text
req.port = 443 and req.hostname = "google.com" or "googleapis.com"
port = 443, 80
ip = 142.250.190.14
res.status != None
ja4 != None and severity = critical
protocol = tls
```

### History & Log Retention Pruning

Open the **History** tab to browse historical events or remove older records (`1h`, `24h`, `7d`, or `all`) via the retention prune controls (`POST /api/v1/logs/prune`).

---

## 5. Settings: Blacklist, Whitelist, JA4 Imports & Rules

Open the **Settings** tab in the dashboard to manage lists and live engine thresholds. All inputs are strictly validated by `siem_validation.py` before saving to `data/siem_local.db` and taking effect immediately in RAM.

### 1. Blacklist & Whitelist Manager

Add a single entry or paste multiple entries (newline or comma separated) into either list:
- **`ja4`**: Exact 36-character RFC JA4 signature (`^[tq](?:00|10|11|12|13)[di]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`).
- **`ip`**: Valid IPv4 or IPv6 address.
- **`domain` / `hostname`**: Plain domain or local hostname without URL schemes (`http://`) or paths (`/`).
- **`port`**: Integer TCP/UDP port between `1` and `65535`.

**Evaluation Priority:** Explicit **Blacklist** rules (`ip`, `ja4`, `domain`, `port`) are always checked first and alert even if an asset is also whitelisted (`BLACKLIST_MATCH_PORT` flags blacklisted ports regardless of domain/IP). **Whitelist** suppresses behavioural anomalies across TLS, DNS, and flow evaluation (with parent-domain suffix matching, e.g. `apple.com` covers `music.apple.com`).

### 2. Import JA4 Fingerprints (`.md` or `.txt` Only)

Upload a Markdown (`.md`) or plain text (`.txt`) document and assign it to either **Blacklist** (default, flags as malicious) or **Whitelist**.
- Lines starting with `#`, `//`, or ```` ``` ```` are treated as comments, and Markdown list prefixes (`- `, `* `, `+ `, `1. `) and backticks are stripped automatically.
- Every line is verified against the 36-character JA4 pattern; unsupported file extensions or invalid lines are rejected and reported cleanly.

### 3. Correlation & Detection Rule Thresholds

All thresholds can be tuned live in **Settings** within permitted SIEM safety bounds (aligned with Splunk ES / RBA / RITA baselines):

| Rule Key | Label | Permitted Range | Default |
| :--- | :--- | :--- | :--- |
| `dns_ttl_seconds` | DNS Correlation TTL (s) | `30` – `3600` | `300` |
| `session_ttl_seconds` | Session Cache TTL (s) | `60` – `7200` | `600` |
| `scan_window_seconds` | Scan Window (s) | `10` – `600` | `60` |
| `scan_raw_ip_threshold` | Internal / Raw-IP Scan Threshold | `3` – `50` | `6` |
| `scan_cdn_sni_threshold` | Public Web CDN Scan Threshold | `10` – `500` | `100` (`>= scan_raw_ip_threshold`) |
| `beacon_min_connections` | Beacon Min Connections | `3` – `50` | `8` |
| `beacon_min_interval_seconds` | Beacon Min Interval (s) | `1.0` – `120.0` | `5.0` |
| `beacon_jitter_threshold_seconds` | Beacon Max Jitter (s) | `0.1` – `10.0` | `1.5` |
| `exfiltration_mb_threshold` | Outbound Exfil Threshold (MB) | `1` – `1024` | `8` |
| `exfiltration_min_kbps` | Exfil Min Outbound Rate (KB/s) | `10` – `10000` | `250` |
| `nxdomain_burst_threshold` | DNS NXDOMAIN Burst Threshold | `3` – `100` | `10` |
| `alert_cooldown_seconds` | Alert Cooldown Window (s) | `10` – `3600` | `120` |

> **False-positive protection:**
> - **Scan detection (`T1046`):** Separates private/internal host sweeps (`6`), multi-port probes (`6`), and raw SNI-less TCP probes (`18`) from normal SNI/QUIC public CDN browsing (`scan_cdn_sni_threshold = 100`).
> - **Beaconing (`T1071.001`):** Scores periodicity with Coefficient of Variation (`CV`), ignores known DoH resolvers, and requires sustained regularity before flagging standard `h2`/`h3` browser TLS sessions.
> - **Exfiltration (`T1041`):** Enforces TCP `SYN`/IPv6-aware flow directionality, outbound dominance (`bytes_sent > bytes_received`), sustained outbound throughput (`exfiltration_min_kbps = 250` KB/s or `>= 64 MB` cap), and whitelist checks.
> - **Protocol hygiene:** Treats IANA `8443` as standard HTTPS-alt TLS, excludes OCSP and private-LAN HTTP control requests (`T1040`), and skips `.local`/`.arpa` mDNS lookups (`T1568.002`).

---

## 6. Running the Test Suite & API Checks

Run all 29 unit and integration tests (automatically isolated in memory so `data/siem_local.db` is untouched):

```bash
# Linux / macOS
PYTHONPATH=. .venv/bin/pytest tests/ -v

# Windows PowerShell
$env:PYTHONPATH="."; .\.venv\Scripts\python.exe -m pytest tests/ -v
```

### Core REST Endpoints (`http://127.0.0.1:8431`)

- `GET /api/v1/health` — Backend & storage health status
- `GET /api/v1/stats` — KPI counts, severity breakdown, top JA4 fingerprints
- `GET /api/v1/events`, `GET /api/v1/alerts`, `GET /api/v1/timeline` — Live events, alerts & correlated timelines
- `POST /api/v1/logs/ingest`, `/api/v1/flows/ingest`, `/api/v1/dns/ingest` — Sensor ingestion routes
- `GET/POST/DELETE /api/v1/lists`, `POST /api/v1/lists/import-ja4` — Validated Blacklist/Whitelist & `.md`/`.txt` JA4 import
- `GET/POST /api/v1/settings/rules` — Bounded correlation & detection rules
- `POST /api/v1/logs/prune` — Retention cleanup (`1h`, `24h`, `7d`, `all`)
