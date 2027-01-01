<div align="center">

<img src="assets/favicon.png" width="96" height="96" alt="Inspector Rabbit Logo"/>

# 🐇 Inspector Rabbit

### Advanced Open Source Intelligence Suite

![Version](https://img.shields.io/badge/version-1.8.0-00f5ff?style=flat-square&labelColor=010409)
![Python](https://img.shields.io/badge/python-3.9%2B-00f5ff?style=flat-square&labelColor=010409&logo=python&logoColor=white)
![PyQt6](https://img.shields.io/badge/PyQt6-6.x-7c3aed?style=flat-square&labelColor=010409)
![Platform](https://img.shields.io/badge/platform-Linux-3fb950?style=flat-square&labelColor=010409)
![License](https://img.shields.io/badge/license-MIT-ffa657?style=flat-square&labelColor=010409)
![Education](https://img.shields.io/badge/use-educational%20%26%20authorized%20only-f85149?style=flat-square&labelColor=010409)

<img src="assets/rabbit_running.gif" alt="Inspector Rabbit in action" width="400"/>

*Combining the power of Sherlock · Maltego · SpiderFoot · Shodan · Recon-ng · Google Dorks*

---

</div>

## ✨ Features

Inspector Rabbit packs **26 OSINT, network and counter-surveillance modules** into one dark-themed desktop app.
Every data source was live-tested for v1.7.0. When a source is blocked, rate-limited or needs a key, the app says so instead of guessing.

| Module | What it really does |
|--------|---------------------|
| 👤 **Username Hunt** | 260+ sites with Sherlock-derived rules, each **live-validated** (real account found, random names not found). Hits are re-confirmed before they're reported |
| 🌐 **Domain Intelligence** | RDAP/WHOIS · DNS + SPF/DMARC · TLS trust & expiry · security headers · tech fingerprint · wildcard-aware subdomains · Shodan/InternetDB |
| ✉️ **Email OSINT** | RFC validation · MX/null-MX · 10k-entry disposable list · SMTP probe with catch-all detection · Gravatar profile · XposedOrNot + HIBP breaches |
| 🔍 **Google Dorks** | 60+ templates · self-hosted **SearXNG** metasearch first, then Brave/Google APIs or Bing/DDG · off-target results discarded |
| 🖥️ **IP Intelligence** | Geo (ip-api/ipwho.is) · RDAP owner & abuse contacts (all RIRs) · DNSBLs (refusals ≠ listings) · TCP ports · Shodan/InternetDB · IPv6 |
| 📞 **Phone OSINT** | libphonenumber validation · carrier · region · type · timezones · lookup links |
| 🔐 **Certificate Transparency** | crt.sh with retries → Cert Spotter fallback · in-scope subdomains · issuers · expiry |
| 📄 **Metadata Extractor** | EXIF/GPS (JPEG/PNG/WebP/TIFF/HEIC) · PDF info + XMP · DOCX/XLSX/PPTX authors · file hashes |
| 📋 **Paste & Leak Scanner** | GitHub code/repos/commits · HackerNews · Pastebin & Reddit via dork engine |
| 💀 **Breach Aggregator** | HIBP · XposedOrNot · LeakCheck. Severity comes from the data exposed |
| 👥 **Social Profiles** | Real profile data from 13 public APIs. Login-walled sites are marked *unverified* |
| 🌑 **Dark Web** | Ahmia Tor index · Intelligence X · paste sites · GitHub code leaks · URLScan |
| 🕷️ **Web Crawler** | robots-aware spider · validated emails/phones · social links |
| 🗺️ **GeoIP Map** · 🔬 **Evidence Capture** · 🔌 **Net Diagnostics** · 📦 **Batch** · 📂 **Cases** · 🕸️ **Graph** · 📅 **Timeline** | Investigation workflow, SHA-256 evidence manifests, bulk processing |
| 📡 **Network Scanner** | Every device on your LAN (arp-scan → nmap → TCP fallback) · vendor from MAC · rDNS/mDNS names · services & versions · OS guess · risky-service flags · **new-device alerts** vs. a saved baseline · Tailscale peers |
| 🧅 **Onion Search** | **Your own dark-web search engine**: a search bar over a private full-text index of onion services, built by a Tor-only crawler (isolated in rootless Podman). Text only, abuse filter, instant local search |
| 📋 **Client Audit Report** | Emails, usernames, phones, business domains + optional network and tracker sweeps → a risk-ranked **client-ready report** (HTML / PDF / JSON) with a grouped fix list and required source credits |
| 📶 **Bluetooth & Trackers** | Nearby BLE + classic devices · maker, type, signal & rough distance · detects **AirTag / Find My, Samsung SmartTag, Tile, Chipolo, Google Find Hub** and DULT tags · **Watch mode** flags a tracker that keeps following you |
| 🛡️ **Counter-Surveillance** | Connection guard · scan detector · traffic monitor · DNS leak/hijack monitor (Tailscale-aware) |
| 🧅 **Network Privacy** | Tor / SOCKS / HTTP proxy for every lookup · **kill switch** · DNS-over-HTTPS when proxied |
| ⌨️ **Command line** | Every core lookup headless: `inspector-rabbit domain example.com --json` · batch files · Tor per run |

---

## 🚀 Installation

### Option 1: .deb Package (Recommended for Ubuntu/Debian)

```bash
# Download the latest release
wget https://github.com/paulmmoore3416/inspector-rabbit/releases/latest/download/inspector-rabbit_1.8.0_amd64.deb

# Install
sudo dpkg -i inspector-rabbit_1.8.0_amd64.deb

# Launch
inspector-rabbit
```

### Option 2: Run from Source

```bash
# Clone the repository
git clone https://github.com/paulmmoore3416/inspector-rabbit.git
cd inspector-rabbit

# Install Python dependencies
pip3 install -r requirements.txt

# Launch
python3 inspector_rabbit.py
```

### Option 3: Hardened Container (rootless Podman + built-in Tor)

```bash
sudo apt install podman
./run-container.sh
```

Read-only filesystem, no capabilities, no access to your home directory, and Tor plus the kill switch on by default.
See [`docs/SECURITY.md`](docs/SECURITY.md).

### Option 4: Build .deb Locally

```bash
git clone https://github.com/paulmmoore3416/inspector-rabbit.git
cd inspector-rabbit
chmod +x build_deb.sh
./build_deb.sh
```

---

## ⌨️ Command Line

Run lookups without the desktop app, over SSH or from scripts. With no arguments the GUI starts as before.

```bash
inspector-rabbit username torvalds                 # 260+ sites, live progress
inspector-rabbit domain example.com --json         # machine-readable output
inspector-rabbit ip 8.8.8.8 1.1.1.1 -o ips.json    # several targets, save all results
inspector-rabbit email -f addresses.txt --tor      # targets from a file, via Tor + kill switch
inspector-rabbit breach acme.com --type domain
inspector-rabbit search 'site:pastebin.com "acme.com"'
inspector-rabbit netscan --ports standard        # devices + services on every local network
inspector-rabbit netscan 192.168.1.0/24 --json
inspector-rabbit bluetooth --watch 2               # scan every 2 min, alert on trackers following you
inspector-rabbit -h                                # all commands: username domain email ip phone cert breach social search netscan bluetooth
```

`--tor`, `--proxy URL` and `--direct` override the GUI's network setting for one run. Exit codes: `0` ok, `1` every target failed,
`2` bad usage, `3` kill switch blocked the run, `130` interrupted.

---

## 🔎 SearXNG Search Backend

Scraping Bing and DuckDuckGo gets CAPTCHAs fast. A private [SearXNG](https://github.com/searxng/searxng) instance
(open source, AGPL-3.0) queries many engines at once through a JSON API, so dorks, paste-site and dark-web searches
keep working with no API keys or quotas.

```bash
deploy/searxng/start.sh     # Docker or rootless Podman; binds to 127.0.0.1:8888 only, generates its own secret
```

Then **Settings → Dorks Engine → SearXNG URL** = `http://127.0.0.1:8888` → **Test**. In *Auto* mode SearXNG is tried first.
Requests to your own machine, LAN or Tailscale addresses bypass the Tor/proxy routing (Tor cannot reach them, and they expose nothing).
To send SearXNG's own searches through Tor, uncomment `outgoing.proxies` in `deploy/searxng/settings.yml`.

---

## 📡 Network & Bluetooth Scanning

Both scanners work without root. For the fastest and most complete results, give the scanners raw-socket access once:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap     # SYN + OS detection
sudo setcap cap_net_raw+ep /usr/bin/arp-scan                 # layer-2 sweep (some distros already do this)
```

Without them the network scanner falls back to nmap connect scans or a plain TCP sweep, and the page shows what is missing.
Bluetooth uses BlueZ through D-Bus (`bleak`) and needs only a powered-on adapter.

- The first scan of a network is saved as its **baseline** (in `~/.local/share/inspector-rabbit/`, owner-only). Later scans flag any device that wasn't there before.
- **Tracker alerts**: a tracker seen in 3+ scans over 10+ minutes, or on more than one network, is reported as possibly travelling with you. Apple Find My devices that are *near their owner* are listed but never alerted on.
- Public targets are refused unless you tick *Allow public targets*, and always while a proxy or Tor is active, because nmap can't be routed through Tor. **Only scan networks and devices you own or are authorised to test.**

---

## 🧅 Onion Search (your own dark-web search engine)

The **Onion Search** page is a search bar over a private index that lives on your computer
(`~/.local/share/inspector-rabbit/onion/`). Searches are instant and never leave your machine. Press **Crawl** to
grow the index: the crawler discovers onion services from Ahmia's public directory (and any addresses you add),
fetches their pages over Tor and indexes the text.

```bash
sudo pacman -S tor            # or: sudo apt install tor   (the app runs its own private Tor instance)
deploy/onion-search/crawl.sh --max-pages 500     # isolated crawl from the command line
inspector-rabbit onion search "ransomware leak"  # search the index from the command line
```

**Isolation (recommended, needs rootless Podman).** The crawler runs in a container on an internal network with
**no route to the internet**; a separate Tor container is its only way out. Both containers have read-only
filesystems, no Linux capabilities, no-new-privileges and memory limits. The crawler can write only the index
folder. `crawl.sh --leak-test` proves the crawler can't reach the internet directly. Without Podman the page
crawls in-app through Inspector Rabbit's own Tor instance (SOCKS on 127.0.0.1:9060, SafeSocks on, exits with the app).

**Safeguards**
- Tor only, onion only: every request goes through Tor with DNS resolved by Tor. The crawler refuses to start
  unless check.torproject.org confirms Tor. Clearnet links are never followed, and each site gets its own circuit.
- Text only: only HTML and plain text under 2 MB are read; images, video, archives and other files are never
  downloaded. No JavaScript, forms, logins or cookies. Only extracted text is stored.
- Abuse material: sites on Ahmia's public ban list are never contacted. That list covers child sexual abuse
  material and sites that asked not to be indexed. A local filter discards matching pages, and blocks a whole site
  when its home page or titles match. A blocked site's pages are deleted and only a one-way hash of its address is
  kept. Searches for abuse terms are refused and show where to report.
- Polite: robots.txt honoured, one request per site every ~5 s, page caps per site and per run.
- Results are shown as plain text; onion addresses are copied, never opened. Open them only in Tor Browser.

## 📋 Client Audit Report

For authorised security check-ups: enter the client's emails, usernames, phone numbers and business domains, and
tick the network scan and Bluetooth sweep for on-site work. The page requires an authorisation reference and your
confirmation that you hold signed written authorisation. It produces a report with a summary, a prioritised fix
list (identical fixes grouped), findings by area, a device inventory, method and limits, and the source credits that
Have I Been Pwned, Shodan and XposedOrNot require. Export as HTML, PDF or JSON.

---

## 📋 Requirements

- **OS**: Ubuntu 22.04+ / Debian 11+ (or any modern Linux)
- **Python**: 3.9+
- **Optional tools**: `nmap`, `arp-scan`, `avahi` (mDNS names), BlueZ (Bluetooth)
- **Dependencies**: See [`requirements.txt`](requirements.txt)

Install with `pip3 install -r requirements.txt`. Key packages: PyQt6, requests + PySocks, dnspython, python-whois, phonenumbers, Pillow, pypdf, cryptography, beautifulsoup4/lxml, reportlab, matplotlib, psutil.

---

## 🔑 Optional API Keys

Some modules work better with API keys (all optional — app functions without them):

| Service | Module | Get Key |
|---------|--------|---------|
| **Shodan** | IP Intel, Domain (free InternetDB used without a key) | [account.shodan.io](https://account.shodan.io) |
| **HaveIBeenPwned** | Email, Breach (XposedOrNot used without a key) | [haveibeenpwned.com/API/Key](https://haveibeenpwned.com/API/Key) |
| **GitHub token** | Paste scanner and Dark Web code search | [github.com/settings/tokens](https://github.com/settings/personal-access-tokens) |
| **Intelligence X** | Dark Web | [intelx.io](https://intelx.io/account?tab=developer) |
| **SearXNG** (self-hosted, no key) | Dorks, paste-site & dark-web search | [`deploy/searxng/`](deploy/searxng/) |
| **Brave Search / Google PSE** | Dorks, paste-site search | [brave.com/search/api](https://brave.com/search/api/) · [Google PSE](https://developers.google.com/custom-search/v1/introduction) |
| **URLScan.io** | Dark Web (higher limits) | [urlscan.io](https://urlscan.io/user/profile/) |

Configure keys in **Settings** (⚙️ sidebar). They're stored locally in `~/.inspector_rabbit_settings.json` with owner-only (`0600`) permissions and are never committed.

## 🧅 Privacy & OPSEC

Without a proxy, every lookup reveals your real IP to the target. Set **Settings → Network Privacy → Tor + Kill switch** and press **Test connection**.
[`docs/SECURITY.md`](docs/SECURITY.md) covers Tor, Tailscale exit nodes, the hardened container and VM setups.

## 🧪 Tests

```bash
QT_QPA_PLATFORM=offscreen python -m pytest -q tests/test_offline.py   # offline unit tests
QT_QPA_PLATFORM=offscreen python tests/gui_smoke.py                    # live end-to-end run of every page
```

---

## 📸 Screenshots

<table>
<tr>
<td align="center"><b>🏠 Dashboard</b></td>
<td align="center"><b>👤 Username Hunt</b></td>
</tr>
<tr>
<td align="center"><b>🕸️ Network Graph</b></td>
<td align="center"><b>🌐 Domain Intel</b></td>
</tr>
<tr>
<td align="center"><b>📅 Timeline</b></td>
<td align="center"><b>🔐 Cert Transparency</b></td>
</tr>
</table>

---

## 🏗️ Project Structure

```
inspector-rabbit/
├── inspector_rabbit.py          # Entry point: GUI, or CLI when given a command
├── deploy/searxng/              # Private SearXNG instance (compose + start script)
├── deploy/onion-search/         # Isolated onion crawler: Tor + crawler containers (rootless Podman)
├── build_deb.sh                 # .deb package builder
├── requirements.txt             # Python dependencies
├── assets/
│   ├── favicon.png              # Application icon
│   ├── favicon.ico              # Windows-compatible icon
│   └── rabbit_running.gif       # Animated mascot
└── src/
    ├── cli.py                   # Command-line interface
    ├── gui/                     # PyQt6 UI widgets
    │   ├── main_window.py       # Main window + sidebar
    │   ├── styles.py            # Dark cyberpunk QSS theme
    │   ├── dashboard_widget.py
    │   ├── username_widget.py
    │   ├── domain_widget.py
    │   ├── email_widget.py
    │   ├── dorks_widget.py
    │   ├── ip_widget.py
    │   ├── phone_widget.py
    │   ├── cert_widget.py
    │   ├── metadata_widget.py
    │   ├── paste_widget.py
    │   ├── crawler_widget.py
    │   ├── graph_widget.py
    │   ├── timeline_widget.py
    │   └── settings_widget.py
    ├── modules/                 # OSINT backend logic
    │   ├── lookups.py           # Headless lookups shared by Batch and the CLI
    │   ├── net.py               # Proxy / kill switch / DoH / resolver cache
    │   ├── net_scanner.py       # LAN discovery, service scan, new-device baseline
    │   ├── bt_scanner.py        # Bluetooth scan + tracker detection
    │   ├── onion_engine.py      # Onion crawler, safeguards and full-text index
    │   ├── tor_manager.py       # Private Tor instance owned by the app
    │   ├── audit_report.py      # Client audit: findings, fix list, HTML/PDF report
    │   ├── username_checker.py
    │   ├── domain_intel.py
    │   ├── email_osint.py
    │   ├── dorks_engine.py
    │   ├── web_crawler.py
    │   ├── ip_intel.py
    │   ├── phone_osint.py
    │   ├── cert_transparency.py
    │   ├── metadata_extractor.py
    │   ├── paste_scanner.py
    │   └── report_generator.py
    └── data/
        ├── sites.json           # 260+ validated username-check rules
        └── dorks_templates.json # 60+ Google Dork templates
```

---

## ⚡ Quick Start Guide

1. **Username Reconnaissance**: Enter a username → click *Hunt* → results appear in real time across 260+ verified sites
2. **Domain Analysis**: Enter `example.com` → DNS, WHOIS, SSL, subdomains, tech stack all collected automatically
3. **Graph It**: Any result has a *Send to Graph* button — build relationship maps between targets
4. **Search Pastes**: Enter an email/username → scans GitHub code/repos/commits, HackerNews, Pastebin and Reddit for leaks
5. **Track Progress**: The Timeline tab auto-captures every scan you run for case management

---

## 🔒 Legal & Ethics

> **⚠️ For lawful security research, investigations and self-protection only.**
>
> - Only scan networks and devices you own or have written permission to test.
> - Only research people for a lawful purpose, and follow the privacy laws that apply to you.
> - Never use it to stalk, harass or dox anyone, or for employment, tenant, credit or insurance screening.
> - Respect each data source's terms. Turn on **Settings → Legal & Data Sources → Commercial use** for paid work.

| Document | What it covers |
|----------|----------------|
| [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) | What you may and may not use Inspector Rabbit for |
| [PRIVACY.md](PRIVACY.md) | What the app stores locally and what it sends to online services |
| [DATA_SOURCES.md](DATA_SOURCES.md) | Every online service, its terms and whether commercial use is allowed |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Licences of bundled data, libraries and tools |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |

---

## 🤝 Contributing

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

---

## 📄 License

MIT License, © 2026 Paul Moore. See [LICENSE](LICENSE).
Third-party components keep their own licences; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

<div align="center">

Made with 🐇 + Python + PyQt6

*Inspired by: [Sherlock](https://github.com/sherlock-project/sherlock) · [Maltego](https://www.maltego.com/) · [SpiderFoot](https://github.com/smicallef/spiderfoot) · [Shodan](https://www.shodan.io/) · [Recon-ng](https://github.com/lanmaster53/recon-ng)*

</div>
