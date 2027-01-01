# Privacy Notice

Inspector Rabbit is a desktop and command-line application that runs entirely on your computer. It has no
accounts, servers, telemetry, analytics or crash reporting. The authors receive no data from it.

## What stays on your computer

| Data | Where | Notes |
|------|-------|-------|
| Settings and API keys | `~/.inspector_rabbit_settings.json` | Saved with owner-only permissions (0600). |
| Investigation timeline | `~/.inspector_rabbit_timeline.json` | A history of lookups you ran. |
| Cases | `~/.inspector_rabbit_cases/` | Notes and results you save to a case. |
| Evidence captures | `~/.inspector_rabbit_evidence/` | Screenshots and page captures, with SHA-256 hashes. |
| Network baseline | `~/.local/share/inspector-rabbit/net_baseline.json` | Devices seen on your networks (0600). |
| Bluetooth sightings | `~/.local/share/inspector-rabbit/bt_history.json` | 24-hour window, used for "following you" alerts (0600). |
| Onion search index | `~/.local/share/inspector-rabbit/onion/` | Text of crawled onion pages, blocklist hashes, cached Ahmia lists (0700/0600). **Clear index** deletes the pages. |
| Private Tor data | `~/.local/share/inspector-rabbit/tor/` | Tor's own state for the app's private instance. |
| Client audits | Only where you export them | Audit results are not stored by the app unless you export them. |
| Reports you export | Wherever you save them | HTML, JSON, CSV or PDF. |

Set `INSPECTOR_RABBIT_HOME` to keep everything under another folder. To delete all app data, remove the
files above; the Network and Bluetooth pages also have **Reset baseline** and **Clear history** buttons.

These files can hold personal data about the people you research. Protect them (for example with full-disk
encryption), keep them only as long as you need them and delete them when an investigation ends.

## What is sent to other services

When you run a lookup, the search term you enter (a username, email address, domain, IP address, phone
number, image or similar) is sent to the online services that module uses. Each service handles it under
its own privacy policy. [DATA_SOURCES.md](DATA_SOURCES.md) lists every service and links to its terms.

- Nothing is sent until you start a lookup.
- Email addresses sent to Gravatar are hashed first (SHA-256).
- The network and Bluetooth scanners work locally and send no results online. The network scanner does
  reverse-DNS lookups for devices it finds, through your normal DNS resolver.
- Onion searches run entirely against the local index; nothing you type is sent anywhere. Crawling goes only
  through Tor, to onion sites, plus Ahmia (for its directory and ban list) and check.torproject.org.
- The Tor and proxy options route lookups through Tor or a proxy you choose, so services see the exit
  address instead of yours. The kill switch stops all lookups if the proxy is down.

## Information about people you research

Inspector Rabbit only queries information that is publicly available or that a service makes available to
you. If you collect information about identifiable people, privacy laws such as the GDPR, UK GDPR or US
state privacy laws may treat you as responsible for it. See [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md).

If you believe information about you was collected with Inspector Rabbit, contact the person or
organisation who ran the search. The authors of the software don't receive, hold or control that data.

## Changes

Changes to this notice are recorded in the project's commit history and [CHANGELOG.md](CHANGELOG.md).
