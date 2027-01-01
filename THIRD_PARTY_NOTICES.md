# Third-Party Notices

Inspector Rabbit is proprietary software, © 2026 Paul Moore. All rights reserved (see [LICENSE](LICENSE)).
It uses the open-source components below. Each remains under its own licence, and nothing in the
Inspector Rabbit licence limits the rights those licences grant.

## Bundled data

| File | Source | Licence |
|------|--------|---------|
| `src/data/sites.json` | Site detection rules derived from the [Sherlock Project](https://github.com/sherlock-project/sherlock) | MIT, © 2019 Sherlock Project |
| `src/data/disposable_domains.txt` | [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) | CC0 1.0 |

The full licence texts are in [`src/data/THIRD_PARTY_LICENSES.txt`](src/data/THIRD_PARTY_LICENSES.txt), which is shipped with every build.

## Python libraries

| Package | Licence |
|---------|---------|
| PyQt6 | **GPL-3.0** (or a commercial licence from Riverbank Computing); see the note below |
| PyQt6-Qt6 (Qt runtime) | LGPL-3.0 |
| requests | Apache-2.0 |
| urllib3 | MIT |
| PySocks | BSD |
| bleak | MIT |
| dnspython | ISC |
| python-whois | MIT |
| shodan | MIT |
| beautifulsoup4 | MIT |
| lxml | BSD-3-Clause |
| Pillow | MIT-CMU |
| pypdf | BSD-3-Clause |
| phonenumbers | Apache-2.0 |
| cryptography | Apache-2.0 or BSD-3-Clause |
| reportlab | BSD |
| matplotlib | PSF-based (Matplotlib licence) |
| psutil | BSD-3-Clause |

## External tools (not bundled)

These are run as separate programs when present on the system. They are not distributed with Inspector Rabbit.

| Tool | Licence |
|------|---------|
| nmap | Nmap Public Source License (redistribution inside a commercial product needs an Nmap OEM licence) |
| arp-scan | GPL-3.0 |
| SearXNG (self-hosted, optional) | AGPL-3.0 |
| Tor (optional) | BSD-3-Clause |

## Note on PyQt6

PyQt6 is dual-licensed: GPL-3.0 or Riverbank Computing's commercial licence. Developing and using Inspector Rabbit
privately is unaffected. **Distributing** a closed-source build to anyone else, whether sold, licensed or given away,
requires one of the following:

- a commercial PyQt licence from Riverbank Computing, or
- porting the GUI to **PySide6** (Qt for Python, LGPL-3.0), which allows closed-source distribution when the Qt
  libraries stay dynamically linked and replaceable.
