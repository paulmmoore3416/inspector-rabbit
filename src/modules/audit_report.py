"""
Inspector Rabbit - Client audit report

Runs a security & privacy check-up for one client (their emails, usernames,
phone numbers and business domains, plus optional network and Bluetooth
sweeps), turns the raw results into risk-ranked findings with plain-English
fixes, and renders a client-ready HTML/PDF report with the source credits that
data providers require.

Only run an audit on people and systems covered by a signed authorisation:
the report records the authorisation reference you enter.
"""

from __future__ import annotations

import datetime as _dt
import html as _html
from typing import Callable, Dict, List, Optional

from . import sources
from .lookups import run_lookup

StopFn = Optional[Callable[[], bool]]
ProgressFn = Optional[Callable[[Dict], None]]

SEV_ORDER = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}
SEV_LABEL = {'high': '🔴 High', 'medium': '🟠 Medium', 'low': '🟢 Low', 'info': 'ℹ️ Info'}

PORT_FIX = {
    23: 'Turn off Telnet on this device and use SSH or the vendor app instead.',
    21: 'Turn off FTP, or replace it with SFTP.',
    445: 'Turn off file sharing on this device if it is not needed, or restrict it to trusted devices '
         'and require a password.',
    139: 'Turn off NetBIOS / legacy file sharing.',
    3389: 'Turn off Remote Desktop, or allow it only over a VPN with a strong password and two-factor sign-in.',
    5900: 'Turn off VNC, or allow it only over a VPN with a strong password.',
    6379: 'Set a Redis password and bind it to localhost.',
    27017: 'Enable MongoDB authentication and bind it to localhost.',
    9200: 'Enable Elasticsearch security and bind it to localhost.',
    1883: 'Require a username and password on the MQTT broker.',
    161: 'Turn off SNMP, or change the community string from the default.',
    2049: 'Turn off NFS shares that are not needed, or restrict them to specific devices.',
}


def _f(sev: str, area: str, title: str, detail: str, fix: str, effort: str = '15 min') -> Dict:
    return {'severity': sev, 'area': area, 'title': title, 'detail': detail, 'fix': fix, 'effort': effort}


# ── Run ───────────────────────────────────────────────────────────────────────

def run_audit(client: Dict, settings: Dict = None, should_stop: StopFn = None,
              on_progress: ProgressFn = None) -> Dict:
    """client: name, authorisation, emails[], usernames[], phones[], domains[],
    netscan (bool), netscan_ports, bluetooth (bool), bt_duration."""
    settings = dict(settings or {})
    stop = should_stop or (lambda: False)
    emit = on_progress or (lambda e: None)
    steps = ([('breach', e) for e in client.get('emails', [])] +
             [('email', e) for e in client.get('emails', [])] +
             [('username', u) for u in client.get('usernames', [])] +
             [('phone', p) for p in client.get('phones', [])] +
             [('domain', d) for d in client.get('domains', [])] +
             ([('netscan', 'auto')] if client.get('netscan') else []) +
             ([('bluetooth', str(client.get('bt_duration', 15)))] if client.get('bluetooth') else []))
    if client.get('netscan_ports'):
        settings['netscan_ports'] = client['netscan_ports']
    raw: Dict[str, List] = {}
    errors: List[str] = []
    started = _dt.datetime.now()
    for i, (module, target) in enumerate(steps, 1):
        if stop():
            break
        emit({'type': 'log', 'message': f'[{i}/{len(steps)}] {module}: {target}'})
        emit({'type': 'progress', 'done': i - 1, 'total': len(steps)})
        try:
            res = run_lookup(module, target, settings, should_stop=stop,
                             on_progress=lambda e: emit(e) if e.get('type') == 'log' else None)
            raw.setdefault(module, []).append(res)
        except Exception as e:
            errors.append(f'{module} {target}: {e}')
            emit({'type': 'log', 'message': f'  ✗ {e}'})
    emit({'type': 'progress', 'done': len(steps), 'total': len(steps)})
    audit = {'client': client, 'raw': raw, 'errors': errors, 'started': started.isoformat(timespec='seconds'),
             'finished': _dt.datetime.now().isoformat(timespec='seconds'), 'stopped': stop()}
    audit['findings'] = build_findings(raw)
    audit['attribution'] = attribution_for(raw)
    return audit


# ── Findings ──────────────────────────────────────────────────────────────────

def build_findings(raw: Dict) -> List[Dict]:
    out: List[Dict] = []
    for b in raw.get('breach', []):
        items = b.get('breaches') or []
        if not items:
            out.append(_f('info', 'Breaches', f"No known breaches for {b.get('query')}",
                          f"Checked: {', '.join(b.get('sources_checked') or []) or 'breach sources'}.", 'None needed.', '—'))
            continue
        for x in items:
            sev = x.get('severity') or 'low'
            classes = ', '.join(x.get('data_classes') or []) or 'unspecified data'
            pw = 'password' in classes.lower()
            fix = ('Change this password everywhere it was used, use a password manager so every site has a '
                   'unique password, and turn on two-factor sign-in.' if pw else
                   'Be alert for phishing that uses these details; turn on two-factor sign-in for this email.')
            out.append(_f(sev, 'Breaches', f"{x.get('breach_name')} breach exposed {b.get('query')}",
                          f"{x.get('date') or 'Date unknown'} · exposed: {classes} · source: {x.get('source')}",
                          fix, '20 min' if pw else '10 min'))
    for e in raw.get('email', []):
        if e.get('gravatar'):
            prof = e.get('gravatar_profile') or {}
            extra = ', '.join(k for k in ('display_name', 'location', 'job_title', 'company') if prof.get(k))
            out.append(_f('low', 'Footprint', f"Public Gravatar profile for {e.get('email')}",
                          'Anyone with the email address can see the profile picture' +
                          (f' and: {extra}' if extra else '') + '.',
                          'Remove personal details or delete the profile at gravatar.com if not needed.', '5 min'))
    for u in raw.get('username', []):
        n = u.get('found_count', 0)
        if n:
            sites = ', '.join(x['site'] for x in (u.get('found') or [])[:12])
            out.append(_f('medium' if n >= 15 else 'low', 'Footprint',
                          f"Username \"{u.get('username')}\" found on {n} site(s)",
                          f"Including: {sites}{'…' if n > 12 else ''}. One username across many sites lets "
                          f"anyone link those accounts together.",
                          'Delete accounts you no longer use, make profiles private, and consider different '
                          'usernames for sensitive accounts.', '1 hr'))
    for p in raw.get('phone', []):
        if p.get('valid'):
            out.append(_f('info', 'Footprint', f"Phone {p.get('formatted') or p.get('phone')}",
                          f"{p.get('type') or 'number'} · {p.get('carrier') or 'carrier unknown'} · "
                          f"{p.get('region') or p.get('country') or ''}",
                          'Ask your carrier for a port-out PIN / SIM lock to prevent SIM-swap attacks.', '10 min'))
    for d in raw.get('domain', []):
        for msg in (d.get('email_security') or {}).get('findings', []):
            out.append(_f('medium', 'Business domain', f"{d.get('domain')}: {msg}",
                          'Without SPF and DMARC, criminals can send email that appears to come from this domain.',
                          'Publish SPF and DMARC records (start with p=none, then move to quarantine).', '30 min'))
    for n in raw.get('netscan', []):
        for r in n.get('risks') or []:
            out.append(_f('high', 'Network', f"{r.get('risk')} on {r.get('ip')}",
                          f"Port {r.get('port')} ({r.get('service') or 'service'}) is open on the local network.",
                          PORT_FIX.get(r.get('port'), 'Turn this service off if it is not needed.'), '15 min'))
        for d in n.get('new_devices') or []:
            label = d.get('hostname') or d.get('vendor') or 'unknown device'
            out.append(_f('medium', 'Network', f"New device on the network: {label} ({d.get('ip')})",
                          f"MAC {d.get('mac') or 'unknown'} was not in the previous baseline.",
                          'Confirm you recognise this device; if not, remove it and change the Wi-Fi password.',
                          '10 min'))
        out.append(_f('info', 'Network', f"{n.get('total', 0)} device(s) on {len(n.get('networks') or [])} network(s)",
                      f"{n.get('open_ports', 0)} open service port(s) in total.", 'Keep the device list as a baseline.', '—'))
    for b in raw.get('bluetooth', []):
        for a in b.get('alerts') or []:
            out.append(_f('high', 'Trackers', a.get('message') or 'A tracker may be travelling with you',
                          f"Device {a.get('address')}, signal {a.get('rssi')} dBm.",
                          'Search bags, car and clothing; if found, photograph it, then follow your safety plan '
                          'before disabling it (removal can alert whoever placed it).', '30 min'))
        for t in b.get('trackers') or []:
            if t.get('following'):
                continue
            sev = 'high' if t.get('confidence') == 'high' and t.get('separated') else 'info'
            out.append(_f(sev, 'Trackers', f"{t.get('type')} nearby",
                          f"{t.get('note')} · about {t.get('distance_m') or '?'} m away.",
                          'Check whether it belongs to someone in the household.' if sev == 'info' else
                          'A tracker separated from its owner is near you: search for it now.', '10 min'))
        if not b.get('trackers'):
            out.append(_f('info', 'Trackers', 'No item trackers detected',
                          f"{b.get('total', 0)} Bluetooth device(s) seen during a {b.get('duration')} s sweep.",
                          'Repeat the sweep in the car and other locations.', '—'))
    out.sort(key=lambda f: (SEV_ORDER.get(f['severity'], 9), f['area']))
    return out


def attribution_for(raw: Dict) -> List[str]:
    used = set()
    for b in raw.get('breach', []):
        for x in b.get('breaches') or []:
            src = (x.get('source') or '').lower()
            if 'hibp' in src or 'pwned' in src:
                used.add('hibp')
            if 'xposedornot' in src:
                used.add('xposedornot')
    return sources.attribution(sorted(used))


# ── HTML ──────────────────────────────────────────────────────────────────────

def _e(v) -> str:
    return _html.escape(str(v if v is not None else ''))


CSS = """
body { font-family: 'Liberation Sans', Arial, sans-serif; color: #111; font-size: 10.5pt; line-height: 1.45; margin: 28px; }
h1 { font-size: 20pt; margin: 0 0 4px; } h2 { font-size: 13pt; border-bottom: 1px solid #999; margin-top: 22px; }
table { border-collapse: collapse; width: 100%; margin: 6px 0; } td, th { border: 1px solid #999; padding: 5px 7px;
vertical-align: top; text-align: left; } th { background: #eee; } .muted { color: #555; font-size: 9pt; }
.high { color: #b42318; font-weight: bold; } .medium { color: #b54708; font-weight: bold; } .low { color: #067647; }
.info { color: #555; }
"""


def render_html(audit: Dict, prepared_by: str = '', business: str = '') -> str:
    c = audit['client']
    f = audit['findings']
    counts = {s: sum(1 for x in f if x['severity'] == s) for s in SEV_ORDER}
    date = audit['finished'][:10]
    actionable = [x for x in f if x['severity'] != 'info']
    top = actionable[0]['title'] if actionable else 'No urgent issues were found.'
    level = 'High' if counts['high'] else 'Medium' if counts['medium'] else 'Low'
    services = [s for s, on in (('Digital footprint', c.get('emails') or c.get('usernames') or c.get('phones')),
                                ('Business domain', c.get('domains')), ('Network check', c.get('netscan')),
                                ('Tracker sweep', c.get('bluetooth'))) if on]
    h = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Security &amp; Privacy Check-up: {_e(c.get('name'))}"
         f"</title><style>{CSS}</style></head><body>",
         "<h1>Security &amp; Privacy Check-up Report</h1>",
         f"<p><b>Prepared for:</b> {_e(c.get('name'))} &nbsp;·&nbsp; <b>Prepared by:</b> {_e(prepared_by)}"
         f"{', ' + _e(business) if business else ''} &nbsp;·&nbsp; <b>Date:</b> {_e(date)}<br>"
         f"<b>Engagement:</b> {_e(', '.join(services) or 'Check-up')} under authorisation "
         f"{_e(c.get('authorisation') or '(reference not recorded)')}. &nbsp;<b>CONFIDENTIAL</b>: prepared for the "
         f"client only.</p>",
         "<h2>1. Summary</h2>",
         f"<p>Overall risk: <b>{level}</b>. {len(actionable)} issue(s) to act on. Most important: {_e(top)}</p>",
         "<table><tr><th>Risk</th><th>Findings</th></tr>"]
    for s in ('high', 'medium', 'low', 'info'):
        h.append(f"<tr><td class='{s}'>{SEV_LABEL[s]}</td><td>{counts[s]}</td></tr>")
    h.append("</table><h2>2. Priority fix list</h2>")
    if actionable:
        groups: Dict[str, List[Dict]] = {}
        for x in actionable:                      # one row per distinct fix, most severe first
            groups.setdefault(x['fix'], []).append(x)
        h.append("<table><tr><th>#</th><th>What to do</th><th>Why</th><th>Risk</th><th>Effort</th><th>Done</th></tr>")
        for i, items in enumerate(groups.values(), 1):
            x = items[0]
            why = x['title'] + (f" (and {len(items) - 1} similar finding(s), listed below)" if len(items) > 1 else '')
            h.append(f"<tr><td>{i}</td><td>{_e(x['fix'])}</td><td>{_e(why)}</td>"
                     f"<td class='{x['severity']}'>{SEV_LABEL[x['severity']]}</td><td>{_e(x['effort'])}</td>"
                     f"<td>☐</td></tr>")
        h.append("</table>")
    else:
        h.append("<p>Nothing needs fixing right now.</p>")
    sec = 3
    for area in ('Breaches', 'Footprint', 'Business domain', 'Network', 'Trackers'):
        items = [x for x in f if x['area'] == area]
        if not items:
            continue
        h.append(f"<h2>{sec}. {_e(area)}</h2><table><tr><th>Risk</th><th>Finding</th><th>Details</th></tr>")
        for x in items:
            h.append(f"<tr><td class='{x['severity']}'>{SEV_LABEL[x['severity']]}</td><td>{_e(x['title'])}</td>"
                     f"<td>{_e(x['detail'])}</td></tr>")
        h.append("</table>")
        sec += 1
    for n in audit['raw'].get('netscan', []):
        h.append("<h3>Device inventory</h3><table><tr><th>Address</th><th>Name</th><th>Maker</th><th>Open services</th></tr>")
        for d in n.get('hosts') or []:
            ports = ', '.join(f"{p.get('port')}/{p.get('service') or '?'}" for p in d.get('ports') or [])
            h.append(f"<tr><td>{_e(d.get('ip'))}</td><td>{_e(d.get('hostname'))}</td><td>{_e(d.get('vendor'))}</td>"
                     f"<td>{_e(ports)}</td></tr>")
        h.append("</table>")
    h.append(f"<h2>{sec}. Method and limits</h2><p>Work was limited to the people, networks, devices and locations "
             "in the signed authorisation, using public sources, breach-notification services and non-destructive "
             "scans. No account or system was accessed without its owner's permission. Findings reflect what was "
             f"visible between {_e(audit['started'].replace('T', ' '))} and {_e(audit['finished'].replace('T', ' '))}; "
             "new exposures can appear at any time and no review can find everything. This report is not legal advice.</p>")
    if audit.get('errors'):
        h.append("<p class='muted'>Checks that could not be completed: " + _e('; '.join(audit['errors'])) + "</p>")
    h.append(f"<h2>{sec + 1}. Sources</h2><p>Tools: Inspector Rabbit (open source, MIT licence), nmap.</p>")
    for a in audit.get('attribution') or []:
        h.append(f"<p>{_e(a)}</p>")
    h.append("</body></html>")
    # Qt's PDF renderer ignores CSS table widths; attributes work in browsers and Qt alike.
    return ''.join(h).replace("<table>", "<table width='100%' border='1' cellspacing='0' cellpadding='5'>")


def html_to_pdf(html: str, path: str) -> str:
    """Render the report to PDF with Qt (works headless)."""
    import os
    from PyQt6.QtGui import QGuiApplication, QPageLayout, QPageSize, QPdfWriter, QTextDocument
    from PyQt6.QtCore import QMarginsF
    app = QGuiApplication.instance()
    if app is None:
        os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
        app = QGuiApplication([])
    writer = QPdfWriter(path)
    writer.setPageLayout(QPageLayout(QPageSize(QPageSize.PageSizeId.Letter), QPageLayout.Orientation.Portrait,
                                     QMarginsF(15, 15, 15, 15), QPageLayout.Unit.Millimeter))
    writer.setTitle('Security & Privacy Check-up Report')
    doc = QTextDocument()
    doc.setHtml(html)
    doc.print(writer)
    return path
