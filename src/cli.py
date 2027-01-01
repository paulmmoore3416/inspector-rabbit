"""
Inspector Rabbit - command-line interface

Runs the same lookups as the GUI without a display, for servers, SSH
sessions and scripts. Network privacy settings (Tor / proxy / kill switch)
from the GUI's Settings page apply here too, and can be overridden per run.

    inspector-rabbit username torvalds
    inspector-rabbit domain example.com --json
    inspector-rabbit ip 8.8.8.8 1.1.1.1 -o ips.json
    inspector-rabbit email -f addresses.txt --tor
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from typing import Dict, Iterable, List

from .modules import net
from .modules.config import load_settings
from .modules.lookups import LOOKUPS, run_lookup

APP_VERSION = net.APP_VERSION

_USE_COLOR = sys.stdout.isatty() and os.environ.get('NO_COLOR') is None


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


HELP = {
    'username': 'check a username across hundreds of sites',
    'domain': 'WHOIS/RDAP, DNS, email security and HTTP for a domain',
    'email': 'MX, disposable/free provider, Gravatar and breach data for an address',
    'ip': 'geolocation, reverse DNS, network owner and abuse contact for an IP or host',
    'phone': 'parse and classify a phone number (offline)',
    'cert': 'Certificate Transparency: certificates and subdomains for a domain',
    'breach': 'breach records for an email, username or domain',
    'social': 'public profile data from social platforms for a username',
    'search': 'web search with dork operators (SearXNG first when configured)',
    'netscan': 'find devices and open services on your own networks (default: every local network)',
    'bluetooth': 'scan nearby Bluetooth devices and detect location trackers (AirTag, SmartTag, Tile...)',
}

# Modules that need no target: what to use when none is given
DEFAULT_TARGETS = {'netscan': 'auto', 'bluetooth': 'auto'}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='inspector-rabbit',
        description='Inspector Rabbit OSINT suite. With no command the desktop app starts.',
        epilog='Run "inspector-rabbit <command> -h" for help on one command.')
    p.add_argument('--version', action='version', version=f'Inspector Rabbit {APP_VERSION} · © 2026 Paul Moore · MIT License')
    sub = p.add_subparsers(dest='command', metavar='<command>')
    sub.add_parser('gui', help='start the desktop app (default)')
    for name in LOOKUPS:
        sp = sub.add_parser(name, help=HELP.get(name, ''), description=HELP.get(name, ''))
        sp.add_argument('targets', nargs='*', metavar='target')
        sp.add_argument('-f', '--file', help='read targets from a file (one per line, # comments; "-" = stdin)')
        sp.add_argument('--json', action='store_true', help='print JSON instead of a summary')
        sp.add_argument('-o', '--output', help='also write the full JSON results to this file')
        net_grp = sp.add_mutually_exclusive_group()
        net_grp.add_argument('--tor', action='store_true', help='route through Tor (127.0.0.1:9050) with the kill switch on')
        net_grp.add_argument('--proxy', metavar='URL', help='route through a SOCKS5/HTTP proxy, e.g. socks5h://host:1080')
        net_grp.add_argument('--direct', action='store_true', help='ignore any proxy configured in Settings')
        sp.add_argument('--timeout', type=int, help='per-request timeout in seconds')
        sp.add_argument('--threads', type=int, help='parallel requests (username checks)')
        if name == 'breach':
            sp.add_argument('--type', choices=['email', 'username', 'domain'],
                            help='what the target is (guessed from its shape when omitted)')
        if name == 'phone':
            sp.add_argument('--region', default=None,
                            help='default region for numbers without a +country code (e.g. US, GB)')
        if name == 'netscan':
            sp.add_argument('--ports', choices=['none', 'quick', 'standard', 'deep'], default=None,
                            help='service scan depth: none, quick (top 20), standard (top 100 + versions), '
                                 'deep (top 1000 + versions + OS). Default: quick')
            sp.add_argument('--allow-public', action='store_true',
                            help='allow public targets (only systems you own or are authorised to test)')
            sp.add_argument('--forget', action='store_true', help='clear the known-device baseline first')
        if name == 'bluetooth':
            sp.add_argument('--duration', type=int, default=None, help='scan length in seconds (default 12)')
            sp.add_argument('--watch', type=float, metavar='MINUTES',
                            help='keep scanning every MINUTES and report trackers that follow you')
            sp.add_argument('--forget', action='store_true', help='clear the tracker sighting history first')
    return p


def read_targets(args) -> List[str]:
    targets = list(args.targets or [])
    if args.file:
        if args.file == '-':
            lines = sys.stdin.read().splitlines()
        else:
            with open(args.file, encoding='utf-8-sig') as fh:
                lines = fh.read().splitlines()
        for line in lines:
            line = line.strip()
            if line and not line.startswith('#'):
                targets.append(line.split(',')[0].strip())    # first CSV column
    seen, out = set(), []
    for t in targets:
        t = t.strip()
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out


def effective_settings(args) -> Dict:
    s = load_settings()
    if args.tor:
        s.update(proxy_mode='tor', kill_switch=True)
    elif args.proxy:
        s.update(proxy_mode='custom', proxy_url=args.proxy, kill_switch=True)
    elif args.direct:
        s.update(proxy_mode='off', kill_switch=False)
    if args.timeout:
        s['request_timeout'] = args.timeout
    if args.threads:
        s['max_threads'] = args.threads
    if getattr(args, 'type', None):
        s['breach_type'] = args.type
    if getattr(args, 'region', None):
        s['default_region'] = args.region.upper()
    if getattr(args, 'ports', None):
        s['netscan_ports'] = args.ports
    if getattr(args, 'allow_public', False):
        s['netscan_allow_public'] = True
    if getattr(args, 'duration', None):
        s['bt_duration'] = args.duration
    return s


# ── human-readable output ────────────────────────────────────────────────────

def _fmt_value(v) -> str:
    if isinstance(v, bool):
        return _c('32', 'yes') if v else _c('2', 'no')
    if v in (None, '', [], {}):
        return _c('2', '—')
    if isinstance(v, list):
        if all(not isinstance(x, (dict, list)) for x in v):
            return ', '.join(str(x) for x in v)
        return f"{len(v)} item(s)"
    if isinstance(v, dict):
        return ', '.join(f"{k}={_fmt_value(x)}" for k, x in v.items() if x not in (None, '', [], {}))
    return str(v)


def render(module: str, target: str, result: Dict) -> str:
    lines = [_c('1;36', f"── {module} · {target} ") + _c('2', '─' * max(0, 60 - len(module) - len(target)))]
    if module == 'username':
        lines.append(f"  found on {_c('1;32', str(result.get('found_count', 0)))} of "
                     f"{result.get('sites_checked', 0)} sites"
                     + (_c('33', f"  ({len(result.get('errors', []))} unreachable/blocked)")
                        if result.get('errors') else ''))
        for f in result.get('found', []):
            lines.append(f"  {_c('32', '✔')} {f['site']:<24} {f['url']}")
        return '\n'.join(lines)
    if module == 'breach':
        sev = result.get('highest_severity', 'low')
        col = {'high': '31', 'medium': '33'}.get(sev, '32')
        lines.append(f"  {result.get('total', 0)} breach record(s) · highest severity {_c(col, sev)} · "
                     f"sources: {', '.join(result.get('sources_checked', [])) or '—'}")
        for b in result.get('breaches', []):
            lines.append(f"  • {b.get('breach_name', '?'):<28} {b.get('date', ''):<12} "
                         f"{_c({'high': '31', 'medium': '33'}.get(b.get('severity'), '2'), b.get('severity', ''))}"
                         f"  [{b.get('source', '')}]")
        for e in result.get('errors', []):
            lines.append(_c('33', f"  ! {e}"))
        return '\n'.join(lines)
    if module == 'social':
        lines.append(f"  {result.get('found', 0)} verified profile(s)")
        for p in result.get('profiles', []):
            extra = ' · '.join(x for x in (p.get('display_name'), p.get('location'),
                                            f"followers {p['followers']}" if p.get('followers') not in ('—', '') else '')
                               if x)
            lines.append(f"  {_c('32', '✔')} {p['platform']:<12} {p['url']}" + (f"  ({extra})" if extra else ''))
        for u in result.get('unverified', []):
            lines.append(_c('2', f"  ? {u['platform']:<12} {u['url']}  (needs manual check)"))
        return '\n'.join(lines)
    if module == 'search':
        lines.append(f"  {result.get('total', 0)} result(s) via {result.get('engine', '?')}")
        if result.get('error') or result.get('note'):
            lines.append(_c('33', f"  ! {result.get('error') or result.get('note')}"))
        for r in result.get('results', []):
            lines.append(f"  • {_c('1', r.get('title', '')[:90])}\n    {_c('36', r.get('url', ''))}")
        return '\n'.join(lines)
    if module == 'netscan':
        return render_netscan(lines, result)
    if module == 'bluetooth':
        return render_bluetooth(lines, result)
    if module == 'cert':
        lines.append(f"  {result.get('total_certs', 0)} certificate(s) · "
                     f"{len(result.get('subdomains', []))} name(s) · source: {result.get('source', '')}")
        if result.get('error'):
            lines.append(_c('31', f"  ! {result['error']}"))
        for s in result.get('subdomains', []):
            lines.append(f"    {s}")
        return '\n'.join(lines)

    skip = {'found', 'latest', 'breaches'} if module != 'email' else set()
    for k, v in result.items():
        if k in skip:
            continue
        if k == 'breaches' and isinstance(v, list):
            v = [f"{b.get('name')} ({b.get('date') or '?'})" for b in v]
        if k == 'dns' and isinstance(v, dict):
            lines.append(f"  {'dns':<20}")
            for rt, vals in v.items():
                for val in vals:
                    lines.append(f"    {rt:<8} {val}")
            continue
        if k == 'email_security' and isinstance(v, dict):
            lines.append(f"  {'spf':<20} {_fmt_value(v.get('spf'))}")
            lines.append(f"  {'dmarc':<20} {_fmt_value(v.get('dmarc'))}")
            for f in v.get('findings', []):
                lines.append(_c('33', f"  ! {f}"))
            continue
        label = k.replace('_', ' ')
        val = _fmt_value(v)
        if 'error' in k:
            val = _c('33', val)
        lines.append(f"  {label:<20} {val}")
    return '\n'.join(lines)


def render_netscan(lines: List[str], r: Dict) -> str:
    for n in r.get('networks', []):
        lines.append(f"  {_c('1', n['cidr'])} on {n.get('iface') or '?'} · {n['devices']} device(s) via {n['method']}"
                     + (_c('2', ' · first scan, baseline saved') if n.get('first_scan') else '')
                     + (_c('1;31', f" · {n['new']} NEW") if n.get('new') else ''))
    lines.append('')
    lines.append(_c('2', f"  {'IP':<16} {'MAC':<18} {'VENDOR':<26} {'NAME':<28} PORTS"))
    for h in r.get('hosts', []):
        tag = _c('1;31', 'NEW ') if h.get('new') else ('GW  ' if h.get('is_gateway') else
                                                      ('ME  ' if h.get('is_self') else '    '))
        ports = ','.join(str(p['port']) for p in h.get('ports', []))
        lines.append(f"{tag}{h['ip']:<16} {h.get('mac') or '—':<18} {(h.get('vendor') or '')[:25]:<26} "
                     f"{(h.get('hostname') or '')[:27]:<28} {ports}")
        for p in h.get('ports', []):
            if p.get('product') or p.get('risk'):
                lines.append(_c('2', f"      {p['port']}/{p.get('proto', 'tcp')} {p.get('service', '')} {p.get('product', '')}")
                             + (_c('33', f"  ! {p['risk']}") if p.get('risk') else ''))
        if h.get('os'):
            lines.append(_c('2', f"      OS: {h['os']}"))
    if r.get('tailnet'):
        lines.append('')
        lines.append(_c('1', '  Tailnet'))
        for p in r['tailnet']:
            lines.append(f"    {_c('32', '●') if p['online'] else _c('2', '○')} {p['hostname']:<24} {p['ip']:<16} {p['os']}")
    for w in r.get('warnings', []):
        lines.append(_c('33', f"  ! {w}"))
    lines.append(_c('2', f"  {r.get('total', 0)} device(s), {r.get('open_ports', 0)} open port(s), "
                         f"{len(r.get('risks', []))} risk(s) in {r.get('duration', 0)} s"))
    return '\n'.join(lines)


def render_bluetooth(lines: List[str], r: Dict) -> str:
    for a in r.get('alerts', []):
        lines.append(_c('1;31', f"  ⚠ {a['message']}  ({a['address']}, {a['rssi']} dBm)"))
    lines.append(_c('2', f"  {'ADDRESS':<18} {'RSSI':>5} {'~DIST':>6}  {'NAME':<22} {'MAKER':<24} KIND"))
    for d in r.get('devices', []):
        dist = f"{d['distance_m']}m" if d.get('distance_m') is not None else 'far'
        mark = _c('1;33', 'TRK ') if d.get('tracker') and d['tracker']['confidence'] == 'high' else '    '
        lines.append(f"{mark}{d['address']:<18} {d.get('rssi') or '':>5} {dist:>6}  {(d.get('name') or '—')[:21]:<22} "
                     f"{(d.get('manufacturer') or '')[:23]:<24} {d.get('kind') or ', '.join(d.get('services', [])[:2])}")
    for t in r.get('trackers', []):
        col = '33' if t['confidence'] == 'high' else '2'
        lines.append(_c(col, f"  • {t['type']} at ~{t.get('distance_m') or '?'} m, seen {t['seen_count']}x"
                             f" over {t['seen_minutes']} min: {t['note']}"))
    lines.append(_c('2', f"  {r.get('total', 0)} device(s), {len(r.get('trackers', []))} tracker(s) in {int(r.get('duration', 0))} s"))
    return '\n'.join(lines)


def _watch_bluetooth(args, settings, stop) -> int:
    from .modules import bt_scanner
    every = max(0.5, args.watch) * 60
    print(_c('2', f"watching for trackers: a {settings.get('bt_duration', 12)} s scan every "
                  f"{args.watch:g} min. Ctrl-C to stop."), file=sys.stderr)
    rounds = 0
    while not stop.is_set():
        rounds += 1
        try:
            r = bt_scanner.scan(settings.get('bt_duration', 12), should_stop=stop.is_set)
        except bt_scanner.BluetoothUnavailable as e:
            print(_c('31', f"✘ {e}"), file=sys.stderr)
            return 1
        stamp = time.strftime('%H:%M:%S')
        trk = [t for t in r['trackers'] if t['confidence'] == 'high']
        print(f"[{stamp}] round {rounds}: {r['total']} device(s), {len(trk)} tracker(s)", flush=True)
        for t in trk:
            print(f"    {t['type']} {t['address']} ~{t.get('distance_m') or '?'} m, seen {t['seen_count']}x / "
                  f"{t['seen_minutes']} min", flush=True)
        for a in r['alerts']:
            print(_c('1;31', f"  ⚠ {a['message']}"), flush=True)
            if args.json:
                print(json.dumps({'time': stamp, **a}), flush=True)
        stop.wait(every)
    return 130


# ── main ─────────────────────────────────────────────────────────────────────

def _onion(argv: List[str]) -> int:
    """`inspector-rabbit onion search|crawl|stats …` — the private onion search engine."""
    from .modules import onion_engine
    if argv and argv[0] == 'crawl' and not any(a.startswith('--tor') for a in argv):
        from .modules import tor_manager
        port = tor_manager.ensure_running(lambda p: print(f'Tor {p}%', file=sys.stderr))
        argv = ['--tor', f'127.0.0.1:{port}', *argv]
    return onion_engine.main(argv or ['--help'])


def run(argv: Iterable[str]) -> int:
    argv = list(argv)
    if argv[:1] == ['onion']:
        return _onion(argv[1:])
    args = build_parser().parse_args(argv)
    if args.command in (None, 'gui'):
        return -1                                   # caller starts the GUI
    module = args.command
    try:
        targets = read_targets(args)
    except OSError as e:
        print(f"inspector-rabbit: cannot read targets: {e}", file=sys.stderr)
        return 2
    if not targets and module in DEFAULT_TARGETS:
        targets = [DEFAULT_TARGETS[module]]
    if not targets:
        print(f"inspector-rabbit {module}: no target given (pass one or use -f FILE)", file=sys.stderr)
        return 2

    settings = effective_settings(args)
    net.configure(settings)
    from .modules import legal
    if not legal.acknowledged(settings):
        print(_c('1;33', legal.NOTICE_TITLE.upper()) + "\n" + legal.NOTICE_TEXT + "\n", file=sys.stderr)
        try:
            legal.record_ack()
        except OSError:
            pass
    quiet = args.json
    if not quiet:
        print(_c('2', f"network: {net.describe()}"), file=sys.stderr)
    if net.kill_switch_on() and not net.proxy_reachable(force=True):
        print(f"inspector-rabbit: kill switch — {net.describe()} is not reachable; nothing was sent.",
              file=sys.stderr)
        return 3

    stop = threading.Event()

    def _sigint(_sig, _frm):
        if stop.is_set():
            os._exit(130)
        stop.set()
        print(_c('33', "\nstopping… (Ctrl-C again to quit now)"), file=sys.stderr)
    signal.signal(signal.SIGINT, _sigint)

    if getattr(args, 'forget', False):
        from .modules import bt_scanner, net_scanner
        (net_scanner.forget_baseline if module == 'netscan' else bt_scanner.forget_history)()
    if module == 'bluetooth' and getattr(args, 'watch', None):
        return _watch_bluetooth(args, settings, stop)

    results, failures = [], 0
    for i, target in enumerate(targets, 1):
        if stop.is_set():
            break
        if not quiet and len(targets) > 1:
            print(_c('2', f"[{i}/{len(targets)}] {target}"), file=sys.stderr)
        def _progress(ev, _tty=sys.stderr.isatty() and not quiet):
            if _tty and ev.get('type') == 'progress':
                unit = ' s' if module == 'bluetooth' else ' checked'
                print(f"\r  {ev['done']}/{ev['total']}{unit}", end='', file=sys.stderr, flush=True)
                if ev['done'] == ev['total']:
                    print('\r' + ' ' * 30 + '\r', end='', file=sys.stderr, flush=True)
        try:
            res = run_lookup(module, target, settings, stop.is_set, _progress)
            entry = {'module': module, 'target': target, 'ok': True, 'result': res}
        except net.ProxyUnavailable as e:
            entry = {'module': module, 'target': target, 'ok': False, 'error': str(e)}
        except Exception as e:                       # keep going on a bad target
            entry = {'module': module, 'target': target, 'ok': False,
                     'error': f"{type(e).__name__}: {e}"}
        results.append(entry)
        if not entry['ok']:
            failures += 1
            if not quiet:
                print(_c('31', f"✘ {target}: {entry['error']}"), file=sys.stderr)
        elif not quiet:
            print(render(module, target, entry['result']) + '\n', flush=True)

    payload = results[0] if len(results) == 1 and len(targets) == 1 else results
    if args.json:
        json.dump(payload, sys.stdout, indent=2, default=str, ensure_ascii=False)
        sys.stdout.write('\n')
    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as fh:
                json.dump(payload, fh, indent=2, default=str, ensure_ascii=False)
            if not quiet:
                print(_c('2', f"saved {args.output}"), file=sys.stderr)
        except OSError as e:
            print(f"inspector-rabbit: cannot write {args.output}: {e}", file=sys.stderr)
            return 2
    if stop.is_set():
        return 130
    return 1 if failures and failures == len(results) else 0
