# Copyright (c) 2026 Paul Moore. All rights reserved.
# Proprietary and confidential. Unauthorised copying, use or distribution is prohibited.
"""
Inspector Rabbit - Network Scanner
Discovers devices on your own networks and fingerprints the services they run.

Discovery, fastest first:
  1. arp-scan      — layer-2 sweep; finds every device, even ones that ignore ping
  2. nmap -sn      — ARP/ICMP host discovery (raw sockets when nmap has capabilities)
  3. TCP sweep     — unprivileged fallback: connect to common ports, then read the
                     kernel neighbour table
Service scan: nmap -sV (and -O with raw-socket access), or a TCP connect scan of
common ports when nmap is missing.

Every device is tagged with its hardware vendor (IEEE OUI), reverse-DNS / mDNS name,
whether its MAC is randomised, and whether it is new compared with the last scan of
that network, so an unknown device joining your network stands out.

Only scan networks you own or are authorised to test. Public targets are refused
unless explicitly allowed, and never while a proxy is active: nmap cannot be routed
through Tor, so it would expose your real IP.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import net

ProgressFn = Optional[Callable[[Dict], None]]
StopFn = Optional[Callable[[], bool]]

DATA_DIR = Path(os.path.expanduser('~/.local/share/inspector-rabbit'))
BASELINE_FILE = DATA_DIR / 'net_baseline.json'

OUI_FILES = ('/usr/share/arp-scan/ieee-oui.txt', '/usr/share/nmap/nmap-mac-prefixes')

MAX_HOSTS = 65536            # refuse sweeps larger than a /16
FALLBACK_MAX_HOSTS = 1024    # the unprivileged TCP sweep is slower; cap it at a /22

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 161, 389, 443, 445,
                515, 548, 554, 631, 993, 995, 1080, 1433, 1883, 1900, 2049, 3000, 3306,
                3389, 5000, 5353, 5432, 5900, 6379, 7000, 8000, 8008, 8009, 8080, 8081,
                8443, 8888, 9000, 9100, 9200, 10000, 27017, 32400, 49152, 62078]
SWEEP_PORTS = [80, 443, 22, 445, 139, 53, 62078, 8080, 7000, 5000, 8008, 9100, 554, 1900]

PORT_DEPTHS = {
    'none':     None,
    'quick':    {'top': 20,   'versions': False, 'os': False},
    'standard': {'top': 100,  'versions': True,  'os': False},
    'deep':     {'top': 1000, 'versions': True,  'os': True},
}

_SERVICE_NAMES = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 81: 'http',
    110: 'pop3', 111: 'rpcbind', 135: 'msrpc', 139: 'netbios', 143: 'imap', 161: 'snmp',
    389: 'ldap', 443: 'https', 445: 'smb', 515: 'printer', 548: 'afp', 554: 'rtsp',
    631: 'ipp', 993: 'imaps', 995: 'pop3s', 1080: 'socks', 1433: 'mssql', 1883: 'mqtt',
    1900: 'upnp', 2049: 'nfs', 3000: 'http-alt', 3306: 'mysql', 3389: 'rdp', 5000: 'upnp/http',
    5353: 'mdns', 5432: 'postgres', 5900: 'vnc', 6379: 'redis', 7000: 'airplay', 8000: 'http-alt',
    8008: 'chromecast', 8009: 'chromecast', 8080: 'http-proxy', 8081: 'http-alt', 8443: 'https-alt',
    8888: 'http-alt', 9000: 'http-alt', 9100: 'jetdirect', 9200: 'elasticsearch', 10000: 'webmin',
    27017: 'mongodb', 32400: 'plex', 49152: 'upnp', 62078: 'apple-sync',
}

# Services that deserve a second look on a home or office network
RISKY_PORTS = {
    23: 'Telnet sends passwords in clear text',
    21: 'FTP sends passwords in clear text',
    445: 'SMB file sharing exposed',
    139: 'NetBIOS file sharing exposed',
    3389: 'Remote Desktop exposed',
    5900: 'VNC remote desktop exposed',
    6379: 'Redis usually has no password',
    27017: 'MongoDB often has no password',
    9200: 'Elasticsearch often has no password',
    1883: 'MQTT broker, often unauthenticated',
    161: 'SNMP can leak device configuration',
    2049: 'NFS file shares exposed',
}


class ScanRefused(ValueError):
    """The target is outside what this tool will scan."""


# ── system helpers ────────────────────────────────────────────────────────────

def _run_json(cmd: List[str], timeout: float = 5.0):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return json.loads(out.stdout or 'null')
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def _no_new_privs() -> bool:
    try:
        with open('/proc/self/status') as fh:
            for line in fh:
                if line.startswith('NoNewPrivs:'):
                    return line.split()[1] == '1'
    except OSError:
        pass
    return False


def _in_user_namespace() -> bool:
    """True inside a non-initial user namespace (e.g. a sandboxed systemd user service)."""
    try:
        with open('/proc/self/uid_map') as fh:
            return fh.read().split() != ['0', '0', '4294967295']
    except OSError:
        return False


def _has_raw_caps(path: Optional[str]) -> bool:
    """True when the binary can open raw sockets without sudo (file capabilities)."""
    if not path:
        return False
    if os.geteuid() == 0:
        return True
    if _no_new_privs() or _in_user_namespace():
        return False        # sandboxed: file capabilities don't apply to the host network here
    getcap = shutil.which('getcap')
    if getcap:
        try:
            out = subprocess.run([getcap, path], capture_output=True, text=True, timeout=3).stdout
            return 'cap_net_raw' in out
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        return bool(os.getxattr(path, 'security.capability'))
    except OSError:
        return False


def capabilities() -> Dict:
    arp = shutil.which('arp-scan')
    nmap = shutil.which('nmap')
    return {
        'arp_scan': bool(arp) and _has_raw_caps(arp),
        'nmap': bool(nmap),
        'nmap_raw': _has_raw_caps(nmap),
        'avahi': bool(shutil.which('avahi-resolve-address')),
        'tailscale': bool(shutil.which('tailscale')),
        'setcap_hint': (f"sudo setcap cap_net_raw,cap_net_admin+eip {nmap}"
                        if nmap and not _has_raw_caps(nmap) else ''),
    }


def _iface_kind(name: str) -> str:
    if name.startswith('tailscale') or name.startswith('ts'):
        return 'tailscale'
    if os.path.isdir(f'/sys/class/net/{name}/wireless') or name.startswith('wl'):
        return 'wifi'
    if name.startswith(('docker', 'br-', 'veth', 'virbr', 'podman', 'cni')):
        return 'virtual'
    if name.startswith(('en', 'eth')):
        return 'ethernet'
    return 'other'


def local_networks() -> List[Dict]:
    """IPv4 networks this machine is attached to, default-route ones first."""
    addrs = _run_json(['ip', '-j', 'addr', 'show']) or []
    routes = _run_json(['ip', '-j', 'route', 'show', 'default']) or []
    gateways = {r.get('dev'): r.get('gateway') for r in routes if r.get('gateway')}
    nets = []
    for link in addrs:
        name = link.get('ifname', '')
        if name == 'lo' or 'UP' not in (link.get('flags') or []):
            continue
        for a in link.get('addr_info', []):
            if a.get('family') != 'inet':
                continue
            iface = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
            kind = _iface_kind(name)
            nets.append({
                'iface': name,
                'kind': kind,
                'address': a['local'],
                'cidr': str(iface.network),
                'prefix': a['prefixlen'],
                'gateway': gateways.get(name, ''),
                'default': name in gateways,
                'scannable': a['prefixlen'] < 31 and kind not in ('tailscale',)
                             and link.get('operstate') != 'DOWN',
            })
    nets.sort(key=lambda n: (not n['default'], n['kind'] == 'virtual', n['iface']))
    return nets


# ── vendor lookup ─────────────────────────────────────────────────────────────

_oui: Dict[str, str] = {}
_oui_lock = threading.Lock()


def _load_oui() -> None:
    with _oui_lock:
        if _oui:
            return
        for path in OUI_FILES:
            try:
                with open(path, encoding='utf-8', errors='replace') as fh:
                    for line in fh:
                        if not line or line[0] == '#':
                            continue
                        parts = re.split(r'\s+', line.strip(), maxsplit=1)
                        if len(parts) == 2 and re.fullmatch(r'[0-9A-Fa-f]{6}', parts[0]):
                            _oui.setdefault(parts[0].upper(), parts[1].strip())
            except OSError:
                continue


def is_randomized_mac(mac: str) -> bool:
    """Locally administered bit set: phones and laptops use these for privacy."""
    try:
        return bool(int(mac.replace(':', '').replace('-', '')[:2], 16) & 0x02)
    except ValueError:
        return False


def mac_vendor(mac: str) -> str:
    if not mac:
        return ''
    if is_randomized_mac(mac):
        return 'Private (randomised MAC)'
    _load_oui()
    return _oui.get(mac.replace(':', '').replace('-', '').upper()[:6], '')


# ── target policy ─────────────────────────────────────────────────────────────

def _is_own(addr: ipaddress._BaseAddress) -> bool:
    return addr.is_private or addr.is_link_local or addr.is_loopback or addr in net.TAILSCALE_NET


def parse_target(target: str) -> List[Dict]:
    """
    Turn a target into networks to sweep. Accepts '' / 'auto' (every network this
    machine is on), a CIDR, a single IP, a range like 192.168.1.10-50, or an
    interface name.
    """
    t = (target or '').strip()
    if t.lower() in ('', 'auto', 'local', 'lan'):
        nets = [n for n in local_networks() if n['scannable'] and n['kind'] != 'virtual']
        if not nets:
            raise ScanRefused('No local network found to scan.')
        return [{'cidr': n['cidr'], 'iface': n['iface'], 'gateway': n['gateway'], 'self': n['address'],
                 'label': f"{n['iface']} ({n['kind']})"} for n in nets]
    for n in local_networks():
        if t == n['iface']:
            return [{'cidr': n['cidr'], 'iface': n['iface'], 'gateway': n['gateway'],
                     'self': n['address'], 'label': f"{n['iface']} ({n['kind']})"}]
    m = re.fullmatch(r'(\d+\.\d+\.\d+\.)(\d+)-(\d+)', t)
    if m:
        lo, hi = int(m.group(2)), int(m.group(3))
        if not (0 <= lo <= hi <= 255):
            raise ScanRefused(f'Bad range: {t}')
        ipaddress.ip_address(m.group(1) + str(lo))
        return [{'cidr': t, 'hosts': [f'{m.group(1)}{i}' for i in range(lo, hi + 1)],
                 'iface': '', 'gateway': '', 'self': '', 'label': t}]
    try:
        network = ipaddress.ip_network(t, strict=False)
    except ValueError:
        raise ScanRefused(f'Not a network, IP, range or interface: {t}')
    if network.version != 4:
        raise ScanRefused('IPv6 targets are not supported yet; give an IPv4 network or address.')
    if network.num_addresses > MAX_HOSTS:
        raise ScanRefused(f'{network} has {network.num_addresses:,} addresses; the limit is a /16.')
    iface, gw, me = '', '', ''
    for n in local_networks():
        if ipaddress.ip_network(n['cidr']).overlaps(network):
            iface, gw, me = n['iface'], n['gateway'], n['address']
            break
    return [{'cidr': str(network), 'iface': iface, 'gateway': gw, 'self': me, 'label': str(network)}]


def check_allowed(cidr: str, allow_public: bool = False) -> None:
    """Refuse public targets unless allowed, and always while proxied."""
    net_ = ipaddress.ip_network(cidr.split('-')[0], strict=False)
    if _is_own(net_[0]) and _is_own(net_[-1]):
        return
    if not allow_public:
        raise ScanRefused(
            f'{cidr} is a public address. Only scan systems you own or are authorised to test; '
            'enable "Allow public targets" to continue.')
    if net.proxy_active():
        raise ScanRefused(
            'A proxy/Tor is active, but nmap cannot be routed through it, so a scan of a public '
            'target would expose your real IP. Switch to a direct connection to scan it.')


# ── process runner ────────────────────────────────────────────────────────────

def _run(cmd: List[str], should_stop: StopFn, timeout: float, env: Dict = None) -> Tuple[str, str, int]:
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env={**os.environ, **(env or {})})
    except OSError as e:
        return '', str(e), -1
    out_parts, err_parts = [], []

    def pump(stream, sink):
        for line in iter(stream.readline, ''):
            sink.append(line)
        stream.close()
    t1 = threading.Thread(target=pump, args=(proc.stdout, out_parts), daemon=True)
    t2 = threading.Thread(target=pump, args=(proc.stderr, err_parts), daemon=True)
    t1.start(); t2.start()
    deadline = time.time() + timeout
    while proc.poll() is None:
        if (should_stop and should_stop()) or time.time() > deadline:
            proc.terminate()
            try:
                proc.wait(3)
            except subprocess.TimeoutExpired:
                proc.kill()
            break
        time.sleep(0.15)
    t1.join(2); t2.join(2)
    return ''.join(out_parts), ''.join(err_parts), proc.returncode if proc.returncode is not None else -1


# ── discovery ─────────────────────────────────────────────────────────────────

def parse_arp_scan(text: str) -> List[Dict]:
    hosts = []
    for line in text.splitlines():
        parts = line.split('\t')
        if len(parts) >= 2 and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', parts[0].strip()):
            hosts.append({'ip': parts[0].strip(), 'mac': parts[1].strip().lower(),
                          'vendor': (parts[2].strip() if len(parts) > 2 else '').strip('()')})
    return hosts


def parse_nmap_xml(text: str) -> List[Dict]:
    """Hosts from nmap -oX output, with ports/services/OS when present."""
    start = text.find('<?xml')
    if start < 0:
        start = text.find('<nmaprun')
    if start < 0:
        return []
    try:
        root = ET.fromstring(text[start:])
    except ET.ParseError:
        return []
    hosts = []
    for h in root.findall('host'):
        st = h.find('status')
        if st is not None and st.get('state') != 'up':
            continue
        d: Dict = {'ip': '', 'mac': '', 'vendor': '', 'hostname': '', 'ports': [], 'os': ''}
        for a in h.findall('address'):
            if a.get('addrtype') in ('ipv4', 'ipv6'):
                d['ip'] = a.get('addr', '')
            elif a.get('addrtype') == 'mac':
                d['mac'] = a.get('addr', '').lower()
                d['vendor'] = a.get('vendor', '')
        hn = h.find('hostnames/hostname')
        if hn is not None:
            d['hostname'] = hn.get('name', '')
        for p in h.findall('ports/port'):
            state = p.find('state')
            if state is None or state.get('state') != 'open':
                continue
            svc = p.find('service')
            port = int(p.get('portid', 0))
            entry = {'port': port, 'proto': p.get('protocol', 'tcp'),
                     'service': (svc.get('name') if svc is not None else '') or _SERVICE_NAMES.get(port, ''),
                     'product': ' '.join(x for x in ((svc.get('product', '') if svc is not None else ''),
                                                     (svc.get('version', '') if svc is not None else ''),
                                                     (svc.get('extrainfo', '') if svc is not None else '')) if x)}
            if port in RISKY_PORTS:
                entry['risk'] = RISKY_PORTS[port]
            d['ports'].append(entry)
        osm = h.find('os/osmatch')
        if osm is not None:
            d['os'] = f"{osm.get('name', '')} ({osm.get('accuracy', '?')}%)"
        hosts.append(d)
    return hosts


def _neighbours(network: ipaddress.IPv4Network) -> List[Dict]:
    out = []
    for n in _run_json(['ip', '-j', 'neigh', 'show']) or []:
        ip, mac = n.get('dst', ''), (n.get('lladdr') or '').lower()
        state = n.get('state') or []
        if not mac or 'FAILED' in state or 'INCOMPLETE' in state:
            continue
        try:
            if ipaddress.ip_address(ip) in network:
                out.append({'ip': ip, 'mac': mac, 'vendor': ''})
        except ValueError:
            continue
    return out


def _tcp_probe(ip: str, ports: List[int], timeout: float) -> List[int]:
    found = []
    for p in ports:
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                found.append(p)
        except ConnectionRefusedError:
            found.append(-1)       # host is up, port closed
            break
        except OSError:
            continue
    return found


def _sweep_tcp(hosts: List[str], should_stop: StopFn, emit) -> List[Dict]:
    alive = []
    with ThreadPoolExecutor(max_workers=128) as ex:
        futs = {ex.submit(_tcp_probe, ip, SWEEP_PORTS[:6], 0.6): ip for ip in hosts}
        for i, f in enumerate(as_completed(futs), 1):
            if should_stop and should_stop():
                ex.shutdown(wait=False, cancel_futures=True)
                break
            if f.result():
                alive.append({'ip': futs[f], 'mac': '', 'vendor': ''})
            if i % 32 == 0:
                emit({'type': 'progress', 'done': i, 'total': len(hosts)})
    return alive


def discover(spec: Dict, caps: Dict, should_stop: StopFn, emit) -> Tuple[List[Dict], str]:
    cidr = spec['cidr']
    if spec.get('hosts'):
        targets = spec['hosts']
        network = None
    else:
        network = ipaddress.ip_network(cidr, strict=False)
        targets = None
    on_link = bool(spec.get('iface')) and network is not None

    if caps['arp_scan'] and on_link:
        emit({'type': 'log', 'message': f'arp-scan sweep of {cidr} on {spec["iface"]}'})
        out, err, rc = _run(['arp-scan', '--interface', spec['iface'], '--plain', '--retry', '2',
                             '--format', '${ip}\t${mac}\t${vendor}', cidr],
                            should_stop, timeout=30 + network.num_addresses / 50)
        hosts = parse_arp_scan(out)
        if rc == 0 or hosts:
            return _merge(hosts, _neighbours(network)), 'arp-scan'
        emit({'type': 'log', 'message': f'arp-scan failed: {err.strip()[:160]}'})

    if caps['nmap']:
        priv = caps['nmap_raw']
        emit({'type': 'log', 'message': f'nmap host discovery of {cidr}' + (' (raw sockets)' if priv else '')})
        cmd = ['nmap', '-sn', '-T4', '-oX', '-', '--host-timeout', '20s']
        if priv:
            cmd.insert(1, '--privileged')
        cmd += targets if targets else [cidr]
        out, err, rc = _run(cmd, should_stop, timeout=60 + (network.num_addresses / 20 if network else 30),
                            env={'NMAP_PRIVILEGED': '1'} if priv else None)
        hosts = parse_nmap_xml(out)
        if hosts or rc == 0:
            return _merge(hosts, _neighbours(network) if network else []), 'nmap'
        emit({'type': 'log', 'message': f'nmap failed: {err.strip()[:160]}'})

    all_hosts = targets or [str(h) for h in network.hosts()]
    if len(all_hosts) > FALLBACK_MAX_HOSTS:
        raise ScanRefused(f'Without arp-scan or nmap only networks up to /22 can be swept ({cidr} is larger).')
    emit({'type': 'log', 'message': f'TCP sweep of {len(all_hosts)} addresses (no arp-scan/nmap available)'})
    hosts = _sweep_tcp(all_hosts, should_stop, emit)
    return _merge(hosts, _neighbours(network) if network else []), 'tcp-sweep'


def _merge(primary: List[Dict], extra: List[Dict]) -> List[Dict]:
    by_ip: Dict[str, Dict] = {}
    for h in primary + extra:
        cur = by_ip.setdefault(h['ip'], {'ip': h['ip'], 'mac': '', 'vendor': '', 'hostname': '',
                                         'ports': [], 'os': ''})
        for k in ('mac', 'vendor', 'hostname', 'os'):
            if h.get(k) and not cur.get(k):
                cur[k] = h[k]
        if h.get('ports'):
            cur['ports'] = h['ports']
    return list(by_ip.values())


# ── enrichment ────────────────────────────────────────────────────────────────

def _rdns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ''


def _mdns(ip: str) -> str:
    try:
        out = subprocess.run(['avahi-resolve-address', ip], capture_output=True, text=True, timeout=3).stdout
        parts = out.split()
        return parts[1] if len(parts) >= 2 else ''
    except (OSError, subprocess.SubprocessError):
        return ''


def enrich(hosts: List[Dict], caps: Dict, should_stop: StopFn) -> None:
    def one(h):
        if not h.get('hostname'):
            h['hostname'] = _rdns(h['ip'])
        if not h.get('hostname') and caps.get('avahi'):
            h['hostname'] = _mdns(h['ip'])
        if h.get('mac'):
            h['randomized_mac'] = is_randomized_mac(h['mac'])
            v = (h.get('vendor') or '').lower()
            if h['randomized_mac'] or not v or v.startswith('unknown') or v == '(unknown)':
                h['vendor'] = mac_vendor(h['mac'])
    with ThreadPoolExecutor(max_workers=32) as ex:
        list(ex.map(one, hosts))


# ── service scan ──────────────────────────────────────────────────────────────

def port_scan(ips: List[str], depth: str, caps: Dict, should_stop: StopFn, emit) -> Dict[str, Dict]:
    cfg = PORT_DEPTHS.get(depth)
    if not cfg or not ips:
        return {}
    if caps['nmap']:
        priv = caps['nmap_raw']
        cmd = ['nmap', '-Pn', '-T4', '--open', '-oX', '-', '--top-ports', str(cfg['top']),
               '--host-timeout', '120s' if cfg['top'] > 100 else '60s']
        cmd += ['--privileged', '-sS'] if priv else ['-sT']
        if cfg['versions']:
            cmd += ['-sV', '--version-light']
        if cfg['os'] and priv:
            cmd += ['-O', '--osscan-limit']
        emit({'type': 'log', 'message': f'nmap service scan of {len(ips)} host(s): top {cfg["top"]} ports'
                                        + (', versions' if cfg['versions'] else '')
                                        + (', OS' if cfg['os'] and priv else '')})
        out, err, rc = _run(cmd + ips, should_stop, timeout=120 + 30 * len(ips) * (3 if cfg['versions'] else 1),
                            env={'NMAP_PRIVILEGED': '1'} if priv else None)
        if rc != 0 and not out:
            emit({'type': 'log', 'message': f'nmap service scan failed: {err.strip()[:160]}'})
        return {h['ip']: h for h in parse_nmap_xml(out)}

    ports = COMMON_PORTS[:cfg['top']] if cfg['top'] < len(COMMON_PORTS) else COMMON_PORTS
    emit({'type': 'log', 'message': f'TCP connect scan of {len(ips)} host(s), {len(ports)} common ports'})
    results: Dict[str, Dict] = {}

    def scan_host(ip):
        open_ports = []
        for p in ports:
            if should_stop and should_stop():
                break
            try:
                with socket.create_connection((ip, p), timeout=0.8):
                    e = {'port': p, 'proto': 'tcp', 'service': _SERVICE_NAMES.get(p, ''), 'product': ''}
                    if p in RISKY_PORTS:
                        e['risk'] = RISKY_PORTS[p]
                    open_ports.append(e)
            except OSError:
                continue
        return ip, open_ports
    with ThreadPoolExecutor(max_workers=16) as ex:
        for ip, ports_open in ex.map(scan_host, ips):
            results[ip] = {'ip': ip, 'ports': ports_open}
    return results


# ── baseline (new-device detection) ──────────────────────────────────────────

def _load_baseline() -> Dict:
    try:
        return json.loads(BASELINE_FILE.read_text())
    except (OSError, ValueError):
        return {}


def _save_baseline(data: Dict) -> None:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = BASELINE_FILE.with_suffix('.tmp')
        tmp.write_text(json.dumps(data, indent=1))
        os.chmod(tmp, 0o600)
        tmp.replace(BASELINE_FILE)
    except OSError:
        pass


def network_key(spec: Dict, hosts: List[Dict]) -> str:
    """Identify a network by its gateway's MAC, so the same Wi-Fi is recognised again."""
    gw = spec.get('gateway')
    for h in hosts:
        if gw and h['ip'] == gw and h.get('mac'):
            return f"gw:{h['mac']}"
    return f"net:{spec['cidr']}"


def apply_baseline(key: str, hosts: List[Dict], update: bool = True) -> Tuple[bool, List[Dict]]:
    data = _load_baseline()
    known = data.get(key, {}).get('devices', {})
    first_time = key not in data
    now = int(time.time())
    new = []
    for h in hosts:
        dev_id = h.get('mac') or f"ip:{h['ip']}"
        if dev_id in known:
            h['first_seen'] = known[dev_id].get('first_seen', now)
            h['new'] = False
        else:
            h['first_seen'] = now
            h['new'] = not first_time
            if h['new']:
                new.append(h)
        if update:
            known[dev_id] = {'ip': h['ip'], 'vendor': h.get('vendor', ''), 'hostname': h.get('hostname', ''),
                             'first_seen': h['first_seen'], 'last_seen': now}
    if update:
        data[key] = {'devices': known, 'updated': now}
        _save_baseline(data)
    return first_time, new


def forget_baseline() -> None:
    try:
        BASELINE_FILE.unlink()
    except OSError:
        pass


# ── tailnet ──────────────────────────────────────────────────────────────────

def tailnet_peers() -> List[Dict]:
    st = _run_json(['tailscale', 'status', '--json'], timeout=6)
    if not st:
        return []
    peers = []
    for p in (st.get('Peer') or {}).values():
        if p.get('HostName') == 'funnel-ingress-node':     # Tailscale's Funnel relays, not your devices
            continue
        peers.append({
            'hostname': p.get('HostName', ''),
            'dns_name': (p.get('DNSName') or '').rstrip('.'),
            'ip': (p.get('TailscaleIPs') or [''])[0],
            'os': p.get('OS', ''),
            'online': bool(p.get('Online')),
            'exit_node': bool(p.get('ExitNode')),
            'last_seen': p.get('LastSeen', ''),
        })
    peers.sort(key=lambda x: (not x['online'], x['hostname'].lower()))
    return peers


def honeypot_running() -> str:
    """Name of a honeypot daemon running on this machine, if any."""
    try:
        for pid in os.listdir('/proc'):
            if pid.isdigit():
                try:
                    with open(f'/proc/{pid}/comm') as fh:
                        name = fh.read().strip()
                except OSError:
                    continue
                if name in ('opencanaryd', 'cowrie', 'dionaea', 'tpotce'):
                    return {'opencanaryd': 'OpenCanary'}.get(name, name)
    except OSError:
        pass
    return ''


# ── entry point ──────────────────────────────────────────────────────────────

def _sort_key(h: Dict):
    try:
        return tuple(int(x) for x in h['ip'].split('.'))
    except ValueError:
        return (999,)


def scan(target: str = 'auto', ports: str = 'quick', allow_public: bool = False,
         include_tailnet: bool = True, should_stop: StopFn = None, on_progress: ProgressFn = None) -> Dict:
    emit = on_progress or (lambda e: None)
    started = time.time()
    caps = capabilities()
    specs = parse_target(target)
    for s in specs:
        check_allowed(s['cidr'], allow_public)

    result: Dict = {'target': target or 'auto', 'networks': [], 'hosts': [], 'new_devices': [],
                    'capabilities': caps, 'ports': ports, 'warnings': []}
    if not caps['nmap_raw'] and caps['nmap']:
        result['warnings'].append(
            'nmap has no raw-socket access, so SYN/OS scans are unavailable. Grant it with: '
            + caps['setcap_hint'])

    for spec in specs:
        if should_stop and should_stop():
            break
        hosts, method = discover(spec, caps, should_stop, emit)
        enrich(hosts, caps, should_stop)
        for h in hosts:
            h['network'] = spec['cidr']
            h['is_gateway'] = h['ip'] == spec.get('gateway')
            h['is_self'] = h['ip'] == spec.get('self')
        if spec.get('self') and not any(h['is_self'] for h in hosts):
            hosts.append({'ip': spec['self'], 'mac': '', 'vendor': '', 'hostname': socket.gethostname(),
                          'ports': [], 'os': '', 'network': spec['cidr'], 'is_gateway': False, 'is_self': True})
        key = network_key(spec, hosts)
        first, new = apply_baseline(key, hosts)
        for h in hosts:
            emit({'type': 'hit', 'site': h['ip'], 'url': '',
                  'date': ' · '.join(x for x in (h.get('hostname'), h.get('vendor')) if x)})
        result['networks'].append({'cidr': spec['cidr'], 'iface': spec.get('iface', ''), 'label': spec['label'],
                                   'gateway': spec.get('gateway', ''), 'method': method, 'devices': len(hosts),
                                   'first_scan': first, 'new': len(new)})
        result['hosts'].extend(hosts)
        result['new_devices'].extend({'ip': h['ip'], 'mac': h.get('mac', ''), 'vendor': h.get('vendor', ''),
                                      'hostname': h.get('hostname', '')} for h in new)
        emit({'type': 'log', 'message': f'{spec["cidr"]}: {len(hosts)} device(s) via {method}'
                                        + (f', {len(new)} new' if new else '')})

    if ports != 'none' and result['hosts'] and not (should_stop and should_stop()):
        ips = [h['ip'] for h in result['hosts']]
        scanned = port_scan(ips, ports, caps, should_stop, emit)
        for h in result['hosts']:
            s = scanned.get(h['ip'])
            if s:
                h['ports'] = s.get('ports', [])
                if s.get('os'):
                    h['os'] = s['os']

    pot = honeypot_running()
    if pot:
        for h in result['hosts']:
            if h.get('is_self'):
                for p in h.get('ports', []):
                    if p.pop('risk', None):
                        p['note'] = f'{pot} decoy (expected)'
        result['warnings'].append(
            f'{pot} honeypot is running on this machine: its decoy services appear as open ports on '
            'this host by design and are not counted as risks.')

    result['hosts'].sort(key=_sort_key)
    if include_tailnet and caps['tailscale']:
        result['tailnet'] = tailnet_peers()
    result['total'] = len(result['hosts'])
    result['open_ports'] = sum(len(h.get('ports', [])) for h in result['hosts'])
    result['risks'] = [{'ip': h['ip'], 'port': p['port'], 'service': p.get('service', ''), 'risk': p['risk']}
                       for h in result['hosts'] for p in h.get('ports', []) if p.get('risk')]
    result['duration'] = round(time.time() - started, 1)
    result['stopped'] = bool(should_stop and should_stop())
    return result
