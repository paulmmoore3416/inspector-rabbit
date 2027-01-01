# Copyright (c) 2026 Paul Moore. All rights reserved.
# Proprietary and confidential. Unauthorised copying, use or distribution is prohibited.
"""
Inspector Rabbit - Bluetooth Scanner & Tracker Detection
Lists nearby Bluetooth devices (Low Energy and classic) and flags location trackers.

Uses BlueZ over D-Bus through `bleak`; no root needed. For every device it decodes:
  - the manufacturer (Bluetooth SIG company identifiers),
  - what it is, where the advertisement reveals it (Apple Continuity types,
    Google Fast Pair, Microsoft Swift Pair, ...), plus advertised services,
  - signal strength and a rough distance estimate.

Tracker detection covers:
  - Apple Find My accessories (AirTag & third-party Find My tags). An accessory
    *separated from its owner* sends a long status frame. That frame is the
    signal Apple's own unwanted-tracking alerts use.
  - Samsung SmartTag, Tile, Chipolo, Google Find Hub tags, and any tag using
    the cross-platform unwanted-tracking standard (DULT, service 0xFCB2).

Sightings are kept in ~/.local/share/inspector-rabbit/bt_history.json. A tracker
seen repeatedly for 10+ minutes, or on more than one network (a rough stand-in
for "in more than one place"), is flagged as possibly travelling with you.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

ProgressFn = Optional[Callable[[Dict], None]]
StopFn = Optional[Callable[[], bool]]

DATA_DIR = Path(os.path.expanduser('~/.local/share/inspector-rabbit'))
HISTORY_FILE = DATA_DIR / 'bt_history.json'
HISTORY_WINDOW = 24 * 3600          # sightings older than this are forgotten
FOLLOW_MIN_SPAN = 10 * 60           # seen across at least 10 minutes ...
FOLLOW_MIN_SIGHTINGS = 3            # ... in at least 3 separate scans

APPLE = 0x004C
MICROSOFT = 0x0006

# Apple Continuity message types (first byte of Apple manufacturer data)
APPLE_TYPES = {
    0x02: 'iBeacon',
    0x05: 'AirDrop',
    0x07: 'AirPods / Beats',
    0x09: 'AirPlay target',
    0x0A: 'AirPlay source',
    0x0B: 'Apple Watch',
    0x0C: 'Handoff (iPhone, iPad or Mac)',
    0x0D: 'Wi-Fi settings',
    0x0E: 'Instant Hotspot',
    0x0F: 'Nearby action',
    0x10: 'iPhone, iPad, Mac or Watch',
    0x12: 'Find My',
    0x16: 'Nearby info',
}

# 16-bit service UUIDs worth naming even when bleak's table lacks them
EXTRA_SERVICES = {
    0xFD5A: 'Samsung SmartTag',
    0xFD69: 'Samsung Find network',
    0xFCB2: 'Unwanted-tracking standard (DULT)',
    0xFD6F: 'Exposure Notification',
    0xFE2C: 'Google Fast Pair',
    0xFEAA: 'Google (Eddystone / Find Hub)',
    0xFEED: 'Tile',
    0xFEEC: 'Tile',
    0xFE33: 'Chipolo',
    0xFE65: 'Chipolo',
}

TRACKER_SERVICES = {
    0xFD5A: ('Samsung SmartTag', 'high'),
    0xFEED: ('Tile tracker', 'high'),
    0xFEEC: ('Tile tracker', 'high'),
    0xFE33: ('Chipolo tracker', 'high'),
    0xFE65: ('Chipolo tracker', 'high'),
    0xFCB2: ('Location tracker (cross-platform alert standard)', 'high'),
}


class BluetoothUnavailable(RuntimeError):
    pass


# ── helpers ───────────────────────────────────────────────────────────────────

def _uuid16(uuid: str) -> Optional[int]:
    u = uuid.lower()
    if len(u) == 36 and u.endswith('-0000-1000-8000-00805f9b34fb') and u.startswith('0000'):
        try:
            return int(u[4:8], 16)
        except ValueError:
            return None
    return None


def service_name(uuid: str) -> str:
    n16 = _uuid16(uuid)
    if n16 is not None and n16 in EXTRA_SERVICES:
        return EXTRA_SERVICES[n16]
    try:
        from bleak.uuids import uuidstr_to_str
        name = uuidstr_to_str(uuid)
        if name and name != 'Unknown':
            return name.replace(':', ',')
    except Exception:
        pass
    return f'0x{n16:04X}' if n16 is not None else uuid


def company_name(cid: int) -> str:
    try:
        from bleak.backends._manufacturers import MANUFACTURERS
        return MANUFACTURERS.get(cid, f'Company 0x{cid:04X}')
    except Exception:
        return f'Company 0x{cid:04X}'


def estimate_distance(rssi: Optional[int], tx_power: Optional[int] = None) -> Optional[float]:
    """Log-distance path loss estimate in metres (indoors, n≈2.2). Rough by nature."""
    if rssi is None or rssi >= 0 or rssi < -127:
        return None
    # Advertised Tx Power is measured at 0 m; ~41 dB is lost by 1 m. Values outside the
    # usual BLE range (classic inquiry results often report nonsense) fall back to -59 dBm @ 1 m.
    ref = (tx_power - 41) if tx_power is not None and -30 <= tx_power <= 4 else -59
    d = 10 ** ((ref - rssi) / (10 * 2.2))
    return round(d, 1) if d <= 30 else None


def signal_label(rssi: Optional[int]) -> str:
    if rssi is None:
        return ''
    if rssi >= -55:
        return 'very close'
    if rssi >= -70:
        return 'near'
    if rssi >= -85:
        return 'in range'
    return 'far'


def adapter_status() -> Dict:
    """Adapter presence and power, via bluetoothctl when available."""
    info = {'present': os.path.isdir('/sys/class/bluetooth') and bool(os.listdir('/sys/class/bluetooth')),
            'powered': None, 'name': '', 'address': ''}
    if shutil.which('bluetoothctl'):
        try:
            out = subprocess.run(['bluetoothctl', 'show'], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                line = line.strip()
                if line.startswith('Controller '):
                    info['address'] = line.split()[1]
                    info['present'] = True
                elif line.startswith('Name:'):
                    info['name'] = line.split(':', 1)[1].strip()
                elif line.startswith('Powered:'):
                    info['powered'] = line.split(':', 1)[1].strip() == 'yes'
        except (OSError, subprocess.SubprocessError):
            pass
    return info


# ── classification ───────────────────────────────────────────────────────────

def classify(address: str, name: str, rssi: Optional[int], manufacturer_data: Dict[int, bytes],
             service_uuids: List[str], service_data: Dict[str, bytes], tx_power: Optional[int] = None) -> Dict:
    d: Dict = {
        'address': address, 'name': name or '', 'rssi': rssi, 'tx_power': tx_power,
        'distance_m': estimate_distance(rssi, tx_power), 'signal': signal_label(rssi),
        'manufacturer': '', 'company_id': None, 'kind': '', 'services': [], 'tracker': None,
        'manufacturer_data': {f'0x{k:04X}': v.hex() for k, v in manufacturer_data.items()},
    }
    if manufacturer_data:
        cid = next(iter(manufacturer_data))
        d['company_id'] = cid
        d['manufacturer'] = company_name(cid)

    uuids = list(service_uuids) + [u for u in service_data if u not in service_uuids]
    d['services'] = sorted({service_name(u) for u in uuids})

    apple = manufacturer_data.get(APPLE)
    if apple:
        t = apple[0]
        d['kind'] = APPLE_TYPES.get(t, 'Apple device')
        if t == 0x12 and len(apple) >= 2:
            length = apple[1]
            if length >= 0x19:
                d['kind'] = 'Find My accessory (separated from owner)'
                d['tracker'] = {'type': 'Apple Find My tag (AirTag or compatible)', 'confidence': 'high',
                                'separated': True,
                                'note': 'Away from its owner. Apple shows an unwanted-tracking alert '
                                        'when one of these moves with you.'}
            else:
                d['kind'] = 'Find My device (near its owner)'
                d['tracker'] = {'type': 'Apple Find My device', 'confidence': 'low', 'separated': False,
                                'note': "Near its owner's iPhone. Usually someone's own AirTag or AirPods nearby."}
        elif t == 0x07 and len(apple) >= 5 and int.from_bytes(apple[3:5], 'big') == 0x0055:
            d['kind'] = 'AirTag (pairing mode)'

    ms = manufacturer_data.get(MICROSOFT)
    if ms and ms[:1] == b'\x03':
        d['kind'] = d['kind'] or 'Windows Swift Pair accessory'

    for u in uuids:
        n16 = _uuid16(u)
        if n16 in TRACKER_SERVICES and not (d['tracker'] and d['tracker']['confidence'] == 'high'):
            ttype, conf = TRACKER_SERVICES[n16]
            d['tracker'] = {'type': ttype, 'confidence': conf, 'separated': None,
                            'note': 'Item tracker. Check where it is if you do not own one.'}
            d['kind'] = d['kind'] or ttype
        if n16 == 0xFEAA:
            frame = service_data.get(u, b'')
            if frame[:1] in (b'\x40', b'\x41'):
                d['tracker'] = {'type': 'Google Find Hub tracker', 'confidence': 'high', 'separated': None,
                                'note': 'Find Hub network tag. Android shows alerts for these.'}
                d['kind'] = 'Google Find Hub tag'
            elif not d['kind']:
                d['kind'] = 'Eddystone beacon'
        if n16 == 0xFE2C and not d['kind']:
            d['kind'] = 'Google Fast Pair accessory'

    if not d['kind']:
        low = d['name'].lower()
        for words, kind in ((('buds', 'airpods', 'headphone', 'headset', 'wh-', 'wf-', 'jbl', 'bose'), 'Audio'),
                            (('watch', 'band', 'fitbit', 'garmin'), 'Wearable'),
                            (('tv', 'roku', 'chromecast', 'fire'), 'TV / media'),
                            (('keyboard', 'mouse', 'mx '), 'Input device'),
                            (('car', 'tesla', 'obd'), 'Vehicle')):
            if any(w in low for w in words):
                d['kind'] = kind
                break
    return d


# ── sightings history ────────────────────────────────────────────────────────

def _load_history() -> Dict:
    try:
        return json.loads(HISTORY_FILE.read_text())
    except (OSError, ValueError):
        return {}


def _save_history(h: Dict) -> None:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = HISTORY_FILE.with_suffix('.tmp')
        tmp.write_text(json.dumps(h))
        os.chmod(tmp, 0o600)
        tmp.replace(HISTORY_FILE)
    except OSError:
        pass


def location_context() -> str:
    """A coarse 'where am I' key: the default gateway's MAC (changes when you change networks)."""
    try:
        out = subprocess.run(['ip', '-j', 'route', 'show', 'default'], capture_output=True, text=True, timeout=3)
        routes = json.loads(out.stdout or '[]')
        if not routes:
            return 'offline'
        gw = routes[0].get('gateway', '')
        neigh = json.loads(subprocess.run(['ip', '-j', 'neigh', 'show', gw], capture_output=True, text=True,
                                          timeout=3).stdout or '[]')
        return (neigh[0].get('lladdr') if neigh else '') or gw or 'unknown'
    except (OSError, subprocess.SubprocessError, ValueError):
        return 'unknown'


def update_history(trackers: List[Dict], now: Optional[float] = None, context: Optional[str] = None,
                   history: Optional[Dict] = None, save: bool = True) -> List[Dict]:
    """Record tracker sightings; return alerts for trackers that seem to follow you."""
    now = now or time.time()
    ctx = context if context is not None else location_context()
    h = history if history is not None else _load_history()
    for key in list(h):
        h[key]['sightings'] = [s for s in h[key].get('sightings', []) if now - s[0] < HISTORY_WINDOW]
        if not h[key]['sightings']:
            del h[key]
    alerts = []
    for t in trackers:
        key = t['address']
        entry = h.setdefault(key, {'type': t['tracker']['type'], 'sightings': []})
        last = entry['sightings'][-1][0] if entry['sightings'] else 0
        if now - last > 45:                 # one sighting per scan, not per advertisement
            entry['sightings'].append([now, ctx, t.get('rssi')])
        times = [s[0] for s in entry['sightings']]
        places = {s[1] for s in entry['sightings']}
        span = max(times) - min(times) if times else 0
        t['seen_count'] = len(times)
        t['seen_minutes'] = round(span / 60, 1)
        t['places'] = len(places)
        reasons = []
        if t['tracker'].get('confidence') == 'high' and t['tracker'].get('separated') is not False:
            if len(times) >= FOLLOW_MIN_SIGHTINGS and span >= FOLLOW_MIN_SPAN:
                reasons.append(f"seen {len(times)} times over {round(span / 60)} minutes")
            if len(places) >= 2:
                reasons.append(f"seen on {len(places)} different networks")
        if reasons:
            t['following'] = True
            alerts.append({'address': key, 'type': t['tracker']['type'], 'rssi': t.get('rssi'),
                           'distance_m': t.get('distance_m'),
                           'message': f"{t['tracker']['type']} may be travelling with you: " + ', '.join(reasons)})
    if save:
        _save_history(h)
    return alerts


def forget_history() -> None:
    try:
        HISTORY_FILE.unlink()
    except OSError:
        pass


# ── scanning ──────────────────────────────────────────────────────────────────

async def _scan_async(duration: float, should_stop: StopFn, emit) -> Dict[str, Dict]:
    from bleak import BleakScanner
    from bleak.exc import BleakError

    seen: Dict[str, Dict] = {}

    def on_adv(device, adv):
        prev = seen.get(device.address)
        mfr = dict(adv.manufacturer_data) or (prev or {}).get('_mfr', {})
        rec = {'_mfr': mfr, '_uuids': list(adv.service_uuids) or (prev or {}).get('_uuids', []),
               '_sdata': dict(adv.service_data) or (prev or {}).get('_sdata', {}),
               'name': adv.local_name or device.name or (prev or {}).get('name', ''),
               'rssi': adv.rssi, 'tx_power': adv.tx_power if adv.tx_power is not None else (prev or {}).get('tx_power'),
               'max_rssi': max(adv.rssi, (prev or {}).get('max_rssi', -127))}
        seen[device.address] = rec
        if prev is None:
            emit({'type': 'hit', 'site': rec['name'] or device.address, 'url': '',
                  'date': f"{adv.rssi} dBm"})

    try:
        scanner = BleakScanner(on_adv, bluez={'filters': {'Transport': 'auto', 'DuplicateData': True}})
    except TypeError:
        scanner = BleakScanner(on_adv)
    try:
        async with scanner:
            start = time.time()
            while time.time() - start < duration:
                if should_stop and should_stop():
                    break
                await asyncio.sleep(0.25)
                el = int(time.time() - start)
                emit({'type': 'progress', 'done': min(el, int(duration)), 'total': int(duration)})
    except BleakError as e:
        raise BluetoothUnavailable(_friendly_error(str(e)))
    except (OSError, FileNotFoundError) as e:
        raise BluetoothUnavailable(_friendly_error(str(e)))
    return seen


def _friendly_error(msg: str) -> str:
    low = msg.lower()
    if 'no bluetooth adapters' in low or 'not found' in low and 'adapter' in low:
        return 'No Bluetooth adapter found.'
    if 'not ready' in low or 'powered' in low:
        return 'The Bluetooth adapter is off. Turn it on (bluetoothctl power on) and scan again.'
    if 'org.freedesktop.dbus' in low or 'bluez' in low and 'not' in low:
        return f'BlueZ (the Linux Bluetooth service) is not running: {msg}'
    if 'inprogress' in low or 'in progress' in low:
        return 'Another app is already scanning; wait a moment and try again.'
    return msg


def scan(duration: float = 12, track: bool = True, should_stop: StopFn = None,
         on_progress: ProgressFn = None) -> Dict:
    emit = on_progress or (lambda e: None)
    try:
        import importlib.util
        if importlib.util.find_spec("bleak") is None:
            raise ImportError
    except ImportError:
        raise BluetoothUnavailable('The bleak package is not installed (pip install bleak).')
    adapter = adapter_status()
    if adapter['present'] is False:
        raise BluetoothUnavailable('No Bluetooth adapter found on this machine.')
    if adapter['powered'] is False:
        raise BluetoothUnavailable('The Bluetooth adapter is off. Turn it on (bluetoothctl power on) and scan again.')

    duration = max(3.0, min(float(duration), 120.0))
    emit({'type': 'log', 'message': f'Scanning Bluetooth for {int(duration)} s on {adapter.get("name") or "adapter"}'})
    loop = asyncio.new_event_loop()
    try:
        raw = loop.run_until_complete(_scan_async(duration, should_stop, emit))
    finally:
        loop.close()

    devices = []
    for addr, r in raw.items():
        d = classify(addr, r['name'], r['rssi'], r['_mfr'], r['_uuids'], r['_sdata'], r['tx_power'])
        d['max_rssi'] = r['max_rssi']
        devices.append(d)
    devices.sort(key=lambda d: -(d['rssi'] if d['rssi'] is not None else -200))

    trackers = [d for d in devices if d.get('tracker')]
    alerts = update_history(trackers) if track else []
    return {
        'adapter': adapter,
        'duration': duration,
        'total': len(devices),
        'devices': devices,
        'trackers': [{'address': t['address'], 'type': t['tracker']['type'], 'confidence': t['tracker']['confidence'],
                      'separated': t['tracker'].get('separated'), 'note': t['tracker']['note'],
                      'rssi': t['rssi'], 'distance_m': t['distance_m'], 'seen_count': t.get('seen_count', 1),
                      'seen_minutes': t.get('seen_minutes', 0), 'places': t.get('places', 1),
                      'following': bool(t.get('following'))} for t in trackers],
        'alerts': alerts,
        'stopped': bool(should_stop and should_stop()),
    }
