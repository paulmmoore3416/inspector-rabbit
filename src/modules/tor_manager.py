"""
Inspector Rabbit - Private Tor instance

Runs a Tor client owned by Inspector Rabbit, so onion search never depends on
(or changes) a system Tor service:

- SOCKS on 127.0.0.1:9060 only, with SafeSocks (refuses requests whose DNS was
  resolved locally, a classic leak) and per-credential circuit isolation.
- Control port on 127.0.0.1:9061 with cookie authentication, used only to read
  bootstrap progress and request new circuits.
- Data in ~/.local/share/inspector-rabbit/tor (mode 0700).
- __OwningControllerProcess makes Tor exit when Inspector Rabbit exits, even
  after a crash, so no stray Tor process is left behind.

If a system Tor is already listening on 9050 it can be used instead.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Dict, Optional

DATA_DIR = Path(os.path.expanduser('~/.local/share/inspector-rabbit/tor'))
SOCKS_PORT = 9060
CONTROL_PORT = 9061
SYSTEM_SOCKS_PORT = 9050

_lock = threading.Lock()
_proc: Optional[subprocess.Popen] = None
_active_port: Optional[int] = None


def tor_binary() -> str:
    return shutil.which('tor') or ''


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=1.5):
            return True
    except OSError:
        return False


def _torrc() -> Path:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    rc = DATA_DIR / 'torrc'
    rc.write_text(
        f"SocksPort 127.0.0.1:{SOCKS_PORT} IsolateSOCKSAuth\n"
        f"ControlPort 127.0.0.1:{CONTROL_PORT}\n"
        "CookieAuthentication 1\n"
        f"DataDirectory {DATA_DIR / 'data'}\n"
        "ClientOnly 1\n"
        "SafeSocks 1\n"
        "TestSocks 0\n"
        "AvoidDiskWrites 1\n"
        f"Log notice file {DATA_DIR / 'tor.log'}\n"
        f"__OwningControllerProcess {os.getpid()}\n"
    )
    os.chmod(rc, 0o600)
    (DATA_DIR / 'data').mkdir(exist_ok=True)
    os.chmod(DATA_DIR / 'data', 0o700)
    return rc


def _control(*commands: str, timeout: float = 5.0) -> str:
    """Send commands to our control port (cookie auth). Returns the raw reply."""
    cookie = (DATA_DIR / 'data' / 'control_auth_cookie').read_bytes().hex()
    with socket.create_connection(('127.0.0.1', CONTROL_PORT), timeout=timeout) as s:
        f = s.makefile('rwb')
        lines = [f'AUTHENTICATE {cookie}', *commands, 'QUIT']
        f.write(('\r\n'.join(lines) + '\r\n').encode())
        f.flush()
        return f.read().decode(errors='replace')


def bootstrap_progress() -> int:
    try:
        reply = _control('GETINFO status/bootstrap-phase')
    except OSError:
        return -1
    for part in reply.split():
        if part.startswith('PROGRESS='):
            try:
                return int(part.split('=', 1)[1])
            except ValueError:
                return -1
    return -1


def status() -> Dict:
    owned = _proc is not None and _proc.poll() is None
    return {
        'installed': bool(tor_binary()),
        'running': owned or (_active_port == SYSTEM_SOCKS_PORT and _port_open(SYSTEM_SOCKS_PORT)),
        'owned': owned,
        'port': _active_port,
        'progress': bootstrap_progress() if owned else (100 if _active_port else -1),
    }


def socks_port() -> Optional[int]:
    return _active_port


def ensure_running(on_progress: Callable[[int], None] = None, timeout: float = 120,
                   allow_system: bool = True) -> int:
    """Start (or reuse) Tor and wait until it has bootstrapped. Returns the SOCKS port."""
    global _proc, _active_port
    with _lock:
        if _proc is not None and _proc.poll() is None and bootstrap_progress() == 100:
            return SOCKS_PORT
        if _proc is None or _proc.poll() is not None:
            if _port_open(SOCKS_PORT) and (DATA_DIR / 'data' / 'control_auth_cookie').exists() \
                    and bootstrap_progress() == 100:
                _active_port = SOCKS_PORT          # our own Tor from another Inspector Rabbit window
                return SOCKS_PORT
            binary = tor_binary()
            if not binary:
                if allow_system and _port_open(SYSTEM_SOCKS_PORT):
                    _active_port = SYSTEM_SOCKS_PORT
                    return SYSTEM_SOCKS_PORT
                raise RuntimeError('Tor is not installed. Install it with: sudo pacman -S tor '
                                   '(Debian/Ubuntu: sudo apt install tor)')
            _proc = subprocess.Popen([binary, '-f', str(_torrc())], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    deadline = time.time() + timeout
    last = -2
    while time.time() < deadline:
        if _proc.poll() is not None:
            log = ''
            try:
                log = (DATA_DIR / 'tor.log').read_text()[-600:]
            except OSError:
                pass
            raise RuntimeError(f'Tor exited during startup. {log}'.strip())
        p = bootstrap_progress()
        if p != last and on_progress:
            on_progress(max(p, 0))
        last = p
        if p == 100:
            _active_port = SOCKS_PORT
            return SOCKS_PORT
        time.sleep(1)
    raise RuntimeError('Tor did not finish connecting in time. Your network may block Tor; '
                       'check ~/.local/share/inspector-rabbit/tor/tor.log')


def new_identity() -> bool:
    """Ask Tor for fresh circuits (only for our own instance)."""
    try:
        return '250 OK' in _control('SIGNAL NEWNYM')
    except OSError:
        return False


def stop() -> None:
    global _proc, _active_port
    with _lock:
        if _proc is not None and _proc.poll() is None:
            _proc.terminate()
            try:
                _proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                _proc.kill()
        _proc = None
        _active_port = None
