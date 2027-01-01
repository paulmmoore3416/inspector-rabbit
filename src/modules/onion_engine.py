"""
Inspector Rabbit - Onion search engine (crawler + full-text index)

A private search engine for Tor onion services. The crawler fetches pages over
Tor, keeps only their text, and indexes it in a local SQLite FTS5 database that
the Onion Search page queries instantly and offline.

This file is self-contained (standard library + requests[socks] + bs4), so the
same code runs inside the isolated Podman crawler (deploy/onion-search) and in
the app.

Safeguards
----------
Network
  * Every request goes through Tor (socks5h: DNS resolved by Tor, never locally).
    The crawler refuses to start unless check.torproject.org confirms Tor.
  * Only v3 .onion addresses are fetched. Redirects are followed by hand and
    only to other onion addresses. Clearnet links are never followed.
  * Each site gets its own Tor circuit (SOCKS credential isolation).
  * GET only: no forms, no logins, no cookies, no JavaScript, Tor Browser UA.
Content
  * Only text/html and text/plain are read, capped at 2 MB. Images, video,
    archives and other files are never downloaded (by extension and by type).
  * Only extracted text is kept (no raw HTML, no media), truncated per page.
Abuse material
  * Ahmia's public list of banned onion services (child sexual abuse material
    and similar) is loaded before crawling; those sites are never contacted.
  * A local filter detects abuse indicators. A matching page is discarded; a
    match on a site's home page or page title blocks the whole site, removes
    anything already indexed from it, and keeps only a one-way hash of its
    address so it is never fetched again.
  * Searches for abuse terms are refused and show where to report.
Politeness
  * robots.txt is honoured, at most one request per site every few seconds,
    page caps per site and per run, depth limits.
Storage
  * The index and blocklists live in ~/.local/share/inspector-rabbit/onion
    (directory 0700, files 0600).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sqlite3
import sys
import threading
import time
import urllib.robotparser
from collections import deque
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

try:
    from bs4 import BeautifulSoup
except ImportError:                       # pragma: no cover
    BeautifulSoup = None

DATA_DIR = Path(os.environ.get('IR_ONION_DIR') or os.path.expanduser('~/.local/share/inspector-rabbit/onion'))
DB_NAME = 'onion_index.db'

UA = 'Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0'
ONION_RE = re.compile(r'\b([a-z2-7]{56}\.onion)\b')
HOST_RE = re.compile(r'(?:[a-z0-9-]{1,63}\.)*[a-z2-7]{56}\.onion')
AHMIA_CLEAR = 'https://ahmia.fi'
AHMIA_ONION = 'http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion'

MAX_BYTES = 2_000_000
MAX_TEXT = 20_000
TIMEOUT = 60
TEXT_TYPES = ('text/html', 'text/plain', 'application/xhtml+xml')
SKIP_EXT = re.compile(
    r'\.(jpe?g|png|gif|webp|bmp|svg|ico|tiff?|heic|avif|mp4|m4v|mkv|webm|avi|mov|wmv|flv|mp3|wav|ogg|flac|m4a|'
    r'zip|rar|7z|gz|tgz|bz2|xz|tar|iso|img|dmg|exe|msi|apk|deb|rpm|bin|pdf|docx?|xlsx?|pptx?|torrent|css|js|'
    r'woff2?|ttf|eot|json|xml|rss)$', re.I)

# Abuse indicators. Strong terms are used almost only by abuse sites; weak terms
# also appear in news and research, so they count only when several appear
# together. Strict on purpose: a false positive only drops a page or a site
# from a private index.
_STRONG = [r'child ?porn\w*', r'pthc', r'hurtcore', r'jail ?bait', r'lolicon', r'shotacon',
           r'cp (?:links?|videos?|archives?|packs?)', r'underage (?:sex|nudes?|porn\w*)', r'toddler (?:sex|porn\w*)',
           r'child (?:sex|nudes?)', r'preteen (?:sex|nudes?|porn\w*|models?)', r'kiddie ?porn\w*']
_WEAK = [r'pa?edo(?:phil\w*|s)?', r'csam', r'child pornography', r'child abuse material', r'preteens?',
         r'under ?age(?:d)?', r'lolitas?', r'teen (?:nudes?|porn\w*)']
_STRONG_RE = re.compile(r'(?<![a-z0-9])(?:' + '|'.join(_STRONG) + r')(?![a-z0-9])', re.I)
_WEAK_RE = re.compile(r'(?<![a-z0-9])(?:' + '|'.join(_WEAK) + r')(?![a-z0-9])', re.I)

REPORT_INFO = ('Child sexual abuse material is illegal. Report it to the NCMEC CyberTipline '
               '(report.cybertip.org, US) or the Internet Watch Foundation (report.iwf.org.uk), '
               'or your national hotline listed at inhope.org. Do not download or share it.')

ProgressFn = Optional[Callable[[Dict], None]]
StopFn = Optional[Callable[[], bool]]


class SafetyError(RuntimeError):
    pass


def is_abusive(text: str, weak_threshold: int = 3) -> bool:
    """True if text carries a strong abuse indicator, or several weak ones."""
    if not text:
        return False
    if _STRONG_RE.search(text):
        return True
    return len(_WEAK_RE.findall(text)) >= weak_threshold


def is_abusive_query(q: str) -> bool:
    return bool(q) and bool(_STRONG_RE.search(q) or _WEAK_RE.search(q))


def site_of(host: str) -> str:
    """The onion service a hostname belongs to (www.x.onion → x.onion)."""
    m = ONION_RE.search(host.lower())
    return m.group(1) if m else host.lower()


def host_hash(host: str) -> str:
    return hashlib.sha256(site_of(host).encode()).hexdigest()


def _md5s(host: str) -> Set[str]:
    h = site_of(host)
    return {hashlib.md5(h.encode()).hexdigest(), hashlib.md5(h.replace('.onion', '').encode()).hexdigest()}


def onion_host(url: str) -> str:
    try:
        host = (urlsplit(url).hostname or '').lower()
    except ValueError:
        return ''
    return host if HOST_RE.fullmatch(host) else ''


def normalise(url: str) -> str:
    parts = urlsplit(url)
    path = parts.path or '/'
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ''))


def _private_dir() -> Path:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass
    return DATA_DIR


# ── Tor HTTP ──────────────────────────────────────────────────────────────────

class TorHttp:
    """requests over Tor only. Uses Session.send, so no global proxy patching applies."""

    def __init__(self, socks: str):
        host, _, port = socks.rpartition(':')
        if not host or not port.isdigit():
            raise SafetyError(f'bad Tor SOCKS address: {socks}')
        self.host, self.port = host, int(port)
        self.s = requests.Session()
        self.s.trust_env = False                  # ignore HTTP(S)_PROXY / NO_PROXY from the environment
        self.s.cookies.set_policy(_NoCookies())

    def _proxies(self, isolation: str) -> Dict:
        p = f'socks5h://{isolation[:24]}:x@{self.host}:{self.port}'
        return {'http': p, 'https': p}

    def get(self, url: str, isolation: str = 'ir', max_bytes: int = MAX_BYTES, timeout: int = TIMEOUT,
            text_only: bool = True):
        req = requests.Request('GET', url, headers={
            'User-Agent': UA, 'Accept': 'text/html,text/plain;q=0.9,*/*;q=0.1',
            'Accept-Language': 'en-US,en;q=0.5', 'DNT': '1'})
        resp = self.s.send(self.s.prepare_request(req), proxies=self._proxies(isolation), timeout=timeout,
                           stream=True, allow_redirects=False, verify=True)
        try:
            ctype = (resp.headers.get('Content-Type') or '').split(';')[0].strip().lower()
            if resp.is_redirect:
                return resp.status_code, ctype, resp.headers.get('Location', ''), ''
            if text_only and ctype and not ctype.startswith(TEXT_TYPES):
                return resp.status_code, ctype, '', ''
            try:
                if int(resp.headers.get('Content-Length') or 0) > max_bytes:
                    return resp.status_code, ctype, '', ''
            except ValueError:
                pass
            buf = bytearray()
            for chunk in resp.iter_content(65536):
                buf += chunk
                if len(buf) > max_bytes:
                    break
            raw = bytes(buf[:max_bytes])
            return resp.status_code, ctype, '', raw.decode(_encoding(resp, raw), errors='replace')
        finally:
            resp.close()

    def verify_tor(self) -> str:
        """Confirm traffic leaves through Tor. Returns the exit IP or raises SafetyError."""
        try:
            _, _, _, body = self.get('https://check.torproject.org/api/ip', 'verify', 10_000, 45, False)
            data = json.loads(body)
        except Exception as e:
            raise SafetyError(f'could not reach Tor ({e}). Nothing was crawled.') from e
        if not data.get('IsTor'):
            raise SafetyError('traffic is NOT going through Tor. Crawling refused.')
        return data.get('IP', '')


def _encoding(resp, raw: bytes) -> str:
    """Charset from the header, else from a <meta> tag, else UTF-8 (not requests' ISO-8859-1 default)."""
    import codecs
    m = re.search(r'charset=["\']?([\w-]+)', resp.headers.get('Content-Type') or '', re.I) or \
        re.search(rb'<meta[^>]+charset=["\']?([\w-]+)', raw[:4096], re.I)
    if m:
        name = m.group(1)
        name = name.decode('ascii', 'ignore') if isinstance(name, bytes) else name
        try:
            codecs.lookup(name)
            return name
        except LookupError:
            pass
    return 'utf-8'


class _NoCookies(__import__('http.cookiejar').cookiejar.DefaultCookiePolicy):
    def set_ok(self, cookie, request):
        return False

    def return_ok(self, cookie, request):
        return False


# ── Index ─────────────────────────────────────────────────────────────────────

class Index:
    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path else _private_dir() / DB_NAME
        new = not self.path.exists()
        self.db = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
        self.lock = threading.Lock()
        if new:
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS sites (host TEXT PRIMARY KEY, title TEXT, pages INTEGER DEFAULT 0,
                status TEXT, last_crawl REAL, first_seen REAL);
            CREATE TABLE IF NOT EXISTS blocked (hash TEXT PRIMARY KEY, reason TEXT, at REAL);
            CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
            CREATE VIRTUAL TABLE IF NOT EXISTS pages USING fts5(
                url UNINDEXED, host UNINDEXED, title, description, body, fetched UNINDEXED,
                tokenize='unicode61 remove_diacritics 2');
        """)

    # blocklist ----------------------------------------------------------------
    def is_blocked(self, host: str, banned_md5: Set[str] = frozenset()) -> bool:
        if banned_md5 and (_md5s(host) & banned_md5):
            return True
        with self.lock:
            return self.db.execute('SELECT 1 FROM blocked WHERE hash=?', (host_hash(host),)).fetchone() is not None

    def block(self, host: str, reason: str) -> None:
        host = site_of(host)
        with self.lock, self.db:
            self.db.execute('INSERT OR REPLACE INTO blocked VALUES (?,?,?)', (host_hash(host), reason, time.time()))
            self.db.execute('DELETE FROM pages WHERE host=?', (host,))
            self.db.execute('DELETE FROM sites WHERE host=?', (host,))

    # pages ----------------------------------------------------------------------
    def has_url(self, url: str) -> bool:
        with self.lock:
            return self.db.execute('SELECT 1 FROM pages WHERE url=? LIMIT 1', (url,)).fetchone() is not None

    def add_page(self, url: str, host: str, title: str, desc: str, body: str) -> None:
        host = site_of(host)
        now = time.time()
        with self.lock, self.db:
            self.db.execute('DELETE FROM pages WHERE url=?', (url,))
            self.db.execute('INSERT INTO pages VALUES (?,?,?,?,?,?)', (url, host, title, desc, body, now))
            self.db.execute('INSERT INTO sites (host, title, pages, status, last_crawl, first_seen) '
                            'VALUES (?,?,1,"ok",?,?) ON CONFLICT(host) DO UPDATE SET pages=pages+1, '
                            'last_crawl=excluded.last_crawl, status="ok", '
                            'title=COALESCE(NULLIF(sites.title, ""), excluded.title)', (host, title, now, now))

    def mark_site(self, host: str, status: str) -> None:
        host = site_of(host)
        now = time.time()
        with self.lock, self.db:
            self.db.execute('INSERT INTO sites (host, title, pages, status, last_crawl, first_seen) '
                            'VALUES (?,"",0,?,?,?) ON CONFLICT(host) DO UPDATE SET status=excluded.status, '
                            'last_crawl=excluded.last_crawl', (host, status, now, now))

    def recently_crawled(self, days: float = 7) -> Set[str]:
        with self.lock:
            rows = self.db.execute('SELECT host FROM sites WHERE last_crawl > ?', (time.time() - days * 86400,))
            return {r[0] for r in rows}

    # search ---------------------------------------------------------------------
    @staticmethod
    def fts_query(q: str) -> str:
        """User text → safe FTS5 query: words ANDed, "quoted phrases" kept, trailing * allowed."""
        parts = []
        for phrase, word in re.findall(r'"([^"]+)"|(\S+)', q):
            if phrase:
                toks = re.findall(r'\w+', phrase)
                if toks:
                    parts.append('"' + ' '.join(toks) + '"')
            else:
                star = word.endswith('*')
                toks = re.findall(r'\w+', word)
                for i, t in enumerate(toks):
                    parts.append(f'"{t}"' + ('*' if star and i == len(toks) - 1 else ''))
        return ' AND '.join(parts)

    def search(self, q: str, limit: int = 30, offset: int = 0) -> Dict:
        if is_abusive_query(q):
            return {'query': q, 'refused': True, 'message': REPORT_INFO, 'results': [], 'total': 0}
        fq = self.fts_query(q)
        if not fq:
            return {'query': q, 'results': [], 'total': 0}
        t0 = time.time()
        with self.lock:
            total = self.db.execute('SELECT count(*) FROM pages WHERE pages MATCH ?', (fq,)).fetchone()[0]
            rows = self.db.execute(
                "SELECT url, host, title, description, snippet(pages, 4, '[', ']', ' … ', 24), fetched "
                'FROM pages WHERE pages MATCH ? ORDER BY bm25(pages, 0, 0, 10.0, 4.0, 1.0) LIMIT ? OFFSET ?',
                (fq, limit, offset)).fetchall()
        results = [{'url': u, 'host': h, 'title': t or h, 'description': d, 'snippet': s, 'fetched': f}
                   for u, h, t, d, s, f in rows]
        return {'query': q, 'total': total, 'results': results, 'ms': int((time.time() - t0) * 1000)}

    def stats(self) -> Dict:
        with self.lock:
            pages = self.db.execute('SELECT count(*) FROM pages').fetchone()[0]
            sites = self.db.execute("SELECT count(*) FROM sites WHERE status='ok'").fetchone()[0]
            tried = self.db.execute('SELECT count(*) FROM sites').fetchone()[0]
            blocked = self.db.execute('SELECT count(*) FROM blocked').fetchone()[0]
            last = self.db.execute('SELECT max(last_crawl) FROM sites').fetchone()[0]
        size = self.path.stat().st_size if self.path.exists() else 0
        return {'pages': pages, 'sites': sites, 'sites_tried': tried, 'blocked_sites': blocked,
                'last_crawl': last, 'db_bytes': size, 'path': str(self.path)}

    def clear(self) -> None:
        with self.lock, self.db:
            self.db.execute('DELETE FROM pages')
            self.db.execute('DELETE FROM sites')
        with self.lock:
            self.db.execute('VACUUM')


# ── Safety lists and seeds ────────────────────────────────────────────────────

def _cached(name: str, max_age: float, fetch: Callable[[], str]) -> str:
    path = _private_dir() / name
    if path.exists() and time.time() - path.stat().st_mtime < max_age:
        return path.read_text()
    try:
        text = fetch()
    except Exception:
        if path.exists():
            return path.read_text()        # stale copy beats none
        raise
    path.write_text(text)
    os.chmod(path, 0o600)
    return text


def _ahmia_get(http: TorHttp, path: str, max_bytes: int) -> str:
    last = None
    for base in (AHMIA_CLEAR, AHMIA_ONION):
        try:
            code, _, _, body = http.get(base + path, 'ahmia', max_bytes, 90, False)
            if code == 200 and body:
                return body
            last = f'HTTP {code}'
        except Exception as e:
            last = e
    raise RuntimeError(f'Ahmia unavailable: {last}')


def load_banned(http: TorHttp) -> Set[str]:
    text = _cached('ahmia_banned.txt', 86400, lambda: _ahmia_get(http, '/blacklist/banned/', 20_000_000))
    return set(re.findall(r'\b[0-9a-f]{32}\b', text))


def load_seeds(http: TorHttp) -> List[str]:
    text = _cached('ahmia_onions.txt', 7 * 86400, lambda: _ahmia_get(http, '/onions/', 20_000_000))
    return sorted(set(ONION_RE.findall(text)))


# ── Page parsing ──────────────────────────────────────────────────────────────

def parse_page(html: str, base: str, ctype: str):
    if ctype.startswith('text/plain') or BeautifulSoup is None:
        text = re.sub(r'\s+', ' ', html)
        return '', '', text[:MAX_TEXT], set(ONION_RE.findall(html))
    soup = BeautifulSoup(html, 'html.parser')
    for tag in soup(['script', 'style', 'noscript', 'iframe', 'object', 'embed', 'img', 'svg', 'video',
                     'audio', 'source', 'picture', 'canvas', 'form', 'input', 'button', 'select', 'textarea']):
        tag.decompose()
    title = (soup.title.get_text(' ', strip=True) if soup.title else '')[:300]
    md = soup.find('meta', attrs={'name': re.compile('^description$', re.I)})
    desc = (md.get('content') or '')[:500] if md else ''
    links = set()
    for a in soup.find_all('a', href=True):
        href = a['href'].strip()
        if href.startswith(('mailto:', 'javascript:', 'data:', '#')):
            continue
        url = urljoin(base, href)
        if onion_host(url) and urlsplit(url).scheme in ('http', 'https') and not SKIP_EXT.search(urlsplit(url).path):
            links.add(normalise(url))
    body = re.sub(r'\s+', ' ', soup.get_text(' ', strip=True))[:MAX_TEXT]
    links |= {f'http://{h}/' for h in ONION_RE.findall(body)}
    return title, desc, body, links


# ── Crawler ───────────────────────────────────────────────────────────────────

class Crawler:
    def __init__(self, socks: str, index: Optional[Index] = None, per_site: int = 15, depth: int = 2,
                 delay: float = 5.0, threads: int = 6, max_pages: int = 500, max_sites: int = 150,
                 on_progress: ProgressFn = None, should_stop: StopFn = None):
        self.http = TorHttp(socks)
        self.index = index or Index()
        self.per_site, self.depth, self.delay = per_site, depth, delay
        self.threads, self.max_pages, self.max_sites = threads, max_pages, max_sites
        self.emit = on_progress or (lambda e: None)
        self.stop = should_stop or (lambda: False)
        self.banned: Set[str] = set()
        self.stats = {'fetched': 0, 'indexed': 0, 'skipped': 0, 'errors': 0, 'blocked': 0, 'sites': 0}
        self._lock = threading.Lock()

    def log(self, msg: str) -> None:
        self.emit({'type': 'log', 'message': msg})

    def _robots(self, host: str, scheme: str):
        rp = urllib.robotparser.RobotFileParser()
        try:
            code, _, _, body = self.http.get(f'{scheme}://{host}/robots.txt', host, 200_000, 45)
            rp.parse(body.splitlines() if code == 200 else [])
        except Exception:
            rp.parse([])
        return rp

    def _crawl_site(self, start: str) -> None:
        host = onion_host(start)
        if not host or self.index.is_blocked(host, self.banned):
            with self._lock:
                self.stats['blocked' if host else 'skipped'] += 1
            return
        scheme = urlsplit(start).scheme or 'http'
        queue = deque([(normalise(start), 0)])
        seen, pages = set(), 0
        robots = None
        while queue and pages < self.per_site and not self.stop():
            with self._lock:
                if self.stats['fetched'] >= self.max_pages:
                    return
            url, d = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            if robots is None:
                robots = self._robots(host, scheme)
            if not robots.can_fetch(UA, url):
                continue
            try:
                code, ctype, location, html = self.http.get(url, host)
                hops = 0
                while location and hops < 3:            # follow redirects by hand, onion-only
                    nxt = normalise(urljoin(url, location))
                    if not onion_host(nxt):
                        location = ''
                        break
                    url, hops = nxt, hops + 1
                    code, ctype, location, html = self.http.get(url, host)
            except Exception as e:
                with self._lock:
                    self.stats['errors'] += 1
                if pages == 0:
                    self.index.mark_site(host, 'unreachable')
                    self.log(f'✗ {host[:16]}… unreachable ({type(e).__name__})')
                    return
                continue
            with self._lock:
                self.stats['fetched'] += 1
            if code != 200 or not html:
                continue
            title, desc, body, links = parse_page(html, url, ctype)
            head = f'{title} {desc} {body[:2000]}'
            if is_abusive(head) and (d == 0 or is_abusive(f'{title} {desc}')):
                self.index.block(host, 'abuse indicators')
                with self._lock:
                    self.stats['blocked'] += 1
                self.log(f'⛔ blocked a site for abuse indicators (hash {host_hash(host)[:12]}); nothing kept')
                return
            if is_abusive(body):
                with self._lock:
                    self.stats['skipped'] += 1
                continue
            self.index.add_page(url, host, title, desc, body)
            pages += 1
            with self._lock:
                self.stats['indexed'] += 1
            self.emit({'type': 'hit', 'site': title or host, 'url': url, 'done': self.stats['fetched'],
                       'total': self.max_pages})
            if d < self.depth:
                for link in sorted(links):
                    if site_of(onion_host(link)) == site_of(host) and link not in seen:
                        queue.append((link, d + 1))
            time.sleep(self.delay * random.uniform(0.8, 1.3))
        if pages == 0:
            self.index.mark_site(host, 'empty')

    def run(self, seeds: Iterable[str] = (), use_ahmia: bool = True, recrawl_days: float = 7) -> Dict:
        started = time.time()
        self.log('Checking that traffic goes through Tor…')
        deadline = time.time() + float(os.environ.get('IR_TOR_WAIT') or 0)
        while True:
            try:
                exit_ip = self.http.verify_tor()
                break
            except SafetyError:
                if time.time() >= deadline or self.stop():
                    raise
                time.sleep(5)
        self.log(f'✔ Tor confirmed (exit {exit_ip})')
        try:
            self.banned = load_banned(self.http)
            self.log(f'✔ Loaded {len(self.banned):,} banned onion services from Ahmia')
        except Exception as e:
            self.log(f'⚠ Ahmia ban list unavailable ({e}); the local abuse filter still applies')
        hosts: List[str] = []
        for s in seeds:
            s = s.strip()
            if not s:
                continue
            h = onion_host(s if '://' in s else f'http://{s}')
            if h:
                hosts.append(s if '://' in s else f'http://{h}/')
        if use_ahmia:
            try:
                known = load_seeds(self.http)
                recent = self.index.recently_crawled(recrawl_days)
                pool = [f'http://{h}/' for h in known if h not in recent]
                random.shuffle(pool)
                hosts += pool
                self.log(f'✔ {len(known):,} known onion services from Ahmia ({len(pool):,} not crawled recently)')
            except Exception as e:
                self.log(f'⚠ Ahmia directory unavailable ({e})')
        targets, picked = [], set()
        for u in hosts:
            h = onion_host(u)
            if h and site_of(h) not in picked and not self.index.is_blocked(h, self.banned):
                picked.add(site_of(h))
                targets.append(u)
            if len(targets) >= self.max_sites:
                break
        self.log(f'Crawling {len(targets)} site(s), up to {self.max_pages} pages, {self.threads} at a time')
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=self.threads) as ex:
            for _ in ex.map(self._crawl_site, targets):
                with self._lock:
                    self.stats['sites'] += 1
                    done = self.stats['sites']
                self.emit({'type': 'progress', 'done': done, 'total': len(targets)})
                if self.stop():
                    break
        return {**self.stats, 'duration': round(time.time() - started, 1), 'exit_ip': exit_ip,
                'index': self.index.stats(), 'stopped': self.stop()}


# ── Command line (also the container entry point) ─────────────────────────────

def main(argv: List[str] = None) -> int:
    ap = argparse.ArgumentParser(prog='onion_engine', description='Private onion search engine')
    ap.add_argument('--tor', default=os.environ.get('IR_TOR_SOCKS', '127.0.0.1:9060'), help='Tor SOCKS host:port')
    ap.add_argument('--db', default=None, help='index database path')
    sub = ap.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('crawl')
    c.add_argument('--seed', action='append', default=[])
    c.add_argument('--no-ahmia', action='store_true')
    c.add_argument('--max-pages', type=int, default=500)
    c.add_argument('--max-sites', type=int, default=150)
    c.add_argument('--per-site', type=int, default=15)
    c.add_argument('--depth', type=int, default=2)
    c.add_argument('--threads', type=int, default=6)
    c.add_argument('--delay', type=float, default=5.0)
    s = sub.add_parser('search')
    s.add_argument('query', nargs='+')
    s.add_argument('-n', type=int, default=20)
    sub.add_parser('stats')
    a = ap.parse_args(argv)
    index = Index(Path(a.db) if a.db else None)
    if a.cmd == 'search':
        print(json.dumps(index.search(' '.join(a.query), a.n), indent=2))
        return 0
    if a.cmd == 'stats':
        print(json.dumps(index.stats(), indent=2))
        return 0
    emit = lambda e: print(json.dumps(e), flush=True)   # noqa: E731  (JSON lines for the app)
    try:
        r = Crawler(a.tor, index, a.per_site, a.depth, a.delay, a.threads, a.max_pages, a.max_sites,
                    on_progress=emit).run(a.seed, not a.no_ahmia)
    except SafetyError as e:
        emit({'type': 'error', 'message': str(e)})
        return 3
    emit({'type': 'done', 'result': r})
    return 0


if __name__ == '__main__':
    sys.exit(main())
