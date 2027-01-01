"""
Offline unit tests — no network access needed.

Run:  QT_QPA_PLATFORM=offscreen python -m pytest -q tests/test_offline.py
"""

import io
import os
import stat
import sys
import json
import socket
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
import tempfile as _tf
os.environ['INSPECTOR_RABBIT_HOME'] = _tf.mkdtemp(prefix='ir-test-')
os.environ['INSPECTOR_RABBIT_SETTINGS'] = os.path.join(os.environ['INSPECTOR_RABBIT_HOME'], 'settings.json')


# ── settings store ────────────────────────────────────────────────────────────

def test_settings_written_owner_only(tmp_path, monkeypatch):
    from src.modules import config
    path = tmp_path / 'settings.json'
    monkeypatch.setattr(config, 'SETTINGS_FILE', str(path))
    config.save_settings({'hibp_api_key': 'k'})
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    os.chmod(path, 0o644)
    s = config.load_settings()                     # re-tightens on load
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert s['hibp_api_key'] == 'k' and s['proxy_mode'] == 'off'


def test_settings_corrupt_file_falls_back(tmp_path, monkeypatch):
    from src.modules import config
    path = tmp_path / 'settings.json'
    path.write_text('{not json')
    monkeypatch.setattr(config, 'SETTINGS_FILE', str(path))
    assert config.load_settings()['request_timeout'] == 10


# ── network policy ────────────────────────────────────────────────────────────

def _free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_kill_switch_blocks_when_proxy_down():
    import requests
    from src.modules import net
    port = _free_port()                      # nothing listening
    net.configure({'proxy_mode': 'custom', 'proxy_url': f'socks5h://127.0.0.1:{port}',
                   'kill_switch': True})
    try:
        with pytest.raises(net.ProxyUnavailable):
            requests.get('https://example.com', timeout=2)
        with pytest.raises(net.ProxyUnavailable):
            net.create_connection(('example.com', 443), timeout=2)
        assert not net.direct_allowed()
        with pytest.raises(net.DirectNetworkBlocked):
            net.require_direct('ping')
    finally:
        net.configure({'proxy_mode': 'off'})
    assert net.direct_allowed() and not net.proxy_active()


def test_socks5_upgraded_to_remote_dns():
    from src.modules import net
    net.configure({'proxy_mode': 'custom', 'proxy_url': 'socks5://127.0.0.1:1080'})
    try:
        assert net.proxy_url() == 'socks5h://127.0.0.1:1080'
    finally:
        net.configure({'proxy_mode': 'off'})


def test_clean_host_variants():
    from src.modules.net import clean_host
    assert clean_host('https://User@Example.COM:8443/path?q') == 'example.com'
    assert clean_host('example.com/abc') == 'example.com'
    assert clean_host('example.com:80') == 'example.com'
    assert clean_host('[2001:db8::1]') == '2001:db8::1'


def test_txt_join():
    from src.modules.net import _txt_join
    assert _txt_join('"v=spf1 a" " ~all"') == 'v=spf1 a ~all'


# ── username detection logic ──────────────────────────────────────────────────

class _Resp:
    def __init__(self, status=200, text=''):
        self.status_code = status
        self.text = text


class _Sess:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append((method, url, kw.get('allow_redirects')))
        return self.resp


def test_status_code_rule():
    from src.modules.username_checker import check_single_site
    rule = {'url': 'https://x.test/{}', 'error_type': 'status_code'}
    assert check_single_site('X', rule, 'bob', http=_Sess(_Resp(200))).found
    r = check_single_site('X', rule, 'bob', http=_Sess(_Resp(404)))
    assert not r.found and r.state == 'not_found'
    r = check_single_site('X', rule, 'bob', http=_Sess(_Resp(429)))
    assert r.state == 'blocked' and not r.found


def test_message_rule_and_list():
    from src.modules.username_checker import check_single_site
    rule = {'url': 'https://x.test/{}', 'error_type': 'message', 'error_msg': ['No such user', 'gone']}
    assert not check_single_site('X', rule, 'bob', http=_Sess(_Resp(200, 'Sorry, No such user'))).found
    assert check_single_site('X', rule, 'bob', http=_Sess(_Resp(200, '<h1>bob</h1>'))).found


def test_bot_wall_is_never_a_hit_for_message_rules():
    from src.modules.username_checker import check_single_site
    rule = {'url': 'https://x.test/{}', 'error_type': 'message', 'error_msg': 'No such user'}
    # 403 / challenge pages lack the "not found" text but prove nothing
    r = check_single_site('X', rule, 'bob', http=_Sess(_Resp(403, '<html>denied</html>')))
    assert r.state == 'blocked' and not r.found
    r = check_single_site('X', rule, 'bob', http=_Sess(
        _Resp(200, '<html><title>Just a moment...</title>cf-browser-verification</html>')))
    assert r.state == 'blocked' and not r.found
    r = check_single_site('X', rule, 'bob', http=_Sess(_Resp(404, '<h1>bob</h1>')))
    assert not r.found


def test_cloudflare_script_on_real_profile_is_not_a_block():
    from src.modules.username_checker import check_single_site
    rule = {'url': 'https://x.test/{}', 'error_type': 'status_code'}
    page = '<h1>bob</h1><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>'
    r = check_single_site('X', rule, 'bob', http=_Sess(_Resp(200, page)))
    assert r.found and r.state == 'found'


def test_listed_not_found_code_beats_block_heuristic():
    from src.modules.username_checker import check_single_site
    rule = {'url': 'https://x.test/{}', 'error_type': 'status_code', 'error_code': 403}
    r = check_single_site('X', rule, 'bob', http=_Sess(_Resp(403, 'Access Denied</title>')))
    assert r.state == 'not_found' and not r.found


def test_retry_after_header_is_not_honoured():
    from src.modules import net
    s = net.session(retries=2)
    retry = s.get_adapter('https://x.test').max_retries
    assert retry.respect_retry_after_header is False      # Codecademy sends Retry-After: 300


def test_read_body_stops_at_deadline():
    import time
    from src.modules import net

    class Trickle:
        encoding = 'utf-8'
        closed = False

        def iter_content(self, chunk_size=1):
            while True:                                    # a server that never finishes
                time.sleep(0.05)
                yield b'x'

        def close(self):
            self.closed = True
    r = Trickle()
    t = time.time()
    body = net.read_body(r, time.time() + 0.3)
    assert time.time() - t < 1.0 and body.startswith('x') and r.closed


def test_response_url_rule_disables_redirects():
    from src.modules.username_checker import check_single_site
    rule = {'url': 'https://x.test/{}', 'error_type': 'response_url'}
    s = _Sess(_Resp(302))
    assert not check_single_site('X', rule, 'bob', http=s).found
    assert s.calls[0][2] is False


def test_regex_check_marks_invalid():
    from src.modules.username_checker import check_single_site
    rule = {'url': 'https://x.test/{}', 'error_type': 'status_code', 'regex_check': '^[a-z]+$'}
    r = check_single_site('X', rule, 'Bad.Name', http=_Sess(_Resp(200)))
    assert r.state == 'invalid' and not r.found


def test_confirm_rejects_flapping_hit():
    from src.modules.username_checker import check_single_site

    class Flap(_Sess):
        def request(self, *a, **k):
            self.calls.append(1)
            return _Resp(200 if len(self.calls) == 1 else 404)
    r = check_single_site('X', {'url': 'https://x.test/{}', 'error_type': 'status_code'},
                          'bob', http=Flap(None), confirm=True)
    assert not r.found


def test_sites_db_is_validated_and_has_no_known_false_positive_rules():
    from src.modules.username_checker import load_sites
    with open(os.path.join(ROOT, 'src', 'data', 'sites.json')) as f:
        meta = json.load(f)['_meta']
    sites = load_sites()
    assert len(sites) >= 200 and meta['count'] == len(sites)
    # These answer 200 for every username without login — must not be plain status checks
    for name in ('Instagram', 'Twitter', 'Facebook'):
        assert name not in sites or sites[name]['error_type'] != 'status_code'
    for rule in sites.values():
        assert '{}' in rule['url'] or '{}' in rule.get('url_probe', '') \
            or '{}' in json.dumps(rule.get('request_payload', ''))


# ── DNSBL interpretation ──────────────────────────────────────────────────────

def test_blacklist_refusal_is_not_a_listing(monkeypatch):
    from src.modules import ip_intel, net

    def fake(name, rtype='A', timeout=0, **k):
        if 'spamhaus' in name:
            return net.DnsResult('NOERROR', [net.DnsAnswer('A', '127.255.255.254')])
        if 'spamcop' in name:
            return net.DnsResult('NOERROR', [net.DnsAnswer('A', '127.0.0.2')])
        return net.DnsResult('NXDOMAIN')
    monkeypatch.setattr(net, 'dns_query', fake)
    listed, notes = ip_intel.check_blacklists('203.0.113.7')
    assert 'zen.spamhaus.org' not in listed and 'refused' in notes['zen.spamhaus.org']
    assert listed['bl.spamcop.net'] is True
    assert listed['psbl.surriel.com'] is False


def test_ip_scope():
    from src.modules.ip_intel import ip_scope
    assert ip_scope('100.100.1.1').startswith('tailscale')
    assert ip_scope('192.168.1.1').startswith('private')
    assert ip_scope('8.8.8.8') == 'public'


# ── dorks ─────────────────────────────────────────────────────────────────────

def test_dork_validation_discards_off_target():
    from src.modules.dorks_engine import validate_results, DorkResult
    r = DorkResult(query='site:nmap.org filetype:pdf', engine='Bing', results=[
        {'url': 'https://www.drugs.com/x.html'},
        {'url': 'https://nmap.org/book/nmap.pdf'},
        {'url': 'https://svn.nmap.org/a.pdf'},
    ])
    out = validate_results(r.query, r)
    assert [x['url'] for x in out.results] == ['https://nmap.org/book/nmap.pdf', 'https://svn.nmap.org/a.pdf']
    r2 = DorkResult(query='site:nmap.org', engine='Bing', results=[{'url': 'https://drugs.com/'}])
    out2 = validate_results(r2.query, r2)
    assert not out2.results and out2.blocked


def test_bing_unwrap():
    import base64
    from src.modules.dorks_engine import _bing_unwrap
    target = 'https://nmap.org/book/'
    enc = 'a1' + base64.urlsafe_b64encode(target.encode()).decode().rstrip('=')
    assert _bing_unwrap(f'https://www.bing.com/ck/a?!&&p=x&u={enc}&ntb=1') == target


# ── crawler extraction ────────────────────────────────────────────────────────

def test_crawler_extraction_accuracy():
    from bs4 import BeautifulSoup
    from src.modules import web_crawler as w
    html = ('<p>Call +1 (415) 555-2671. Build 2015-11-23, id 1234567890.</p>'
            '<p>jane [at] acme [dot] com, logo@2x.png</p>'
            '<a href="mailto:sales@acme.org?subject=x">m</a><a href="tel:+442071838750">t</a>')
    soup = BeautifulSoup(html, 'lxml')
    assert w.extract_emails(html, soup) == {'jane@acme.com', 'sales@acme.org'}
    assert w.extract_phones(soup.get_text(' '), soup) == {'+1 415-555-2671', '+44 20 7183 8750'}


# ── metadata ──────────────────────────────────────────────────────────────────

def _jpeg_with_gps():
    from PIL import Image
    from PIL.ExifTags import IFD
    img = Image.new('RGB', (8, 8))
    ex = Image.Exif()
    ex[0x010F] = 'Canon'
    g = ex.get_ifd(IFD.GPSInfo)
    g[1], g[2], g[3], g[4] = 'S', (33.0, 52.0, 4.0), 'E', (151.0, 12.0, 26.0)
    b = io.BytesIO()
    img.save(b, 'JPEG', exif=ex)
    return b.getvalue()


def test_jpeg_gps_and_dict_contract():
    from src.modules.metadata_extractor import extract_metadata_from_bytes
    d = extract_metadata_from_bytes(_jpeg_with_gps(), 'a.jpg').to_dict()
    assert d['file_type'] == 'image' and d['make'] == 'Canon' and len(d['sha256']) == 64
    assert round(d['gps']['latitude'], 3) == -33.868 and round(d['gps']['longitude'], 3) == 151.207


def test_docx_core_properties():
    from src.modules.metadata_extractor import extract_metadata_from_bytes
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        z.writestr('word/document.xml', '<x/>')
        z.writestr('docProps/core.xml',
                   '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                   'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Jane</dc:creator></cp:coreProperties>')
    r = extract_metadata_from_bytes(b.getvalue(), 'a.docx')
    assert r.kind == 'office' and r.document_meta['Author'] == 'Jane'


def test_html_page_is_not_a_file():
    from src.modules.metadata_extractor import extract_metadata_from_bytes
    r = extract_metadata_from_bytes(b'<!DOCTYPE html><html>login</html>', 'x')
    assert 'HTML page' in r.error


# ── email ─────────────────────────────────────────────────────────────────────

def test_email_format_and_disposable():
    from src.modules.email_osint import validate_format, check_disposable, generate_email_patterns
    assert validate_format('a.b+tag@sub.example.co.uk')
    for bad in ('a@@b.com', '.a@b.com', 'a..b@c.com', 'a@b', 'a b@c.com'):
        assert not validate_format(bad)
    assert check_disposable('mailinator.com') and check_disposable('x.mailinator.com')
    assert not check_disposable('gmail.com')
    pats = generate_email_patterns('Jean-Luc', "O'Neil", 'https://Acme.com/')
    assert 'jeanluc.oneil@acme.com' in pats and len(pats) == len(set(pats))


def test_smtp_policy_rejection_is_inconclusive(monkeypatch):
    from src.modules import email_osint as eo
    assert eo.classify_rcpt(550, '5.7.1 Service unavailable; client host blocked using Spamhaus') == 'policy'
    assert eo.classify_rcpt(550, '5.1.1 The email account that you tried to reach does not exist') == 'rejected'
    assert eo.classify_rcpt(451, 'greylisted') == 'temporary'

    sent = {}

    def fake(mx, addrs, sender):
        sent['sender'] = sender
        return [(550, 'SPF check failed for sender'), (550, 'SPF check failed for sender')]
    monkeypatch.setattr(eo, '_smtp_rcpt', fake)
    ok, msg, catch_all = eo.verify_smtp('bob@example.com', ['mx.example.com'])
    assert not ok and not catch_all and msg.startswith('Inconclusive')
    assert sent['sender'] == ''                    # null reverse-path, never the target's domain

    monkeypatch.setattr(eo, '_smtp_rcpt', lambda *a: [(250, 'ok'), (250, 'ok')])
    assert eo.verify_smtp('bob@example.com', ['mx'])[2] is True       # catch-all
    monkeypatch.setattr(eo, '_smtp_rcpt', lambda *a: [(250, 'ok'), (550, '5.1.1 no such user')])
    assert eo.verify_smtp('bob@example.com', ['mx'])[0] is True


def test_breach_severity_from_data_classes():
    from src.modules.breach_agg import severity_from_classes
    assert severity_from_classes(['Email addresses', 'Passwords']) == 'high'
    assert severity_from_classes(['Email addresses', 'Phone numbers']) == 'medium'
    assert severity_from_classes(['Email addresses']) == 'low'


# ── reports ───────────────────────────────────────────────────────────────────

def test_report_escapes_scraped_content():
    from src.modules.report_generator import generate_username_report
    from src.modules.username_checker import UsernameResult
    h = generate_username_report('<script>x</script>', [
        UsernameResult('Evil<img src=x onerror=alert(1)>', 'u', 'javascript:alert(1)', True)])
    assert '<script>x' not in h and 'onerror=alert(1)>' not in h and 'href="javascript' not in h


# ── counter-surveillance ──────────────────────────────────────────────────────

def test_outbound_connection_is_not_inbound():
    from collections import namedtuple
    from src.modules.connection_guard import is_inbound
    A = namedtuple('A', 'ip port')
    C = namedtuple('C', 'laddr raddr status')
    listen = {22, 631}
    assert not is_inbound(C(A('192.168.1.5', 51514), A('140.82.112.3', 443), 'ESTABLISHED'), listen)
    assert is_inbound(C(A('192.168.1.5', 22), A('203.0.113.9', 40000), 'ESTABLISHED'), listen)
    assert is_inbound(C(A('192.168.1.5', 8080), A('203.0.113.9', 40000), 'SYN_RECV'), listen)


def test_dns_canaries_are_fixed_anycast():
    from src.modules.dns_leak_monitor import CANARY_HOSTS, KNOWN_TRUSTED_DNS
    assert all(isinstance(exp, set) and exp for _, exp in CANARY_HOSTS)
    assert '100.100.100.100' in KNOWN_TRUSTED_DNS


# ── SearXNG backend ───────────────────────────────────────────────────────────

class _JsonResp:
    def __init__(self, status, data):
        self.status_code = status
        self._data = data

    def json(self):
        return self._data


def test_searxng_parsing_paging_and_validation(monkeypatch):
    from src.modules import dorks_engine as de
    pages = {
        1: {'results': [
            {'url': 'https://pastebin.com/abc', 'title': 'leak', 'content': 'x', 'engines': ['google', 'bing']},
            {'url': 'https://evil.example/filler', 'title': 'spam', 'content': '', 'engines': ['bing']},
        ], 'unresponsive_engines': [['duckduckgo', 'CAPTCHA']]},
        2: {'results': [{'url': 'https://pastebin.com/def', 'title': 'two', 'engines': ['brave']}]},
        3: {'results': []},
    }
    calls = []

    def fake_get(url, params=None, **kw):
        calls.append((url, params))
        return _JsonResp(200, pages[params['pageno']])
    monkeypatch.setattr(de.requests, 'get', fake_get)
    r = de.search_searxng('site:pastebin.com "acme"', 10, '127.0.0.1:8888/')
    assert calls[0][0] == 'http://127.0.0.1:8888/search' and calls[0][1]['format'] == 'json'
    assert [x['url'] for x in r.results][:3] == ['https://pastebin.com/abc', 'https://evil.example/filler',
                                                 'https://pastebin.com/def']
    assert r.results[0]['engines'] == ['google', 'bing'] and 'duckduckgo' in r.error
    v = de.validate_results('site:pastebin.com "acme"', r)
    assert all('pastebin.com' in x['url'] for x in v.results) and len(v.results) == 2


def test_searxng_json_disabled_is_explained(monkeypatch):
    from src.modules import dorks_engine as de
    monkeypatch.setattr(de.requests, 'get', lambda *a, **k: _JsonResp(403, {}))
    r = de.search_searxng('x', 5, 'http://127.0.0.1:8888')
    assert not r.results and 'search.formats' in r.error
    assert 'No SearXNG URL' in de.search_searxng('x', 5, '').error


def test_own_network_bypasses_proxy_and_kill_switch():
    import requests
    from src.modules import net
    for u in ('http://127.0.0.1:8888/search', 'http://localhost:8888', 'http://192.168.1.5/',
              'http://100.101.102.103:8080', 'http://[::1]:8888/'):
        assert net.is_own_network_url(u), u
    for u in ('https://example.com', 'http://8.8.8.8/', 'http://searx.local/'):
        assert not net.is_own_network_url(u), u
    port = _free_port()
    net.configure({'proxy_mode': 'custom', 'proxy_url': f'socks5h://127.0.0.1:{port}', 'kill_switch': True})
    try:
        with pytest.raises(net.ProxyUnavailable):
            requests.get('https://example.com', timeout=2)
        # local service: not blocked by the kill switch, not sent to the dead proxy
        with pytest.raises(requests.exceptions.ConnectionError) as ei:
            requests.get(f'http://127.0.0.1:{_free_port()}/', timeout=2)
        assert not isinstance(ei.value, net.ProxyUnavailable)
    finally:
        net.configure({'proxy_mode': 'off'})


def test_resolver_cache_reuses_answers(monkeypatch):
    import socket as _s
    from src.modules import net
    calls = []

    def fake(host, port, *a):
        calls.append(host)
        if host == 'bad.test':
            raise _s.gaierror(-2, 'not found')
        return [(_s.AF_INET, _s.SOCK_STREAM, 6, '', ('192.0.2.1', port))]
    monkeypatch.setattr(net, '_real_getaddrinfo', fake)
    net._gai_cache.clear()
    assert _s.getaddrinfo('cache.test', 443)[0][4][0] == '192.0.2.1'
    _s.getaddrinfo('cache.test', 443)
    assert calls.count('cache.test') == 1            # second answer came from the cache
    for _ in range(2):
        with pytest.raises(_s.gaierror):
            _s.getaddrinfo('bad.test', 80)
    assert calls.count('bad.test') == 2              # failures are never cached
    net._gai_cache.clear()


# ── network scanner ──────────────────────────────────────────────────────────

_NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/>
<address addr="192.168.1.20" addrtype="ipv4"/><address addr="AA:BB:CC:00:11:22" addrtype="mac" vendor="Acme"/>
<hostnames><hostname name="nas.lan"/></hostnames>
<ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Samba smbd" version="4.X"/></port>
<port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port></ports>
<os><osmatch name="Linux 5.X" accuracy="96"/></os></host>
<host><status state="down"/><address addr="192.168.1.21" addrtype="ipv4"/></host></nmaprun>"""


def test_nmap_xml_parsed_with_services_and_risks():
    from src.modules import net_scanner as ns
    hosts = ns.parse_nmap_xml("Starting Nmap...\n" + _NMAP_XML)
    assert len(hosts) == 1                      # the down host is dropped
    h = hosts[0]
    assert (h['ip'], h['mac'], h['vendor'], h['hostname']) == ('192.168.1.20', 'aa:bb:cc:00:11:22', 'Acme', 'nas.lan')
    assert [p['port'] for p in h['ports']] == [445, 22]     # closed port omitted
    assert h['ports'][0]['risk'] and 'risk' not in h['ports'][1]
    assert h['ports'][1]['product'] == 'OpenSSH 9.6'
    assert h['os'].startswith('Linux 5.X')


def test_arp_scan_output_and_randomised_macs():
    from src.modules import net_scanner as ns
    hosts = ns.parse_arp_scan("192.168.1.1\t00:11:22:33:44:55\tNokia\n"
                              "Interface: eth0\n192.168.1.85\t5a:00:00:00:00:01\t(Unknown: locally administered)\n")
    assert [h['ip'] for h in hosts] == ['192.168.1.1', '192.168.1.85']
    assert not ns.is_randomized_mac('00:11:22:33:44:55')
    assert ns.is_randomized_mac('5a:00:00:00:00:01')
    assert ns.mac_vendor('5a:00:00:00:00:01').startswith('Private')


def test_scan_policy_refuses_public_and_proxied_targets(monkeypatch):
    from src.modules import net_scanner as ns, net
    ns.check_allowed('192.168.1.0/24')
    ns.check_allowed('100.101.102.103')                     # tailnet
    with pytest.raises(ns.ScanRefused):
        ns.check_allowed('8.8.8.0/24')
    with pytest.raises(ns.ScanRefused):
        ns.check_allowed('10.0.0.0/7')                      # spans past private space
    monkeypatch.setattr(net, 'proxy_active', lambda: True)
    with pytest.raises(ns.ScanRefused, match='real IP'):
        ns.check_allowed('8.8.8.8', allow_public=True)
    with pytest.raises(ns.ScanRefused):
        ns.parse_target('10.0.0.0/8')                        # larger than a /16
    assert len(ns.parse_target('192.168.1.10-12')[0]['hosts']) == 3


def test_new_devices_flagged_against_baseline(tmp_path, monkeypatch):
    from src.modules import net_scanner as ns
    monkeypatch.setattr(ns, 'BASELINE_FILE', tmp_path / 'b.json')
    monkeypatch.setattr(ns, 'DATA_DIR', tmp_path)
    first = [{'ip': '192.168.1.2', 'mac': 'aa:aa:aa:aa:aa:01'}]
    created, new = ns.apply_baseline('gw:x', first)
    assert created and new == [] and first[0]['new'] is False          # first scan = baseline
    second = [{'ip': '192.168.1.2', 'mac': 'aa:aa:aa:aa:aa:01'}, {'ip': '192.168.1.9', 'mac': 'aa:aa:aa:aa:aa:09'}]
    created, new = ns.apply_baseline('gw:x', second)
    assert not created and [h['ip'] for h in new] == ['192.168.1.9']
    assert oct(os.stat(tmp_path / 'b.json').st_mode & 0o777) == '0o600'


# ── bluetooth ────────────────────────────────────────────────────────────────

def test_bluetooth_tracker_classification():
    from src.modules import bt_scanner as bt
    base = '0000{:04x}-0000-1000-8000-00805f9b34fb'
    airtag = bt.classify('AA', '', -60, {0x004C: bytes([0x12, 0x19, 0x10]) + bytes(25)}, [], {})
    assert airtag['tracker']['confidence'] == 'high' and airtag['tracker']['separated'] is True
    near = bt.classify('AB', '', -60, {0x004C: bytes([0x12, 0x02, 0x00, 0x01])}, [], {})
    assert near['tracker']['confidence'] == 'low'                      # near its owner: not an alarm
    phone = bt.classify('AC', '', -60, {0x004C: bytes([0x10, 0x05, 0x01])}, [], {})
    assert phone['tracker'] is None and 'iPhone' in phone['kind']
    smarttag = bt.classify('AD', '', -70, {}, [], {base.format(0xFD5A): b'\x01'})
    assert smarttag['tracker']['type'] == 'Samsung SmartTag'
    tile = bt.classify('AE', 'Tile', -70, {}, [base.format(0xFEED)], {})
    assert tile['tracker']['type'] == 'Tile tracker'
    findhub = bt.classify('AF', '', -70, {}, [base.format(0xFEAA)], {base.format(0xFEAA): b'\x41' + bytes(20)})
    assert findhub['tracker']['type'] == 'Google Find Hub tracker'
    beacon = bt.classify('AG', '', -70, {}, [base.format(0xFEAA)], {base.format(0xFEAA): b'\x10abc'})
    assert beacon['tracker'] is None


def test_bluetooth_follow_alerts(tmp_path, monkeypatch):
    from src.modules import bt_scanner as bt
    monkeypatch.setattr(bt, 'HISTORY_FILE', tmp_path / 'h.json')
    monkeypatch.setattr(bt, 'DATA_DIR', tmp_path)

    def tag():
        return {'address': 'T1', 'rssi': -60, 'distance_m': 1.0,
                'tracker': {'type': 'Samsung SmartTag', 'confidence': 'high', 'separated': None}}
    t0 = 1_000_000.0
    assert bt.update_history([tag()], now=t0, context='home') == []
    assert bt.update_history([tag()], now=t0 + 20, context='home') == []          # same scan: not counted twice
    assert bt.update_history([tag()], now=t0 + 300, context='home') == []
    alerts = bt.update_history([tag()], now=t0 + 660, context='home')
    assert alerts and '3 times over 11 minutes' in alerts[0]['message']
    moved = bt.update_history([tag() | {'address': 'T2'}], now=t0 + 700, context='home')
    assert moved == []
    moved = bt.update_history([tag() | {'address': 'T2'}], now=t0 + 800, context='cafe')
    assert moved and '2 different networks' in moved[0]['message']
    owned = {'address': 'T3', 'rssi': -50, 'tracker': {'type': 'Apple Find My device', 'confidence': 'low',
                                                       'separated': False}}
    for i in range(4):
        assert bt.update_history([dict(owned)], now=t0 + i * 400, context=f'n{i}') == []


def test_bluetooth_distance_estimate():
    from src.modules import bt_scanner as bt
    assert bt.estimate_distance(-59) == 1.0
    assert bt.estimate_distance(-80) > bt.estimate_distance(-65) > 1
    assert bt.estimate_distance(-110) is None              # too far to say
    assert bt.estimate_distance(None) is None
    assert bt.estimate_distance(-70, tx_power=12) == bt.estimate_distance(-70)   # bogus Tx power ignored


def test_commercial_source_policy():
    from src.modules import sources
    sources.configure({})
    assert sources.allowed('ip-api') and sources.allowed('internetdb') and sources.allowed('leakcheck')
    sources.configure({'commercial_use': True, 'verified_sources': ['leakcheck']})
    assert not sources.allowed('ip-api')            # free endpoint is non-commercial
    assert not sources.allowed('internetdb')
    assert not sources.allowed('xposedornot')       # unverified until ticked
    assert sources.allowed('leakcheck')             # ticked by the user
    assert sources.allowed('hibp') and sources.allowed('github') and sources.allowed('not-a-source')
    from src.modules.domain_intel import get_internetdb
    assert 'skipped' in get_internetdb('192.0.2.1')['note']   # no request made
    sources.configure({})


def test_onion_engine_safety(tmp_path):
    from src.modules import onion_engine as oe
    v3 = 'a' * 55 + 'd.onion'
    assert oe.onion_host(f'http://{v3}/x') == v3
    assert oe.onion_host(f'https://www.{v3}/') == f'www.{v3}' and oe.site_of(f'www.{v3}') == v3
    assert oe.onion_host('http://example.com/') == '' and oe.onion_host('http://abcdefghij234567.onion/') == ''
    # Strong terms block, news-style single weak mentions don't, innocent words never do
    assert oe.is_abusive('pthc') and oe.is_abusive('cp links')
    assert not oe.is_abusive('pedometer encyclopedia kiddie pool') and not oe.is_abusive('pedophile arrested')
    assert oe.is_abusive_query('pedo')
    # Parsing keeps text only and onion links only (no media, no clearnet, no binaries)
    html = (f'<html><head><title>T</title><script>alert(1)</script></head><body><img src="x.jpg">hello '
            f'<a href="/page">p</a><a href="/f.zip">z</a><a href="https://example.com/">c</a></body></html>')
    title, _, body, links = oe.parse_page(html, f'http://{v3}/', 'text/html')
    assert title == 'T' and 'alert' not in body and 'hello' in body
    assert links == {f'http://{v3}/page'}
    # Index: FTS search, refused queries, and blocking purges a site
    ix = oe.Index(tmp_path / 'i.db')
    ix.add_page(f'http://{v3}/', v3, 'Ransomware leak site', '', 'leaked corporate files')
    assert ix.search('ransomware')['total'] == 1 and ix.search('"corporate files"')['total'] == 1
    assert ix.search('pthc').get('refused')
    assert ix.fts_query('a"b OR c*') == '"a" AND "b" AND "OR" AND "c"*'
    ix.block(f'www.{v3}', 'test')
    assert ix.search('ransomware')['total'] == 0 and ix.is_blocked(v3)
    assert oct((tmp_path / 'i.db').stat().st_mode & 0o777) == '0o600'


def test_audit_findings_and_report():
    from src.modules import audit_report as ar
    raw = {'breach': [{'query': 'a@example.com', 'breaches': [
               {'breach_name': 'X', 'severity': 'high', 'data_classes': ['Passwords'], 'source': 'HIBP'},
               {'breach_name': 'Y', 'severity': 'high', 'data_classes': ['Passwords'], 'source': 'XposedOrNot'}]}],
           'netscan': [{'total': 1, 'networks': [{}], 'open_ports': 1, 'new_devices': [], 'hosts': [],
                        'risks': [{'ip': '192.0.2.1', 'port': 23, 'service': 'telnet', 'risk': 'Telnet'}]}],
           'bluetooth': [{'total': 0, 'duration': 5, 'alerts': [], 'trackers': []}]}
    f = ar.build_findings(raw)
    assert [x['severity'] for x in f][:3] == ['high', 'high', 'high'] and f[-1]['severity'] == 'info'
    assert any('Telnet' in x['fix'] for x in f)
    attr = ar.attribution_for(raw)
    assert any('Have I Been Pwned' in a for a in attr) and any('XposedOrNot' in a for a in attr)
    audit = {'client': {'name': 'C <b>', 'authorisation': 'A1', 'emails': ['a@example.com']}, 'raw': raw,
             'findings': f, 'attribution': attr, 'errors': [], 'started': '2026-01-01T00:00:00',
             'finished': '2026-01-01T00:10:00'}
    html = ar.render_html(audit, 'P')
    assert 'C &lt;b&gt;' in html and 'and 1 similar finding' in html and 'haveibeenpwned.com' in html
