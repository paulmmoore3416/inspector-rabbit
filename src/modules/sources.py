"""
Inspector Rabbit - Data source registry and commercial-use policy

Inspector Rabbit's own code is MIT, but the services it queries have their own terms.
Several free endpoints allow personal or research use only. If you use Inspector Rabbit
for paid work, such as audits, consulting or investigations for clients, turn on
Settings → Legal → Commercial use. Sources whose free terms forbid commercial use are
then skipped, and so are sources whose terms haven't been confirmed, unless you mark
them verified after reading their terms or getting permission.

`commercial` values:
  'yes'         allowed for commercial use (subject to the provider's normal terms)
  'key'         allowed with your own (usually paid) API key under the provider's terms
  'no'          the free endpoint forbids commercial use
  'unverified'  terms for commercial use not confirmed, so check them before paid work

This is a summary to help you comply, not legal advice; providers change their terms.
"""

from __future__ import annotations

import threading
from typing import Dict, List

SOURCES: Dict[str, Dict] = {
    'ip-api': {
        'name': 'ip-api.com (free endpoint)', 'used_for': 'IP geolocation',
        'commercial': 'no', 'terms': 'https://ip-api.com/docs/legal',
        'note': 'Free endpoint is for non-commercial use only. Add an ip-api Pro key for commercial use.',
    },
    'ip-api-pro': {
        'name': 'ip-api.com Pro', 'used_for': 'IP geolocation',
        'commercial': 'key', 'terms': 'https://members.ip-api.com/',
        'note': 'Paid plan; used automatically when an ip-api Pro key is set.',
    },
    'ipwho.is': {
        'name': 'ipwho.is', 'used_for': 'IP geolocation (fallback)',
        'commercial': 'unverified', 'terms': 'https://ipwho.is/',
        'note': 'Commercial terms not confirmed.',
    },
    'internetdb': {
        'name': 'Shodan InternetDB', 'used_for': 'Open ports / CVEs for an IP (no key)',
        'commercial': 'no', 'terms': 'https://blog.shodan.io/introducing-the-internetdb-api/',
        'note': 'Free for non-commercial use; not for products you charge for. Use a Shodan API key instead.',
    },
    'shodan': {
        'name': 'Shodan API', 'used_for': 'Host exposure data',
        'commercial': 'key', 'terms': 'https://account.shodan.io/billing',
        'note': 'Paid membership/API plan; attribute data to Shodan.', 'attribution': 'Data from Shodan (shodan.io)',
    },
    'hibp': {
        'name': 'Have I Been Pwned', 'used_for': 'Breaches for an email address',
        'commercial': 'key', 'terms': 'https://haveibeenpwned.com/TermsOfUse',
        'note': 'Paid subscription key. Results shown to anyone else must credit HIBP with a link.',
        'attribution': 'Breach data provided by Have I Been Pwned (https://haveibeenpwned.com)',
    },
    'xposedornot': {
        'name': 'XposedOrNot', 'used_for': 'Breach analytics (no key)',
        'commercial': 'unverified', 'terms': 'https://xposedornot.com/',
        'note': 'Free API; commercial terms not confirmed.', 'attribution': 'Breach data from XposedOrNot (xposedornot.com)',
    },
    'leakcheck': {
        'name': 'LeakCheck public API', 'used_for': 'Breach sources (no key)',
        'commercial': 'unverified', 'terms': 'https://leakcheck.io/',
        'note': 'Commercial terms for the public endpoint not confirmed.',
    },
    'crtsh': {
        'name': 'crt.sh (Sectigo)', 'used_for': 'Certificate Transparency search',
        'commercial': 'unverified', 'terms': 'https://crt.sh/',
        'note': 'Public CT log search; no published commercial terms found.',
    },
    'certspotter': {
        'name': 'Cert Spotter (SSLMate)', 'used_for': 'Certificate Transparency fallback',
        'commercial': 'unverified', 'terms': 'https://sslmate.com/certspotter/api/',
        'note': 'Unauthenticated tier; check SSLMate terms for commercial use.',
    },
    'rdap': {
        'name': 'RDAP (registries / RIRs)', 'used_for': 'Domain & IP registration data',
        'commercial': 'yes', 'terms': 'https://about.rdap.org/',
        'note': 'Public registration protocol; individual registries may limit bulk/automated use.',
    },
    'gravatar': {
        'name': 'Gravatar', 'used_for': 'Public profile for an email hash',
        'commercial': 'unverified', 'terms': 'https://automattic.com/privacy/',
        'note': 'Public profiles; check Gravatar/Automattic API terms for commercial use.',
    },
    'github': {
        'name': 'GitHub API', 'used_for': 'Code/profile search',
        'commercial': 'yes', 'terms': 'https://docs.github.com/en/site-policy/github-terms/github-terms-of-service',
        'note': 'Allowed under the GitHub Terms of Service and API rate limits.',
    },
    'ahmia': {
        'name': 'Ahmia', 'used_for': 'Tor hidden-service search; onion directory for the crawler',
        'commercial': 'unverified', 'terms': 'https://ahmia.fi/',
        'note': 'Commercial terms not confirmed.',
    },
    'intelx': {
        'name': 'Intelligence X', 'used_for': 'Leak / dark-web search',
        'commercial': 'key', 'terms': 'https://intelx.io/terms-of-service',
        'note': 'Your IntelX plan decides what is allowed.',
    },
    'urlscan': {
        'name': 'urlscan.io', 'used_for': 'Page scans / search',
        'commercial': 'key', 'terms': 'https://urlscan.io/terms/',
        'note': 'Your urlscan plan decides what is allowed.',
    },
}

_lock = threading.Lock()
_state = {'commercial': False, 'verified': set(), 'keys': set()}


def configure(settings: dict) -> None:
    s = settings or {}
    with _lock:
        _state['commercial'] = bool(s.get('commercial_use'))
        _state['verified'] = set(s.get('verified_sources') or [])
        _state['keys'] = {k for k in ('ipapi_pro_key', 'shodan_api_key', 'hibp_api_key') if s.get(k)}


def commercial_mode() -> bool:
    return _state['commercial']


def allowed(key: str) -> bool:
    """Whether a source may be queried under the current policy."""
    if not _state['commercial']:
        return True
    src = SOURCES.get(key)
    if src is None:
        return True
    c = src['commercial']
    if c in ('yes', 'key'):
        return True
    if c == 'unverified':
        return key in _state['verified']
    return False            # 'no'


def blocked_reason(key: str) -> str:
    src = SOURCES.get(key, {'name': key, 'note': ''})
    return f"{src['name']} skipped: Commercial use mode is on. {src['note']}".strip()


def attribution(keys: List[str]) -> List[str]:
    """Attribution lines required when showing results from these sources to others."""
    out = []
    for k in keys:
        a = SOURCES.get(k, {}).get('attribution')
        if a and a not in out:
            out.append(a)
    return out


def table() -> List[Dict]:
    return [{'key': k, **v, 'allowed': allowed(k)} for k, v in SOURCES.items()]
