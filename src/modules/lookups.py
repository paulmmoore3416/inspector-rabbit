# Copyright (c) 2026 Paul Moore. All rights reserved.
# Proprietary and confidential. Unauthorised copying, use or distribution is prohibited.
"""
Inspector Rabbit - Headless lookups

One plain function per OSINT module, returning JSON-serialisable dicts.
Shared by the Batch page and the command-line interface so both give the
same answers as the GUI pages (they call the same module code).

Every function takes the target plus the settings dict, an optional
`should_stop` callable for long-running scans, and an optional `on_progress`
callable that receives event dicts while a scan runs:
    {'type': 'progress', 'done': n, 'total': m}
    {'type': 'hit', ...}            a finding as soon as it is known
    {'type': 'log', 'message': s}
"""

from __future__ import annotations

import concurrent.futures
import inspect
from dataclasses import asdict
from typing import Callable, Dict, Optional

from . import net

StopFn = Optional[Callable[[], bool]]
ProgressFn = Optional[Callable[[Dict], None]]


def _never() -> bool:
    return False


def _noop(_event: Dict) -> None:
    pass


# ── Domain ────────────────────────────────────────────────────────────────────

def lookup_domain(domain: str, settings: Dict = None, should_stop: StopFn = None) -> Dict:
    from .domain_intel import (normalize_domain, resolve_ips, lookup_whois, fetch_homepage,
                               lookup_dns, assess_email_security)
    domain = normalize_domain(domain)
    result: Dict = {"domain": domain, "reachable": False, "ip_addresses": resolve_ips(domain),
                    "status_code": None}
    if not result["ip_addresses"]:
        result["dns_error"] = "Domain does not resolve"
    w = lookup_whois(domain)
    result.update({"registrar": w.registrar, "created": w.creation_date,
                   "expires": w.expiration_date, "name_servers": w.name_servers[:4]})
    if w.error and not w.registrar:
        result["whois_error"] = w.error
    records = lookup_dns(domain)
    result["dns"] = {}
    for r in records:
        result["dns"].setdefault(r.record_type, []).append(r.value)
    result["email_security"] = assess_email_security(records)
    if result["ip_addresses"]:
        headers, _ = fetch_homepage(domain)
        if "_error" in headers:
            result["http_error"] = headers["_error"]
        else:
            result["status_code"] = headers.get("_status_code")
            result["final_url"] = headers.get("_final_url")
            result["reachable"] = (result["status_code"] or 600) < 500
            result["server"] = headers.get("Server") or headers.get("server", "")
    return result


# ── Email ─────────────────────────────────────────────────────────────────────

def lookup_email(email: str, settings: Dict = None, should_stop: StopFn = None) -> Dict:
    from .email_osint import (validate_format, get_mx_records, check_disposable,
                              FREE_PROVIDERS, check_xposedornot, check_gravatar,
                              check_haveibeenpwned)
    settings = settings or {}
    email = email.strip().lower()
    result: Dict = {"email": email, "valid_format": validate_format(email), "mx_records": [],
                    "deliverable_domain": False}
    if not result["valid_format"]:
        result["format_error"] = "Invalid email format"
        return result
    domain = email.split("@", 1)[1]
    result["domain"] = domain
    result["mx_records"] = get_mx_records(domain)
    result["deliverable_domain"] = bool(result["mx_records"])
    result["disposable"] = check_disposable(domain)
    result["free_provider"] = domain in FREE_PROVIDERS
    _sha, result["gravatar"], profile = check_gravatar(email)
    if profile:
        result["gravatar_profile"] = profile

    breaches, errors, seen = [], [], set()
    key = settings.get("hibp_api_key", "")
    if key:
        hb, err = check_haveibeenpwned(email, key)
        if err:
            errors.append(err)
        for b in hb:
            seen.add((b.get("Name") or "").lower())
            breaches.append({"name": b.get("Name"), "date": b.get("BreachDate"), "source": "HIBP"})
    xb, err = check_xposedornot(email)
    if err:
        errors.append(err)
    for b in xb:
        if (b.get("Name") or "").lower() not in seen:
            breaches.append({"name": b.get("Name"), "date": b.get("BreachDate"), "source": "XposedOrNot"})
    result["breach_count"] = len(breaches)
    result["breaches"] = breaches[:100]
    if errors:
        result["breach_error"] = "; ".join(errors)
    return result


# ── IP ────────────────────────────────────────────────────────────────────────

def lookup_ip(target: str, settings: Dict = None, should_stop: StopFn = None) -> Dict:
    from .ip_intel import resolve_to_ip, ip_scope, get_reverse_dns, get_geolocation, get_rdap
    ip = resolve_to_ip(target)
    if not ip:
        return {"ip": target, "error": "Could not resolve"}
    result: Dict = {"ip": ip, "scope": ip_scope(ip), "hostname": ", ".join(get_reverse_dns(ip))}
    if result["scope"] == "public":
        g = get_geolocation(ip)
        result["geo"] = {"country": g.country, "region": g.region, "city": g.city,
                         "isp": g.isp, "org": g.org, "asn": g.asn, "latitude": g.lat,
                         "longitude": g.lon, "timezone": g.timezone, "proxy": g.proxy,
                         "hosting": g.hosting, "source": g.source}
        if g.error and not g.country:
            result["geo_error"] = g.error
        rd = get_rdap(ip)
        result["network"] = rd.get("name", "")
        result["abuse"] = rd.get("abuse", [])
    return result


# ── Username ──────────────────────────────────────────────────────────────────

def lookup_username(username: str, settings: Dict = None, should_stop: StopFn = None,
                    on_progress: ProgressFn = None) -> Dict:
    from .username_checker import load_sites, check_single_site
    settings = settings or {}
    should_stop = should_stop or _never
    on_progress = on_progress or _noop
    username = username.strip().lstrip("@")
    sites = {k: v for k, v in load_sites().items() if not v.get("nsfw")}
    http = net.session(retries=1)
    timeout = int(settings.get("request_timeout", 10))
    found, errors, not_found = [], [], 0
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=int(settings.get("max_threads", 20)))
    try:
        futs = [ex.submit(check_single_site, n, d, username, timeout, http, True)
                for n, d in sites.items()]
        for done, f in enumerate(concurrent.futures.as_completed(futs), 1):
            if should_stop():
                break
            r = f.result()
            if r.found:
                hit = {"site": r.site, "url": r.url, "category": r.category}
                found.append(hit)
                on_progress({"type": "hit", **hit})
            elif r.state in ("error", "blocked"):
                errors.append({"site": r.site, "state": r.state, "error": r.error})
            else:
                not_found += 1
            if done % 5 == 0 or done == len(futs):
                on_progress({"type": "progress", "done": done, "total": len(futs)})
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return {"username": username, "sites_checked": len(sites),
            "found_count": len(found), "found": sorted(found, key=lambda x: x["site"].lower()),
            "not_found_count": not_found, "errors": errors}


# ── Phone ─────────────────────────────────────────────────────────────────────

def lookup_phone(phone: str, settings: Dict = None, should_stop: StopFn = None) -> Dict:
    from .phone_osint import analyze_phone
    r = analyze_phone(phone, (settings or {}).get("default_region", "US"))
    shaped = r.is_possible or r.is_valid       # don't present a made-up E.164 for junk input
    return {"phone": phone, "valid": r.is_valid, "possible": r.is_possible,
            "formatted": r.formatted_international if shaped else "",
            "e164": r.formatted_e164 if shaped else "",
            "country": r.country_name, "region": r.area_description, "type": r.number_type,
            "carrier": r.carrier, "timezones": r.timezone, **({"error": r.error} if r.error else {})}


# ── Certificate Transparency ──────────────────────────────────────────────────

def lookup_cert(domain: str, settings: Dict = None, should_stop: StopFn = None) -> Dict:
    from .cert_transparency import search_crtsh
    r = search_crtsh(net.clean_host(domain))
    out = {"domain": r.domain, "source": r.source, "total_certs": r.total_certs,
           "subdomains": r.unique_subdomains, "wildcards": r.wildcard_names,
           "issuers": r.issuers,
           "latest": [asdict(c) for c in r.certificates[:10]]}
    if r.error:
        out["error"] = r.error
    return out


# ── Breach aggregation ────────────────────────────────────────────────────────

def lookup_breach(query: str, settings: Dict = None, should_stop: StopFn = None,
                  on_progress: ProgressFn = None) -> Dict:
    from .breach_agg import BreachAggThread
    settings = settings or {}
    q = query.strip()
    qtype = settings.get("breach_type") or ("email" if "@" in q else
                                            "domain" if "." in q else "username")
    t = BreachAggThread(q, qtype, settings.get("hibp_api_key", ""))
    breaches, summary = [], {}
    on_progress = on_progress or _noop
    t.breach_found.connect(breaches.append)
    t.breach_found.connect(lambda b: on_progress({"type": "hit", **b}))
    t.progress.connect(lambda m: on_progress({"type": "log", "message": m}))
    t.result_ready.connect(summary.update)
    t.run()                       # synchronous: signals are delivered directly
    return {"query": summary.get("query", q), "type": qtype,
            "total": summary.get("total_breaches", len(breaches)),
            "highest_severity": summary.get("highest_severity", "low"),
            "sources_checked": summary.get("sources_checked", []),
            "breaches": breaches, "errors": summary.get("errors", [])}


# ── Social profiles ───────────────────────────────────────────────────────────

def lookup_social(username: str, settings: Dict = None, should_stop: StopFn = None,
                  on_progress: ProgressFn = None) -> Dict:
    from .social_scraper import SocialScrapeThread, PLATFORMS
    on_progress = on_progress or _noop
    t = SocialScrapeThread(username, [key for key, _ in PLATFORMS])
    profiles, summary = [], {}
    t.profile_found.connect(profiles.append)
    t.profile_found.connect(lambda p: on_progress({"type": "hit", **p}))
    t.progress.connect(lambda m: on_progress({"type": "log", "message": m}))
    t.done.connect(summary.update)
    t.run()
    return {**summary,
            "profiles": [p for p in profiles if p.get("status") == "found"],
            "unverified": [{"platform": p["platform"], "url": p["url"]}
                           for p in profiles if p.get("status") != "found"]}


# ── Web search (SearXNG → Brave → Google API → Bing → DuckDuckGo) ─────────────

def lookup_search(query: str, settings: Dict = None, should_stop: StopFn = None) -> Dict:
    from .dorks_engine import search_auto, validate_results
    r = validate_results(query, search_auto(query, int((settings or {}).get("search_results", 30))))
    out = {"query": query, "engine": r.engine, "total": len(r.results), "results": r.results}
    if r.error:
        out["note" if r.results else "error"] = r.error
    return out


def lookup_netscan(target: str, settings: Dict = None, should_stop: StopFn = None,
                   on_progress: ProgressFn = None) -> Dict:
    """Discover devices and services on your own networks ('auto' = every local network)."""
    from . import net_scanner
    s = settings or {}
    return net_scanner.scan(target or 'auto', ports=s.get('netscan_ports', 'quick'),
                            allow_public=bool(s.get('netscan_allow_public')),
                            include_tailnet=bool(s.get('netscan_tailnet', True)),
                            should_stop=should_stop, on_progress=on_progress)


def lookup_bluetooth(target: str, settings: Dict = None, should_stop: StopFn = None,
                     on_progress: ProgressFn = None) -> Dict:
    """Scan nearby Bluetooth devices and flag trackers. Target: scan length in seconds, or 'auto'."""
    from . import bt_scanner
    s = settings or {}
    t = (target or '').strip().lower().rstrip('s')
    duration = int(t) if t.isdigit() else int(s.get('bt_duration', 12))
    return bt_scanner.scan(duration, track=True, should_stop=should_stop, on_progress=on_progress)


LOOKUPS: Dict[str, Callable[..., Dict]] = {
    "username": lookup_username,
    "domain": lookup_domain,
    "email": lookup_email,
    "ip": lookup_ip,
    "phone": lookup_phone,
    "cert": lookup_cert,
    "breach": lookup_breach,
    "social": lookup_social,
    "search": lookup_search,
    "netscan": lookup_netscan,
    "bluetooth": lookup_bluetooth,
}


def run_lookup(module: str, target: str, settings: Dict = None, should_stop: StopFn = None,
               on_progress: ProgressFn = None) -> Dict:
    fn = LOOKUPS.get(module)
    if fn is None:
        raise ValueError(f"Unknown module: {module} (choose from {', '.join(LOOKUPS)})")
    if on_progress is not None and 'on_progress' in inspect.signature(fn).parameters:
        return fn(target, settings or {}, should_stop, on_progress=on_progress)
    return fn(target, settings or {}, should_stop)
