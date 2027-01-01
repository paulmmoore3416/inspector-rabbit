# Data Sources and Their Terms

Inspector Rabbit's code is MIT-licensed, but most modules query online services, and each service has its
own terms of service. Those terms decide what you may do with the results, especially for paid work. This
table summarises them as of December 2026. Providers change their terms, so check the linked terms before
relying on a source commercially. This is a summary, not legal advice.

## Personal vs commercial use

For personal use, research, education and non-commercial investigation, every source below may be used
within its rate limits and terms.

For **commercial use** (paid audits, consulting, client investigations, or building a product you charge
for), turn on **Settings → Legal & Data Sources → Commercial use**. Then:

- ⛔ **Non-commercial only** sources are skipped. For geolocation, add an ip-api.com Pro key; for host
  exposure, add a Shodan API key.
- ⚠️ **Check terms** sources are skipped until you read their terms (or get written permission) and tick
  **Terms checked, allow** next to them.
- 🔑 and ✅ sources keep working under your own key, plan or the provider's normal terms.

The CLI reads the same setting.

## Sources

| Service | Used for | Commercial use | Notes |
|---|---|---|---|
| [ip-api.com (free endpoint)](https://ip-api.com/docs/legal) | IP geolocation | ⛔ Non-commercial only | Free endpoint is for non-commercial use only. Add an ip-api Pro key for commercial use. |
| [ip-api.com Pro](https://members.ip-api.com/) | IP geolocation | 🔑 With your key / plan | Paid plan; used automatically when an ip-api Pro key is set. |
| [ipwho.is](https://ipwho.is/) | IP geolocation (fallback) | ⚠️ Check terms | Commercial terms not confirmed. |
| [Shodan InternetDB](https://blog.shodan.io/introducing-the-internetdb-api/) | Open ports / CVEs for an IP (no key) | ⛔ Non-commercial only | Free for non-commercial use; not for products you charge for. Use a Shodan API key instead. |
| [Shodan API](https://account.shodan.io/billing) | Host exposure data | 🔑 With your key / plan | Paid membership/API plan; attribute data to Shodan. |
| [Have I Been Pwned](https://haveibeenpwned.com/TermsOfUse) | Breaches for an email address | 🔑 With your key / plan | Paid subscription key. Results shown to anyone else must credit HIBP with a link. |
| [XposedOrNot](https://xposedornot.com/) | Breach analytics (no key) | ⚠️ Check terms | Free API; commercial terms not confirmed. |
| [LeakCheck public API](https://leakcheck.io/) | Breach sources (no key) | ⚠️ Check terms | Commercial terms for the public endpoint not confirmed. |
| [crt.sh (Sectigo)](https://crt.sh/) | Certificate Transparency search | ⚠️ Check terms | Public CT log search; no published commercial terms found. |
| [Cert Spotter (SSLMate)](https://sslmate.com/certspotter/api/) | Certificate Transparency fallback | ⚠️ Check terms | Unauthenticated tier; check SSLMate terms for commercial use. |
| [RDAP (registries / RIRs)](https://about.rdap.org/) | Domain & IP registration data | ✅ Allowed | Public registration protocol; individual registries may limit bulk/automated use. |
| [Gravatar](https://automattic.com/privacy/) | Public profile for an email hash | ⚠️ Check terms | Public profiles; check Gravatar/Automattic API terms for commercial use. |
| [GitHub API](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) | Code/profile search | ✅ Allowed | Allowed under the GitHub Terms of Service and API rate limits. |
| [Ahmia](https://ahmia.fi/) | Tor hidden-service search | ⚠️ Check terms | Commercial terms not confirmed. |
| [Intelligence X](https://intelx.io/terms-of-service) | Leak / dark-web search | 🔑 With your key / plan | Your IntelX plan decides what is allowed. |
| [urlscan.io](https://urlscan.io/terms/) | Page scans / search | 🔑 With your key / plan | Your urlscan plan decides what is allowed. |

Username checks also send requests to the public profile pages of the sites in `src/data/sites.json`
(derived from the Sherlock Project). Automated access to some of those sites may be restricted by their
terms; keep request rates low and don't collect more than you need.

Search, dork and crawler modules query the search engine you choose (your own SearXNG instance, Brave
Search API, Google Programmable Search or others) under that engine's terms.

## Onion search

| Source | Used for | Notes |
|--------|----------|-------|
| [Ahmia](https://ahmia.fi/) directory (`/onions/`) | Discovering onion services to crawl | Cached for 7 days. Skipped in Commercial use mode until you mark Ahmia as checked. |
| [Ahmia](https://ahmia.fi/) ban list (`/blacklist/banned/`) | Safety: sites that are never contacted | Abuse material and sites that opted out of indexing. Always used; cached for 24 hours. |
| [check.torproject.org](https://check.torproject.org/api/ip) | Confirming traffic goes through Tor | Called once per crawl. |
| Onion services themselves | Page text for the index | Fetched over Tor, robots.txt honoured, rate-limited. Site operators' terms still apply to how you use their content. |

## Attribution

If you show results to anyone else, such as in a client report, credit the sources that require it:

- **Have I Been Pwned:** "Breach data provided by Have I Been Pwned (https://haveibeenpwned.com)". Required by
  HIBP's terms under the Creative Commons Attribution licence.
- **Shodan:** credit Shodan as the data source.
- **XposedOrNot:** "Breach data from XposedOrNot (xposedornot.com)".

## Tools run locally

| Tool | Licence | Notes |
|------|---------|-------|
| nmap | Nmap Public Source License | Free to use, including on client engagements. Bundling nmap inside a product you sell needs an Nmap OEM licence. Inspector Rabbit calls your installed copy and does not bundle it. |
| arp-scan | GPL-3.0 | Called as an external program. |
| BlueZ / bleak | GPL-2.0 / MIT | Bluetooth advertising is received passively. |
| SearXNG | AGPL-3.0 | Optional; runs as a separate self-hosted service. |
