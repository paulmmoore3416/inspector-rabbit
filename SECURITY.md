# Security Policy

## Supported versions

Security fixes go into the latest release only. Please update before reporting.

| Version | Supported |
|---------|-----------|
| 1.7.x   | ✅ |
| < 1.7   | ❌ |

## Reporting a vulnerability

Please **don't open a public issue** for security problems. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Include what you found, the steps to reproduce it, the version and your operating system. You should get an
acknowledgement within 7 days. Once a fix is released, you'll be credited in the changelog unless you'd
rather not be.

## Scope

In scope: code in this repository, such as injection into generated reports, unsafe file handling, leaks of
API keys or settings, proxy or kill-switch bypasses (requests going out directly when Tor or a proxy is
required), and problems in the packaging scripts.

Out of scope: vulnerabilities in the third-party services Inspector Rabbit queries, and findings that need an
attacker who already controls your user account.

## Safe harbour

Good-faith research that follows this policy and doesn't harm users or third-party services is welcome.
The maintainer won't pursue legal action over it.
