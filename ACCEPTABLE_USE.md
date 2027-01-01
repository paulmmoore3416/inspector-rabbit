# Acceptable Use Policy

Inspector Rabbit is free, open-source software under the [MIT License](LICENSE). The licence lets you use,
change and share the code. It does not make any particular use of the software lawful. This policy explains
the rules you agree to when you run it. The app shows a short version on first launch.

This document is guidance, not legal advice. The laws that apply depend on where you and the people or
systems you research are. If you are unsure, ask a lawyer before you act.

## Allowed uses

- Checking your own digital footprint, accounts, devices and home or business network.
- Authorised security testing: penetration tests, red-team work and audits with the system owner's written
  permission and an agreed scope.
- Fraud prevention, due diligence, brand protection and threat intelligence carried out lawfully.
- Journalism, academic research and human-rights investigation that follow the ethics and law of that field.
- Counter-surveillance for yourself or, with their consent, for someone you are helping (for example,
  checking for item trackers or unknown devices on a home network).
- Education, training and CTF competitions.

## Prohibited uses

You must not use Inspector Rabbit to:

1. **Scan or probe networks or devices without permission.** Only the network scanner's own networks
   (private, link-local and your Tailscale tailnet) are scanned by default. Public addresses need
   `--allow-public` and written authorisation from their owner. Unauthorised scanning or access can break
   laws such as the US Computer Fraud and Abuse Act and the UK Computer Misuse Act.
2. **Stalk, harass, dox, threaten or intimidate anyone**, or find or monitor someone who does not want to be
   found, including a current or former partner.
3. **Track a person's location or movements** without their knowledge and consent.
4. **Screen people for employment, housing, credit or insurance.** In the US, reports used for these
   decisions are consumer reports under the Fair Credit Reporting Act (FCRA). Inspector Rabbit is not a
   consumer reporting agency, and its output must not be used for these purposes.
5. **Discriminate** against anyone on the basis of a protected characteristic.
6. **Access accounts, data or systems you are not authorised to access**, including using leaked credentials
   found through breach or paste searches.
7. **Collect or process personal data unlawfully.** If you research identifiable people, you may be a data
   controller under laws such as the GDPR, UK GDPR, CCPA/CPRA and other US state privacy laws. You need a
   lawful basis, must keep data secure, keep it only as long as needed and honour people's rights.
8. **Break the terms of the services Inspector Rabbit queries.** See [DATA_SOURCES.md](DATA_SOURCES.md).
   Several free endpoints allow non-commercial use only. Turn on **Settings → Legal & Data Sources →
   Commercial use** for paid or client work.
9. **Evade law enforcement or hide criminal activity.** The Tor and proxy options are for protecting your own
   privacy while researching, not for committing offences.

## Onion search

The onion crawler is for threat intelligence, research and journalism: finding leaked data, tracking ransomware
and fraud, and studying the dark web. You must not use it, or modify it, to find, collect, store or share child
sexual abuse material, or to buy or sell illegal goods or services. Keep the safety filters on. If you come across
child sexual abuse material, don't download, screenshot or share it; report the address to the NCMEC CyberTipline
(report.cybertip.org), the Internet Watch Foundation (report.iwf.org.uk) or your national hotline (inhope.org).

## Client audits

Run the Client Audit Report only for people who have given written consent and on networks and devices they own,
under a signed authorisation. Give the report only to that client.

## Radio and Bluetooth

The Bluetooth page only listens to public advertising broadcasts that devices send to everyone nearby. It
does not connect to, pair with or interfere with any device. Do not modify the software to jam, spoof or
attack radio devices; that is illegal in most countries.

## Your responsibility

You are solely responsible for how you use Inspector Rabbit and for complying with every law, regulation,
contract and terms of service that applies to you. The software is provided "as is", without warranty of
any kind, as stated in the [LICENSE](LICENSE). The authors are not liable for misuse.

## Reporting misuse

If you believe Inspector Rabbit is being used to harm someone, open an issue or contact the maintainer
through the GitHub profile at https://github.com/paulmmoore3416. If you are in danger, contact your local
emergency services.
