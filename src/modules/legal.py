"""
Inspector Rabbit - Responsible-use notice shown on first run (GUI and CLI).
"""

NOTICE_VERSION = "1"

NOTICE_TITLE = "Responsible use"

NOTICE_TEXT = """Inspector Rabbit is for lawful security research, investigations and self-protection.

By continuing you agree that you will:
• Only scan networks and devices you own or have written permission to test.
• Only research people for a lawful purpose (for example your own exposure, fraud prevention,
  an authorised investigation or journalism) and follow the privacy and data-protection laws
  that apply to you, such as GDPR, UK GDPR, CCPA and state privacy laws.
• Never use it to stalk, harass, dox, discriminate against or intimidate anyone, or for
  employment, tenant, credit or insurance screening (in the US that is regulated by the FCRA).
• Respect each data source's terms of service. Turn on Settings → Legal → Commercial use
  for paid or client work.

You are responsible for how you use this software. It is provided "as is", without warranty,
under the MIT License. See ACCEPTABLE_USE.md and PRIVACY.md for details."""


def acknowledged(settings: dict) -> bool:
    return (settings or {}).get('responsible_use_ack') == NOTICE_VERSION


def record_ack() -> None:
    from .config import load_settings, save_settings
    s = load_settings()
    s['responsible_use_ack'] = NOTICE_VERSION
    save_settings(s)
