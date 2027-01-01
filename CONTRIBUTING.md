# Contributing

Thanks for helping improve Inspector Rabbit. Bug reports, fixes, new modules and documentation are all
welcome.

## Licence of contributions

Inspector Rabbit is released under the [MIT License](LICENSE). By submitting a contribution, you agree that it
is licensed under the same terms ("inbound = outbound").

Every commit must be signed off under the [Developer Certificate of Origin](https://developercertificate.org/),
which certifies that you wrote the change or otherwise have the right to submit it:

```bash
git commit -s -m "fix: describe the change"
```

This adds a `Signed-off-by: Your Name <email>` line. A GitHub no-reply address is fine.

Don't submit code copied from projects whose licences aren't MIT-compatible, or data you don't have the
right to share.

## Ground rules for modules

New modules must fit the [Acceptable Use Policy](ACCEPTABLE_USE.md):

- Query only public information or services the user has access to.
- No features designed for covert tracking of people, bypassing authentication, exploiting systems or
  evading the law.
- Add any new online service to `src/modules/sources.py` and [DATA_SOURCES.md](DATA_SOURCES.md), with its
  terms link and commercial-use status, and check `sources.allowed()` before calling it.
- Route HTTP through `requests` as usual; the `net` module applies the proxy, Tor and kill-switch settings.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest tests/test_offline.py -q
```

Keep tests offline: mock network calls, and use made-up addresses, MACs and names, never real ones.

## Reporting security issues

See [SECURITY.md](SECURITY.md); please don't file them as public issues.
