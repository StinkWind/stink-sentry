![STINK.SENTRY cyberpunk security watchdog artwork](assets/stink-sentry.webp)

# STINK.SENTRY

**v3.1.1 · Released 5 December 2026**

A terminal watchdog for Fedora Linux. Watch local security events, review partial malware scans and see whether the kernel is enforcing fresh outbound network blocks.

[Installation and removal](INSTALL.md) · [Security limits and dependencies](SECURITY.md) · [Latest release](https://github.com/StinkWind/stink-sentry/releases/latest)

| Component | What it does |
| --- | --- |
| Collector | Samples sockets, processes and selected persistence paths every ten seconds. Tracks changes against an observed baseline. |
| Audit and heartbeat | Reads accessible audit journal events, checks loaded audit policy and warns when collector updates stop. |
| Daily scan | Runs ClamAV over Downloads and the user's local bin directory. Reports matches, errors and coverage limits separately. |
| Network defence | Rejects new outbound connections to fresh IPv4 and IPv6 Spamhaus DROP ranges. Two sandboxed downloaders must agree on membership. |
| Dashboard | Five views show observations, incidents and sensor health. Use 1–5 to switch, arrows to scroll and Q to close. |

## Optical acquisition startup

The v3.1.1 presentation update introduces a centred, character-by-character ASCII skull with a moving block cursor, staggered phosphor raster and amber-to-green ignition. The acquisition meter uses solid blocks, a dim track and a distinct leading edge. Its nominal animation duration is 3.67 seconds; the percentage describes the intro animation, not a security scan. The startup displays the installed version, release date and locally retrieved hostname. Press any key to skip, or launch with `ui --no-intro`.

Check the installed release with `python3 /usr/local/lib/stink-sentry/sentry.py --version`.

Security enforcement, collection and scan behavior are unchanged in this release.

## Try the offline checks

From an extracted copy, run as an ordinary user with Python 3.

```sh
python3 -B -m unittest discover -v
python3 -B sentry.py test
```

After installing and starting the collector, open the dashboard with `python3 /usr/local/lib/stink-sentry/sentry.py ui`. Closing it leaves the collector running.

The offline suite covers scan classification, audit cursors, heartbeat, feed validation, firewall structure and counter continuity. Fresh installation, removal, reboot and unattended timer activation remain unverified for this public package.
