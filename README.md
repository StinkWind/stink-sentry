![STINK.SENTRY Incoming Transmission v3.2.0-rc2 — cyber skull with alert scanner eyepiece](assets/stink-sentry.webp)

# STINK.SENTRY

**v3.2.0-rc2 · Release candidate · 13 December 2026**

INCOMING TRANSMISSION // Independent security alerts

A terminal watchdog for Fedora Linux. Watch local security events, review partial malware scans and see whether the kernel is enforcing fresh outbound network blocks.

[Installation and removal](INSTALL.md) · [Security limits and dependencies](SECURITY.md) · [Latest release](https://github.com/StinkWind/stink-sentry/releases/latest)

| Component | What it does |
| --- | --- |
| Collector | Samples sockets, processes and selected persistence paths every ten seconds. Tracks changes against an observed baseline. |
| Audit and heartbeat | Reads accessible audit journal events, checks loaded audit policy and warns when collector updates stop. |
| Daily scan | Runs ClamAV over Downloads and the user's local bin directory. Reports matches, errors and coverage limits separately. |
| Network defence | Rejects new outbound connections to fresh IPv4 and IPv6 Spamhaus DROP ranges. Two sandboxed downloaders must agree on membership. |
| Independent transmissions | Optional top-left Wayland alert panel with original electronic sounds, acknowledgement and a persistent priority queue. |
| Dashboard | Five views show observations, incidents and sensor health. Use 1–5 to switch, arrows to scroll and Q to close. |

## Optical acquisition startup

The v3.1.1 presentation update introduces a centred, character-by-character ASCII skull with a moving block cursor, staggered phosphor raster and amber-to-green ignition. The acquisition meter uses solid blocks, a dim track and a distinct leading edge. Its nominal animation duration is 3.67 seconds; the percentage describes the intro animation, not a security scan. The startup displays the installed version, release date and locally retrieved hostname. Press any key to skip, or launch with `ui --no-intro`.

Check the installed release with `python3 /usr/local/lib/stink-sentry/sentry.py --version`.

## Incoming Transmission

The optical acquisition startup remains intact. This prerelease adds an optional independent Quickshell panel, rather than relying exclusively on the desktop notification daemon. The collector and original heartbeat continue to operate without it.

| State | Sound and behaviour |
| --- | --- |
| INFO | Silent log |
| NOTICE | Gentle terminal beep; 5 seconds |
| WARNING | Double pulse; 12 seconds |
| CRITICAL | Harsh buzz and red border pulse; acknowledgement required |
| SIGNAL LOST | Interrupted alarm and red border pulse; acknowledgement required |
| RECOVERY | Ascending confirmation; 5 seconds |

One transmission appears at a time. Acknowledgement dismisses the alert, not the underlying condition. Active critical conditions repeat after 30 minutes and collector loss after 5 minutes. Raw listener churn remains observable but silent; audit and scan errors remain visible as warnings. The independent worker is monitored, with conventional desktop notifications as a degraded fallback.

Audio is opt-in: configure approved physical output identifiers locally, with Bluetooth priority and internal-speaker fallback. The GT27 shown in the AI-generated release artwork is an example, not a hardware requirement. No automatic default-output or virtual mixer routing. See INSTALL.md for setup and limitations.

With transmissions enabled, press T in console views 1–5 to test notice, recovery, warning, critical and signal lost respectively.

Additional changes include freshness-aware feed fetching, listener recurrence accounting, preserved critical notification urgency and metadata-aware hashing of optional HODL executables up to 256 MiB. The existing trusted reference is never automatically replaced.

## Try the offline checks

From an extracted copy, run as an ordinary user with Python 3.

```sh
python3 -B -m unittest discover -v
python3 -B sentry.py test
```

After installing and starting the collector, open the dashboard with `python3 /usr/local/lib/stink-sentry/sentry.py ui`. Closing it leaves the collector running.

The offline suite also covers alert priority, acknowledgement, delivery fallback, missing telemetry, explicitly approved audio routing and generated tone durations. The private predecessor was exercised on a Fedora KDE Wayland workstation. This portable release candidate has passed offline testing; fresh installation, migration, removal, reboot, physical audio fallback and cross-machine GUI acceptance remain unverified.
