# Installation on a Fedora test machine

Use a disposable VM with a console and a snapshot for the first installation. These steps assume systemd, a working user session, enforcement-capable nftables, SELinux, firewalld, auditd and ClamAV with current signatures. Verify that clamscan, freshclam, auditctl, nft, ss, getenforce and notify-send are available. Configure signature updates through the distribution. Run the offline checks in the README first.

Use a fresh installation. Inspect the target paths, unit names and nftables tables before copying. If an existing deployment owns any of them, stop here and plan a migration. Save the original audit policy and loaded rule listing privately. Record the files you install. Keep the administrative console available while testing networking.

## Install files

From the repository root, as the intended monitoring user:

```sh
sudo install -d -m 0755 /usr/local/lib/stink-sentry /usr/local/share/stink-sentry
sudo install -m 0644 sentry.py detection.py defense.py /usr/local/lib/stink-sentry/
sudo install -m 0755 audit-health.sh /usr/local/lib/stink-sentry/
sudo install -m 0644 systemd/system/*.service systemd/system/*.timer /etc/systemd/system/
sudo install -D -m 0644 systemd/system/stink-sentry-defense.service.d/witness.conf /etc/systemd/system/stink-sentry-defense.service.d/witness.conf
mkdir -p ~/.config/systemd/user
install -m 0644 systemd/user/* ~/.config/systemd/user/
sudo systemctl daemon-reload
systemctl --user daemon-reload
```

Review audit/stink-sentry.rules.in. Replace @USER_HOME@ with the monitored user's absolute home path. Verify every watched path exists. Install the reviewed file as /etc/audit/rules.d/80-stink-sentry.rules and use your distribution's audit policy loader during an approved maintenance window. Inspect the complete loaded policy with sudo auditctl -l. Check existing watches and site policy still apply. Immutable audit configuration can require a reboot.

Capture references only after reviewing the loaded policy and watched files. In Bash, from the monitoring account:

```bash
(
  set -euo pipefail
  umask 077
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  sudo /usr/bin/auditctl -l | LC_ALL=C sort > "$tmp/rules"
  test -s "$tmp/rules"
  sha256sum "$tmp/rules" | cut -d' ' -f1 > "$tmp/hash"
  python3 -B /usr/local/lib/stink-sentry/sentry.py reference > "$tmp/reference.json"
  less "$tmp/reference.json"
  read -rp 'Type approve to install reviewed references: ' answer
  test "$answer" = approve
  sudo install -m 0644 "$tmp/hash" /usr/local/share/stink-sentry/audit-rules.sha256
  sudo install -m 0644 "$tmp/reference.json" /usr/local/share/stink-sentry/reference.json
)
```

## Activate and check

Enable the user collector and timers with the following commands. The audit verifier checks the loaded policy separately.

```sh
systemctl --user enable --now stink-sentry.service stink-sentry-scan.timer stink-sentry-heartbeat.timer
sudo systemctl enable --now stink-sentry-audit-health.timer
systemctl --user list-timers 'stink-sentry*'
```

To opt in to outbound blocking, inspect the firewall first. Confirm neither inet stink_sentry nor inet stink_sentry_manual already exists. From the VM console run:

```sh
sudo systemctl start stink-sentry-defense.service
sudo systemctl start stink-sentry-defense-health.service
sudo nft list table inet stink_sentry
sudo systemctl enable --now stink-sentry-defense.timer stink-sentry-defense-health.timer
```

Check the dashboard's sensor view, both address families, expected connectivity and service journals. Verify a daily scan completes after its scheduled timer activation. If the collector reports missing audit visibility, review journal permissions before changing access. Treat unavailable sensors as gaps.

## Remove

Stop timers before deleting tables so recovery cannot recreate them.

```sh
systemctl --user disable --now stink-sentry.service stink-sentry-heartbeat.timer stink-sentry-scan.timer
systemctl --user stop stink-sentry-heartbeat.service stink-sentry-scan.service
sudo systemctl disable --now stink-sentry-defense.timer stink-sentry-defense-health.timer stink-sentry-audit-health.timer
sudo systemctl stop stink-sentry-defense.service stink-sentry-defense-health.service stink-sentry-fetch.service stink-sentry-witness.service stink-sentry-audit-health.service
```

Inspect each SENTRY table with sudo nft list table inet NAME. For each confirmed project-owned table, run sudo nft delete table inet NAME, substituting stink_sentry or stink_sentry_manual. Verify connectivity and the rest of the ruleset. Remove only the files installed in the first step, including the witness drop-in. Remove the added audit rules file, reload the site's own policy and compare loaded rules with the pre-install listing. Reload both systemd managers. Preserve the private reference files, user state, caches and /var/lib/stink-sentry-defense until their owner has reviewed retention. Avoid broad cleanup of shared audit, firewall or systemd directories.
