# Installation on a Fedora test machine

Use a disposable VM with a console and a snapshot for the first installation. These steps assume systemd, a working user session, enforcement-capable nftables, SELinux, firewalld, auditd and ClamAV with current signatures. Verify that clamscan, freshclam, auditctl, nft, ss, getenforce and notify-send are available. Configure signature updates through the distribution. Run the offline checks in the README first.

Use a fresh installation. Inspect the target paths, unit names and nftables tables before copying. If an existing deployment owns any of them, stop here and plan a migration. Save the original audit policy and loaded rule listing privately. Record the files you install. Keep the administrative console available while testing networking.

## Install files

From the repository root, as the intended monitoring user:

```sh
sudo install -d -m 0755 /usr/local/lib/stink-sentry /usr/local/share/stink-sentry
sudo install -m 0644 sentry.py detection.py defense.py alerts.py /usr/local/lib/stink-sentry/
sudo install -m 0755 audit-health.sh /usr/local/lib/stink-sentry/
sudo install -m 0644 systemd/system/*.service systemd/system/*.timer /etc/systemd/system/
sudo install -D -m 0644 systemd/system/stink-sentry-defense.service.d/witness.conf /etc/systemd/system/stink-sentry-defense.service.d/witness.conf
mkdir -p ~/.config/systemd/user
install -m 0644 systemd/user/*.service systemd/user/*.timer ~/.config/systemd/user/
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
  sudo install -o root -g "$(id -gn)" -m 0640 "$tmp/reference.json" /usr/local/share/stink-sentry/reference.json
)
```

The reference contains local paths and metadata. Verify that the selected group is appropriate and the monitoring user can read it; do not publish it.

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

## Optional independent transmissions (KDE Wayland)

Requires Quickshell (the `qs` executable), Qt Quick/Wayland layer-shell support, `kscreen-doctor`, Konsole, PipeWire `pw-play`, and `pactl` with JSON output. Check your distribution's executable paths and inspect the service before enabling it. Other compositors are not verified. Start from a running graphical session.

Install the visual and sound assets:

```sh
sudo install -m 0644 transmission.qml /usr/local/lib/stink-sentry/
sudo install -d -m 0755 /usr/local/lib/stink-sentry/tones
sudo install -m 0644 tones/*.wav /usr/local/lib/stink-sentry/tones/
sudo restorecon -R /usr/local/lib/stink-sentry
```

List available outputs locally using `pactl -f json list sinks`. Do not share the raw listing. For an approved Bluetooth output use its `api.bluez5.address` property. For the internal speakers use the corresponding `device.name` property; its active port must be `analog-output-speaker`. Create `~/.config/stink-sentry/audio.conf` with the values from your own system, for example the following **placeholder** configuration:

```ini
SENTRY_BLUETOOTH_ADDRESS=
SENTRY_SPEAKER_DEVICE=
SENTRY_VOLUME=0.65
```

Leave an identifier empty to disable that route. Both empty means no audio output is authorized; visual alerts still work and playback failures are recorded. The default audio sink is never selected implicitly. Use restrictive local permissions for the configuration, e.g. mode 0600. An intentional mute is not bypassed. Do not commit this file.

Enable the optional panel and switch the collector to the independent transport:

```sh
mkdir -p ~/.config/systemd/user/stink-sentry.service.d
printf '[Service]\nEnvironment=SENTRY_TRANSMISSIONS=1\n' > ~/.config/systemd/user/stink-sentry.service.d/50-transmission.conf
systemctl --user daemon-reload
systemctl --user enable --now stink-sentry-alerts.service
systemctl --user restart stink-sentry.service
```

Keep the existing heartbeat timer enabled. Check both services and their journals, then test each of the five alert states from the console. Verify actual sound, acknowledgement and speaker fallback locally. The fallback desktop notification service can still be muted or unavailable. A fresh worker heartbeat does not prove physical display or audio delivery.

To return to standard desktop notifications, remove only the drop-in created above, reload the user service manager and restart the collector before disabling the panel.

## Upgrading an existing public installation

Use a disposable VM or a backed-up system with an administrative console. Do not repeat the fresh installation's baseline capture or change firewall/audit rules simply to upgrade. Compare the current service fragments and installed modules against the previous release; stop if unexpected customizations exist. Back up the root-owned runtime modules, units and their SELinux labels, plus user units and private state, to a protected location.

Run the offline checks first. Replace only the reviewed runtime files (including alerts.py) and any intentionally changed units with the new root-owned copies. Restore SELinux labels. The feed update code is used by the next scheduled refresh; do not flush the existing firewall tables. Restart the user collector and verify fresh snapshots, audit policy, and both kernel enforcement families if enabled. Install/enable the optional panel using the separate steps above. Keep the previous files until acceptance testing is complete.

For rollback, disable the new panel and remove its opt-in drop-in if present, restore the backed-up prior runtime and any changed units with their original permissions and labels, reload service managers and restart the collector. Preserve incident history and the existing reference. Recheck enforcement and connectivity. Do not restore an older snapshot over newer incident history. This migration procedure is documented but has not been tested on a separate public installation.

## Remove

Stop timers before deleting tables so recovery cannot recreate them.

```sh
systemctl --user disable --now stink-sentry-alerts.service # if installed/enabled
systemctl --user disable --now stink-sentry.service stink-sentry-heartbeat.timer stink-sentry-scan.timer
systemctl --user stop stink-sentry-heartbeat.service stink-sentry-scan.service
sudo systemctl disable --now stink-sentry-defense.timer stink-sentry-defense-health.timer stink-sentry-audit-health.timer
sudo systemctl stop stink-sentry-defense.service stink-sentry-defense-health.service stink-sentry-fetch.service stink-sentry-witness.service stink-sentry-audit-health.service
```

Inspect each SENTRY table with sudo nft list table inet NAME. For each confirmed project-owned table, run sudo nft delete table inet NAME, substituting stink_sentry or stink_sentry_manual. Verify connectivity and the rest of the ruleset. Remove only the files installed by this guide, including the witness drop-in and optional transmission files and collector drop-in if present. Remove the added audit rules file, reload the site's own policy and compare loaded rules with the pre-install listing. Reload both systemd managers. Preserve the private reference files, user state, caches and /var/lib/stink-sentry-defense until their owner has reviewed retention. Avoid broad cleanup of shared audit, firewall or systemd directories.
