#!/bin/bash
set -euo pipefail
export LC_ALL=C
umask 022
state=unverified
actual=$(/usr/bin/auditctl -l 2>/dev/null | /usr/bin/sort | /usr/bin/sha256sum | /usr/bin/cut -d' ' -f1)
expected=$(/usr/bin/cat /usr/local/share/stink-sentry/audit-rules.sha256)
status=$(/usr/bin/auditctl -s 2>/dev/null || true)
if [[ "$actual" = "$expected" ]] && grep -Eq '^enabled [12]$' <<<"$status"; then
    if grep -Eq '^lost 0$' <<<"$status"; then state=verified; else state='audit records lost'; fi
else state='rules changed / unavailable'; fi
tmp=$(/usr/bin/mktemp /run/stink-sentry-audit/.health.XXXXXX)
trap 'rm -f "$tmp"' EXIT
printf '{"epoch":%s,"state":"%s"}\n' "$(/usr/bin/date +%s)" "$state" > "$tmp"
/usr/bin/chmod 644 "$tmp"
/usr/bin/mv -f "$tmp" /run/stink-sentry-audit/health.json
