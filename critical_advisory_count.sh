#!/usr/bin/env bash
# Counts GitHub Security Advisories with severity=critical published in the
# last hour. Prints a single integer to stdout.
#
# Usage: GITHUB_TOKEN=ghp_xxx ./critical_advisory_count.sh
# Unauth calls cap at 60/hr; set GITHUB_TOKEN for 5000/hr.
# Deps: curl, jq.
set -euo pipefail

SINCE=$(date -u -d '1 hour ago' +%Y-%m-%dT%H:%M:%SZ)

AUTH_HEADER=()
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  AUTH_HEADER=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi

count=$(curl -sS \
  -H "Accept: application/vnd.github+json" \
  -H "User-Agent: critical-advisory-count/1.0" \
  "${AUTH_HEADER[@]}" \
  "https://api.github.com/advisories?severity=critical&published=%3E${SINCE}&per_page=100" \
  | jq 'length')

echo "$count"
