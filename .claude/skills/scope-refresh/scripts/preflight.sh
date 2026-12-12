#!/usr/bin/env bash
# Can this machine reach what the refresh needs? Exit 0 only if every source is
# reachable. One request per host; this is a reachability check, not a scan.
set -u
ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
SAMPLE="$(head -1 "$ROOT/scope/rijksoverheid.txt")"

check() {  # name url
  code="$(curl -s -o /dev/null --max-time 15 -w '%{http_code}' "$2" 2>/dev/null)"
  if [ "$code" = "000" ]; then
    printf '  %-34s BLOCKED\n' "$1"; return 1
  fi
  printf '  %-34s OK (HTTP %s)\n' "$1" "$code"
}

fail=0
echo "Reachability:"
check "domain register (new domains)"  "https://organisaties.overheid.nl/domeinen" || fail=1
check "scope sites (validation)"        "https://$SAMPLE/"                        || fail=1
check "crt.sh (subdomain source)"       "https://crt.sh/"                         || fail=1
check "bgp.he.net (IP ranges)"          "https://bgp.he.net/"                     || fail=1
if getent hosts "$SAMPLE" >/dev/null 2>&1; then
  printf '  %-34s OK\n' "DNS resolution"
else
  printf '  %-34s FAILED\n' "DNS resolution"; fail=1
fi
[ -n "${ANTHROPIC_API_KEY:-}" ] && echo "  vision (Tier 2): ANTHROPIC_API_KEY set" \
                                || echo "  vision (Tier 2): no ANTHROPIC_API_KEY, Tier 1 + 1.5 only"
exit $fail
