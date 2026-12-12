#!/usr/bin/env bash
# Run one stage of the refresh. Logs go to verification_results/refresh/<stage>.log.
#
#   run_stage.sh verify       collect register domains + re-verify both scope files
#   run_stage.sh subdomains   Subfinder over scope/rijksoverheid.txt, merge into storage/
#   run_stage.sh asn          resolve roots + subdomains, bgp.he.net, update ip.txt
#
# Extra args are passed to the underlying script, e.g.
#   run_stage.sh verify --limit 50 --dry-run
#   run_stage.sh subdomains new_domains.txt     (a domain list instead of the whole scope)
set -euo pipefail
ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
cd "$ROOT"
OUT="verification_results/refresh"; mkdir -p "$OUT"
export PATH="$(go env GOPATH 2>/dev/null || echo "$HOME/go")/bin:$HOME/.local/bin:$PATH"
[ -d /opt/pw-browsers ] && export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-/opt/pw-browsers}"

stage="${1:?stage: verify | subdomains | asn}"; shift || true

case "$stage" in
  verify)
    python3 engine/revalidate_scope.py --source all --collect all --asn none \
      --concurrency "${CONCURRENCY:-20}" "$@" 2>&1 | tee "$OUT/verify.log"
    ;;

  subdomains)
    list="${1:-scope/rijksoverheid.txt}"
    echo "Subfinder over $(wc -l < "$list") domains from $list"
    before="$(wc -l < storage/subdomains.txt)"
    # -all: every passive source; -active: keep only names that resolve.
    subfinder -dL "$list" -all -active -oJ -silent -o "$OUT/subfinder_raw.jsonl" \
      -t "${THREADS:-20}" -timeout 30 -max-time 10 2>&1 | tail -n 5 | tee "$OUT/subdomains.log" \
      || echo "subfinder exited non-zero; merging what it found"
    touch "$OUT/subfinder_raw.jsonl"
    echo "raw results: $(wc -l < "$OUT/subfinder_raw.jsonl")" | tee -a "$OUT/subdomains.log"
    python3 engine/process_subdomains.py "$OUT/subfinder_raw.jsonl" /dev/null storage/rijksoverheid \
      | tail -n 5 | tee -a "$OUT/subdomains.log"
    echo "storage/subdomains.txt: $before -> $(wc -l < storage/subdomains.txt)" | tee -a "$OUT/subdomains.log"
    ;;

  asn)
    before="$(grep -cv '^\s*$' ip.txt)"
    python3 engine/resolve_asn.py --source all --apply "$@" 2>&1 | tee "$OUT/asn.log"
    echo "ip.txt: $before -> $(grep -cv '^\s*$' ip.txt) ranges" | tee -a "$OUT/asn.log"
    ;;

  *)
    echo "unknown stage: $stage" >&2; exit 2 ;;
esac
