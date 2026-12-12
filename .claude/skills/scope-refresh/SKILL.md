---
name: scope-refresh
description: Full refresh of the Dutch government bug bounty / CVD scope in this repo. It re-validates every domain in scope/rijksoverheid.txt and scope/rijksoverheid_invalid.txt, finds new government domains in the Register Internetdomeinen Overheid, enumerates subdomains with Subfinder, finds Dutch government IP ranges on bgp.he.net, then commits and pushes the updated data. Use it whenever the user asks to validate or re-check domains, find new Dutch gov domains, update or scan subdomains, find IP ranges or ASNs, "refresh the scope", "update the data", or "run the pipeline", even if they name only one of those steps.
---

# Scope refresh

This repo keeps an unofficial scope for the Dutch government's Coordinated
Vulnerability Disclosure (CVD) program. The engine scripts already do the real
work. This skill runs them in the right order on this machine, checks the
result, and pushes it. Don't reimplement the checks: the scripts hold the
ownership rules (what counts as government-owned), and the README documents them.

| Stage | Script | Writes |
|---|---|---|
| verify | `engine/revalidate_scope.py` (collect → 3-tier verify → reconcile) | `scope/*.txt`, `scope/verification_log.jsonl` |
| subdomains | `subfinder -all -active` + `engine/process_subdomains.py` | `storage/` |
| asn | `engine/resolve_asn.py --source all --apply` | `ip.txt` |

Run only the stages the user asked for. "Do everything" or "refresh the scope"
means all three, in the order above: verify first, so new domains get subdomain
scans, then subdomains, so the ASN sweep sees the new hosts.

## 1. Preflight: can this machine do it?

```bash
bash .claude/skills/scope-refresh/scripts/preflight.sh
```

Every stage needs open network access to hosts nobody can list in advance:
thousands of `.nl` sites, the register, Subfinder's passive sources and
bgp.he.net. If preflight reports **BLOCKED**, the run can't produce real data
here. Don't push placeholder or stale data as if it were refreshed. Instead:

- In a Claude Code cloud session, the network is the environment's setting.
  Read the `environment.network` documentation page and propose the change
  through the environment tools. The user approves it, and it needs
  unrestricted access, since the targets can't be allowlisted one by one.
- Or run it in CI: `.github/workflows/full_refresh.yml` runs the same three
  stages on GitHub Actions. It starts when that file is pushed to a `claude/**`
  branch, or by `workflow_dispatch` once the file is on the default branch. It
  then commits its results to that branch.

Tell the user which of these applies and stop until they choose one.

## 2. Setup

```bash
bash .claude/skills/scope-refresh/scripts/setup.sh
export PATH="$(go env GOPATH)/bin:$PATH"
[ -d /opt/pw-browsers ] && export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers
```

The setup script installs the Python requirements and Subfinder (through
`go install`). It also pins Python Playwright to the version of the
preinstalled Chromium, so no browser download is needed. If it warns that
Chromium won't launch, verification still works but drops Tier 1.5 (the
rendered-page check). More domains then end up in manual_review, so tell the
user.

Tier 2 (Claude vision on a screenshot) runs only when `ANTHROPIC_API_KEY` is
set. Without the key, uncertain domains end as manual_review. That is safe,
because manual_review never removes a domain that is already in scope. If the
user wants vision, ask for the key through the session's credential flow, not
in chat.

## 3. Baseline

```bash
python3 .claude/skills/scope-refresh/scripts/check_data.py --json > verification_results/refresh/before.json
```

Create the folder first (`mkdir -p verification_results/refresh`). The report
at the end compares against this baseline.

## 4. Run the stages

Every stage is long: verify and asn take up to several hours over about 4,800
domains, and subdomains takes 1 to 2 hours. Run each one in the background and
wait for it to finish; don't poll it with sleeps. All logs go to
`verification_results/refresh/`, which git ignores.

```bash
bash .claude/skills/scope-refresh/scripts/run_stage.sh verify
bash .claude/skills/scope-refresh/scripts/run_stage.sh subdomains
bash .claude/skills/scope-refresh/scripts/run_stage.sh asn
```

Useful variations:
- A quick trial first: `run_stage.sh verify --limit 50 --dry-run`.
- Only re-check the scope, without new register domains: `run_stage.sh verify --no-collect`.
- Subdomains for just the domains the verify stage newly confirmed:
  `git diff -U0 scope/rijksoverheid.txt | grep '^+[^+]' | cut -c2- > new.txt`,
  then `run_stage.sh subdomains new.txt`.
- Rate limits: `CONCURRENCY=10` for verify, `THREADS=10` for subdomains, and
  `--delay 2` for asn if bgp.he.net starts answering 429.

After each stage, look at its log before moving on. If a stage clearly failed
(for example the register fetch printed `FAILED`, Subfinder returned 0 results,
or every bgp.he.net lookup errored), stop and report it. Don't commit a
half-run as a refresh.

Commit each stage on its own once it succeeds. If the next stage dies, the
earlier work is then still saved:

```bash
git add scope/ && git commit -m "Scope refresh: re-verify domains, add new register domains"
git add storage/ && git commit -m "Scope refresh: subdomain scan"
git add ip.txt && git commit -m "Scope refresh: Dutch government IP ranges from bgp.he.net"
```

## 5. Check and push

```bash
python3 .claude/skills/scope-refresh/scripts/check_data.py
```

Compare it with `before.json`. After a run, the counts should show no domain in
both lists, no malformed entries and no bad `ip.txt` lines. Large swings, such
as hundreds of in-scope domains demoted, usually mean the run was blocked or
rate-limited rather than that ownership changed. Read
`verification_results/revalidation/changes.md` before pushing a run like that.

Push to the branch you are working on (`git push -u origin <branch>`), never
straight to `main` unless the user asks for it. The scheduled workflows also
commit to `main`, so a branch is where the user can review the refresh.

## 6. Report

Give the user a short summary taken from the logs and `changes.md`:

- **Domains:** how many promoted, demoted and added (valid and invalid), plus
  the new in-scope domains by name if there are 30 or fewer.
- **Subdomains:** `storage/subdomains.txt` count before and after.
- **IP ranges:** count before and after, the new CIDRs, and the description of
  each from bgp.he.net. Also list the near misses `resolve_asn.py` reported, so
  the user can decide whether a match pattern is missing.
- **Gaps:** any stage that was skipped, degraded (no vision, no Chromium) or
  rate-limited.
- The branch and commits that were pushed.
