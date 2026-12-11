# XFINIT patch set on top of upstream main

This branch (`xfinit/patched`) is upstream `BaaRai/ARTEX` main plus the patches
below. On every update: fetch upstream, rebase this branch onto the new main,
and drop a patch only when upstream has merged it (or an equivalent).

| # | Patch | Upstream PR | Status |
|---|-------|-------------|--------|
| A | fix(sandbox): open the recording proxy as a proxy hop for WebFetch and http tools | BaaRai/ARTEX#1241 | open |
| B | fix(sandbox): record worker traffic through the egress proxy while capture is on | BaaRai/ARTEX#1269 | open, depends on #1241 |
| C | fix(sandbox): remove a finished task's worker, proxy and network | BaaRai/ARTEX#1270 | open, independent |
| D | fix(agent,server): handle a provider refusal in goal decomposition (clear error, failover to the next profile, `llm_usage.status = refusal`) | BaaRai/ARTEX#1272 | open, independent |
| E | Seed the earliest target and prefer an exact task allow rule | BaaRai/ARTEX#1273 | open, independent |

Base at last update: upstream `f2723d4` (2026-12-11).

Deploy notes (ton-ai-pentest):
- Build with the host-network override: `docker compose -f docker-compose.yml -f ~/artex-backups/hostnet-build.yml build ...`
- Patch B needs the compose changes it carries (panel on `egress-net`,
  `ARTEX_CAPTURE_UPSTREAM` on the runner); keep `docker-compose.yml` from this branch.
- Capture only records sandbox traffic while traffic capture is switched on in the console.
- Patch C: the first panel start with it removes the workers and task networks of
  tasks that had already finished (workspaces stay on disk).
- Patch D: a refused goal decomposition fails over once to the role without its
  agent binding, or to the next ready profile of the task; with nothing to fail
  over to, the task fails with an error naming the stop reason.
- Patch E: a new task seeds from its first enabled exact allow rule (domain, IP
  or URL), else from the earliest target in its description and goal.
