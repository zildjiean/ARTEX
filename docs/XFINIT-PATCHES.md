# XFINIT patch set on top of upstream main

The fork `zildjiean/ARTEX` is the home of our version (owner decision, 2026-12-11).
Its default branch is `xfinit/patched`: upstream `BaaRai/ARTEX` main plus the
patches below.

- Upstream updates: merge upstream main into `xfinit/patched` (no rebase, so the
  deployed history and its tags stay valid) and keep our patches. Drop a patch
  only when upstream has merged it or an equivalent.
- Upstream PRs: the open PRs listed below stay as they are. No new upstream PRs
  are opened; new fixes (H, I and later ones) live on fork branches and on
  `xfinit/patched` only. Exception: patch O also went upstream (BaaRai/ARTEX#1661),
  owner decision 2026-12-17.
- Deploys: every deploy to the deployment host is tagged `xfinit-<sha>` on the fork,
  for the deployed commit. The images carry the same tag.

| # | Patch | Upstream PR | Status |
|---|-------|-------------|--------|
| A | fix(sandbox): open the recording proxy as a proxy hop for WebFetch and http tools | BaaRai/ARTEX#1241 | merged upstream (5689f163); drop it here at the next upstream merge |
| B | fix(sandbox): record worker traffic through the egress proxy while capture is on | BaaRai/ARTEX#1269 | merged upstream (1182df1b); drop it here at the next upstream merge |
| C | fix(sandbox): remove a finished task's worker, proxy and network | BaaRai/ARTEX#1270 | closed, superseded upstream by BaaRai/ARTEX#1337 (d3456d2d); take upstream's version at the next upstream merge |
| D | fix(agent,server): handle a provider refusal in goal decomposition (clear error, one try on another profile, `llm_usage.status = refusal`) | BaaRai/ARTEX#1272, without the fallback | kept by the owner's decision of 2026-12-27: the automatic try on another LLM profile stays. Upstream has no fallback (#1272 removed it), so a later merge of upstream must not drop it: keep `goalRefusalFallback` and `taskLLMRuntime.fixed` (`server/goals.go`, `server/task_llm.go`), `Pool.Next` and `WithAttemptSink` (`llmpool/pool.go`), `ErrGoalDecompositionRefusedAfterTools` and `server/goals_refusal_test.go`. `llmpolicy/refusal.go` and `displayStopReason` are the same as in #1272 |
| E | Seed the target the task text names, not a reference URL, and prefer an exact task allow rule | BaaRai/ARTEX#1273 | open, updated after maintainer review; independent. Its repairs are in Y |
| F | fix(sandbox): report an unresolvable in-scope host apart from a scope refusal (`resolve_failed`, 502, SOCKS 0x04) | BaaRai/ARTEX#1274 | merged upstream (eb2b52b0); drop it here at the next upstream merge. Conflicts with B resolved here (Check logs the decision, every proxy error path uses `egressErrorStatus`) |
| G | feat(agent,server): show the planner the hosts the sandbox egress proxy refused | BaaRai/ARTEX#1275 | merged upstream (ce1bd3e5); drop it here at the next upstream merge |
| H | fix(intercept): skip Origin/Referer header URLs and close unresolvable Turbo target requests; Turbo decides every request of a call after it closes one | fork `zildjiean:fix/target-gate-false-positives` | fork only (no upstream PR, by decision) |
| I | fix(web): mark scope rows a task allow rule already covers in the approval banner | fork `zildjiean:fix/scope-banner-allow-rule` | fork only (no upstream PR, by decision) |
| J | fix(server): close a value-sweep guard pause nobody answers within one planner heartbeat, so the planner re-plans instead of idling | `xfinit/patched` only | fork only (no upstream PR, by decision) |
| L | fix(server,web): close an unanswered ask_operator question as blocked after one planner heartbeat; a late reply reopens the intent | `xfinit/patched` only | fork only (no upstream PR, by decision) |
| M | feat(agent): code-owned assessment rules in the worker system prompt (evidence, POE, CVE/EOL, depth); role-proof binding rule in the finding guidance while binding is on | `xfinit/patched` only | fork only (no upstream PR, by decision) |
| N | fix(db,web): an operator approval of an ip scope row promotes that row (a /32 or /128 is kind ip, and rows with the same net are approved too); the banner hides rows an approved own ip/cidr or domain row already covers | fork `zildjiean:fix/scope-approve-marks-row` | fork only; upstream fixed the ip/cidr part on its own (BaaRai/ARTEX#1185, a566ce82, 63a281f5, a7464a3a), so take upstream's version at the next upstream merge and keep only the domain-row part |
| O | fix(server): the startup permission walk skips sockets, FIFOs and device nodes (left unopened and unchanged) instead of failing the panel start on a stale unix socket | BaaRai/ARTEX#1661 | merged upstream (5104e78b); drop it here at the next upstream merge. Fork PR zildjiean/ARTEX#2 (squash b710bd7) |
| P | fix(db,intercept): domain block rules match an internationalized name label by label when IDNA refuses one of its labels; allow rules, grants and exemptions do not widen | fork `zildjiean:fix/idn-block-rules` | fork only. Upstream main has the same whole-name fallback (checked at 299b7894), so keep this patch at the next upstream merge |
| Q | deps: golang.org/x/net v0.64.0 (GO-2026-7051), no other module moves. Needs P: v0.64.0 refuses more names | fork `zildjiean:fix/idn-block-rules` | upstream main already has v0.64.0 (939bda53); drop it here at the next upstream merge |
| R | deps: Go 1.26.12 in go.mod and the Dockerfiles; the govulncheck CI job scans with the go.mod version instead of the latest stable Go | fork `zildjiean:chore/go-1.26.12` | upstream main already builds its images on 1.26.12 (b8af973e, same digest) but still has `go 1.26.11` in go.mod and scans with stable; keep the go.mod and CI parts at the next upstream merge |
| S | feat(skills): web-exploitation, cve-research-fingerprint and pentest-web-methodology, rewritten from JoasASantos/artex-arsenal-kit at 413aab2 (MIT); the worker image copies `skills/` to `/app/skills` | fork `zildjiean:feat/arsenal-web-skills` | fork only. Keep the three skill directories and `server/arsenal_skills_test.go` at the next upstream merge. The `Dockerfile.worker` lines are upstream's own (#977): take upstream's version, with its skills bind mount (#1787) |
| T | fix(sandbox,server,web): the runner removes orphaned task networks (at start, every 15 min, and once before a second try when Docker's address pools are full); a pause for full pools says why and what to do | fork `zildjiean:fix/orphan-task-networks` | fork only. The network adoption in `Recover` is upstream's own (21f40896, BaaRai/ARTEX#1981): take upstream's version at the next upstream merge and keep the sweep call before it, `sandbox/docker_network_sweep.go`, the retry in `ensureNetwork` and the pause reason |
| U | fix(agent): background compaction uses the profile's larger output cap, prepares replacements before it retires a digest, works in bounded blocks and stops when its time budget ends | BaaRai/ARTEX#1415, BaaRai/ARTEX#1454, BaaRai/ARTEX#1465, BaaRai/ARTEX#1656, and the `prepareBlocks` part of BaaRai/ARTEX#1619 | all from upstream main (48b02e87, 920492c3, 4556798f, ae2cf9bb, part of a3fe2e3b): drop them here at the next upstream merge and take upstream's `agent/compaction.go`, `agent/coldgraph.go` and `db/digest.go`. Fork only, keep them on top: `minor()` logs one line when the budget ends; a host lookup cut off by an ended context unwraps to that context error (`modelURLRefusalError`); finished summaries are kept in memory between major runs (`agent/compaction_kept.go`); `ARTEX_COMPACTION_CONCURRENCY` calls at once per task (1 to 8, default 2; upstream 8) and a 429 ends the run; one compactor per task across settings changes (`taskCompactors`); fixed cause codes in the log (`compactionFailureCode`); 4096 output tokens and one retry with 8192 when the profile has no cap. Tests: `agent/compaction_budget_test.go`, `agent/compaction_kept_test.go`, `server/task_compactor_test.go`, `server/llm_url_guard_deadline_test.go` |
| V | fix(server): the server contacts and resolves nothing at task start, in any mode; the agents make the first contact under the gate of the task. `ARTEX_START_FINGERPRINT=on` brings back the start fingerprint for a text without any sign of a restriction. A text without such a sign gives its root asset as before; a text with one only from an exact allow rule or an explicit label ("Target:", "Scope:", "เป้าหมาย:"), and never a host the text excludes in words the server knows | fork `zildjiean:fix/excluded-host-contact` | fork only. `server/start_target.go` holds the rule, `server/target_fingerprint.go` stays upstream's own; at an upstream merge keep the few lines in `launchTask`, `taskText` (a blank line between description and goal), the slice bound in `parseTarget` (E, BaaRai/ARTEX#1273) the sentence about the first request in the planner prompt, and `server/prompt_refresh.go` with its call. Whenever the default planner prompt changes, add the sum of the old text there |
| W | perf(server,web): the task list carries a 300 character excerpt of a goal (`goal_truncated`), the server searches the full goals (`GET /api/tasks/search`), an unchanged list is a 304, JSON answers of the API are gzipped, and the Tasks page never has more than two list requests open | fork `zildjiean:perf/fast-tasks-page` | fork only. The new code is in `server/task_list.go`, `server/compress.go` and `web/src/lib/task-list.ts`; at an upstream merge keep the few lines in `listTasks`, `handlerFor` and the route table, `GoalTruncated` in `server/dto.go`, `tasks` in `web/src/lib/api.ts`, and the poll effect, `search` and `GoalCell` in the Tasks page |
| X | perf(server,web): the side menu asks for the number of waiting approvals only (`GET /api/intercept/pending/count`), and the polled approval lists are a 304 while nothing changed | fork `zildjiean:perf/approval-count` | fork only, needs W. At an upstream merge keep `CountPendingIntercepts`, `interceptPendingCount` and its route, `writeJSONIfChanged` in the three list handlers of `server/intercept.go`, `web/src/lib/polled-get.ts` and `startPolling` in `web/src/lib/polling.ts` with its uses (menu, approvals, Tasks page, dashboard, task detail) |
| Y | fix(server,web): repairs made in the reviews of upstream PRs: an exclusion in the task text holds for every candidate of the first target, also one from an allow rule; the server log has no task text and no target; a task's goal is read and written under its lock, and `goal_hash` in the task list refreshes the search and hover text after a retarget | parts of BaaRai/ARTEX#1273 and BaaRai/ARTEX#2270 | fork `zildjiean:fix/upstream-repairs`. At an upstream merge keep `server/target_exclusion.go`, `rootText` and `labelledTarget` in `server/start_target.go`, `goalSnapshot`/`setGoal` in `server/manager.go` with their uses, `llmpool.LogReason` and `runLogReason`, and `server/target_log_test.go`, `server/run_log_test.go` and `llmpool/log_reason_test.go`, which fail when a log line brings the text back |
| Z | fix(web,server): the Tasks page acts only on tasks that the present search, filters and company show; old rows, bulk actions and open confirmations wait for the new answer, a failed search is repeated with every reload of the list, and the search folds case the same way in the page and on the server | first part as in BaaRai/ARTEX#2270 | fork `zildjiean:fix/tasks-act-on-current-rows`, needs W and Y. At an upstream merge that has #2270, take upstream's `task-list.ts` and `foldGoal`; keep the dropping of hidden tasks from the selection, `useConfirmLock` and `listCompany` in the Tasks page, and `archivesRequest` with `answered` in `_state/task-archives-panel.reducer.ts` |
| AA | fix(server,agent,web): what QA of Y and Z left: a host that the task text excludes is not the root in more wordings, also when an allow rule names it; no log line has task text, a target or a host name; the Tasks page answers a search it can answer alone without drawing the rows twice, shows why a list did not load, and gives up a goal search after 60 s | the log lines and the missing step name are in upstream main too | fork `zildjiean:fix/qa-leftovers`, needs W, Y and Z. At an upstream merge keep `goalMark`, `namesTarget` and `reManyNames` in `server/start_target.go`, `localTaskSearch` in `web/src/lib/task-list.ts`, and `agent/log_privacy_test.go`, which with the log tests in `traffic`, `enrich`, `sandbox` and `server` fails when a log line names a host again |
| AB | fix(traffic,server): backport of three published advisories: the index of captured traffic is readable by the server only (GHSA-7c4v-2522-f6rj), the workspace file API refuses a file that is swapped or hard-linked (GHSA-hcmg-76vw-8c4v), and the staging directory of host deletions is closed to that API, with its journals checked before use (GHSA-8539-g4w3-pxwv) | BaaRai/ARTEX#1327 without its sandbox deny rules; the workspace and chat upload parts of BaaRai/ARTEX#2429 (directories are pinned); the denied workspace directories of 21accc3d and BaaRai/ARTEX#1481 | all from upstream main: **drop at the upstream merge** and take upstream's version of every file. Fork only, may go with it: a root server takes over an index entry that another user owns, narrows an existing `_delete_staging` and follows only a staging journal that is its own private file (`traffic/index_permissions_unix.go`); the egress log, the browser port file and custom tool scripts are opened in pinned directories (`server/task_egress.go`, `server/sharedbrowser.go`, `server/customtool.go`); files in a run directory are opened without waiting and checked again after the open (`openNoBlock`, `server/workspace_open.go`, `server/workspace_opened_linux.go`, `agent/filetools.go`). Keep the tests `server/opened_file_test.go`, `server/workspace_opened_linux_test.go`, `agent/filetools_pipe_unix_test.go`, `traffic/private_store_test.go`, `server/pinned_dirs_test.go`, `server/workspace_final_race_test.go` and `server/datadir_private_root_linux_test.go` (the last one expects the takeover) |
| AC | fix(server): what QA of AB left: a file with several hard links in a run directory no longer stops the start; the workspace page follows a file that is replaced while it is opened and gives the true reason when it refuses one; a name that ends in ` (deleted)` is a name like any other; two root tests no longer depend on the clock tick | the first part is BaaRai/ARTEX#1634 (593ea261), merged upstream | fork `zildjiean:fix/pr20-followup`, needs O and AB. At the upstream merge take upstream's `server/execpriv_unix.go` and `server/execpriv_cache_unix.go`. The rest is fork only and goes or stays with the fork part of AB; the old time in `permissionFixture` (`server/execpriv_cache_root_linux_test.go`) is needed upstream too |
| AD | feat(traffic,server,web): aging of captured traffic. 7 days after the last task of a host is done its exchanges are compressed and leave the word index; after 30 days those without a bound finding are deleted, unless a finding on the host has no bound traffic there and nobody confirmed the deletion, or unfinished or recent work names the host (`server/traffic_aging_names.go`), or no task named it. Free text only adds such holds; an unfinished task holds everything until a person gives it a scope, which `agingPlaced` reads only from rows that prove a person (`task_scope.source`, `task_asset_links.source`, and `company_scope_operator` for the rules of a company: `approved_by_operator` proves nothing there, migration 0025 and the edit dialog before this patch set it for rows of agents). A new source value of a scope row or asset link, a new writer of `task_scope` or `company_scope`, and a new call that approves scope must be decided in `server/traffic_aging_sources_test.go`, tests fail until then. In doubt traffic stays. Off by default; it can be switched on only after a dry run. Raise `agingRules` with every change after which more or other traffic may be deleted: old dry runs then stop counting | none (decision: fork only) | fork `zildjiean:zildjiean/captured-traffic-retention`, `zildjiean:zildjiean/retention-before-switch-on`. Own files: `traffic/aging*.go`, `server/traffic_aging*.go`, `db/traffic_aging.go`, `web/.../traffic-aging-*.tsx`, `aging-note.tsx`. A run lists what it could delete (`traffic_aging_listed`), a run at least `agingWait` later deletes it. No migration: four tables at the end of `db/schema.sql`, one column and three tables in the SQLite file, which older builds and upstream ignore. A new place in PostgreSQL that names hosts must be added to `agingNameQuery` and to `agingMark` when people write it, or `agingWorkMark` when running tasks do: a change of the first stops the next batch, one of the second counts with the next plan. A table that both write is split by its writer (`origin`, `source`, `decided_by`): a row that a task writes by itself in `agingMark` keeps every run from deleting. The assets of `POST /api/assets` look like those of agents, so its calls are counted (`AssetsEntered`). A goal of an agent that a person edits gets the origin `human`. A chat that a trigger started counts as a decision like one of a person. The reader of texts may never find less than its first version, which `server/traffic_aging_spellings_test.go` keeps for comparison. **At an upstream merge:** (1) every statement that reads `exchange_bodies` must read `BodiesSQL` instead (19 places in 11 files at upstream 86a0b018); `TestEveryBodyReaderUnpacks` lists those that do not. (2) Every search in `ex_fts` must go through `ftsCond` and run inside `Traffic.steady`, every delete of exchanges through `deleteAged`. (3) Upstream has a sweep of its own (`traffic_retention_days`, `server/traffic_retention.go`): it deletes by age alone and knows nothing of these rules, so it must stay at 0. (4) A second reader of `ex_fts` in one process is fine, a second writer needs `wmu`. **Before going back to an image without this patch:** stop the panel and run `artex -data <dir> -traffic-unpack` with the present image; it prints the disk space it needs first and changes nothing when that is missing. In the middle of an index replacement it completes the new word index first, which can take hours, see "Patch AD" below the table. Without it the old image starts and works, but shows a notice instead of the content of compressed requests. **On an older image, archive no task and bind no request before `-traffic-unpack` was run:** it would store the notice as content, and the archive deletes the rows. While the replaced index is being dropped, `PRAGMA integrity_check` reports the tables `ex_fts_aged*` as damaged; nothing reads them |

Base at last update: upstream `f2723d4` (2026-12-11).

Deploy tags on the fork: `xfinit-8132bca`, `xfinit-8529bc5`, `xfinit-052f32f`,
`xfinit-96c12a4`, `xfinit-752135d`, `xfinit-a80949a`, `xfinit-fe35e7c`, `xfinit-7fb89b9`, `xfinit-b710bd7`, `xfinit-20bc2b7`, `xfinit-df8ca72`, `xfinit-6e752d6`, `xfinit-c2318b3` (the earlier `debeacd` build has no tag; that commit no longer exists).

Deployed on the deployment host: `c2318b3` (patches A-Z) on 2026-12-27 22:19 (UTC+7), image
`artex:xfinit-c2318b3`. Only the panel was recreated, about 7 seconds: Y and Z touch no runner, worker or
proxy code, so these stay on `:xfinit-20bc2b7` and kept running. No migration, no `.env` change. Running
intents were cut off in their model turn and went back to the queue by themselves after about 90 seconds.
This image is no normal full build: galaxy.ansible.com was down, so `/app/artex` (with the web pages in it)
from the unchanged build stage and the labels were put on top of `artex:xfinit-6e752d6`. Make the next one a
normal full build. Rollback image `artex:xfinit-6e752d6`; the DB can stay. Backup with `rollback.sh`
(`--check` passed, `--go` never run): `~/artex-backups/pre-yz-20261227`.

Previous deploy: `6e752d6` (patches A-X) on 2026-12-25 19:07 (UTC+7), image
`artex:xfinit-6e752d6`, built from `c9677b9`, which has the same tree, so the panel shows version
`xfinit-df8ca72-12-gc9677b90`. Only the panel was recreated, about 5 seconds: W and X touch no runner,
worker or proxy code, so these stay on `:xfinit-20bc2b7` and kept running. No migration, no `.env` change.
Rollback image `artex:xfinit-df8ca72`; the DB can stay. Backup with `rollback.sh`:
`~/artex-backups/pre-wx-20261225`.

Before that: `df8ca72` (patches A-V) on 2026-12-24 21:33 (UTC+7), image
`artex:xfinit-df8ca72`. Only the panel was recreated, about 4 seconds: V touches no runner, worker
or proxy code, so these stay on `:xfinit-20bc2b7` and kept running. No migration, no `.env` change.
The first start replaced the unchanged planner prompt (version 1 to 2); the second start did not.
Rollback image `artex:xfinit-20bc2b7`; the DB can stay. Backup with `rollback.sh`:
`~/artex-backups/pre-v-20261224`.

Earlier deploy: `20bc2b7` (patches A-U) on 2026-12-23 17:49 (UTC+7), images
`*:xfinit-20bc2b7` for panel, runner, worker and egress proxy. Panel and runner were recreated once
(`docker compose up -d --no-build --force-recreate artex artex-runner`), about 10 seconds. No
migration. `.env` gained `ARTEX_COMPACTION_CONCURRENCY=2`, which needs the `docker-compose.yml` of
this commit. The three skills of patch S were turned on for `worker` and `pentest` afterwards.
Paused tasks: the new runner removes every egress proxy at start. A paused task with a worker
keeps its worker (on the old worker image) and network; one that has only a proxy also loses its
network (patch T), and its next command creates network, proxy and worker again. Workspaces are
host folders and stay. Rollback: panel `artex:xfinit-b710bd7`, runner `artex-runner:xfinit-052f32f`,
worker and egress proxy `:pre-stu-20261223-1639`; the DB can stay. Backup with `rollback.sh`:
`~/artex-backups/pre-stu-20261223-1639`.

Before that: `b710bd7` (patches A-O) on 2026-12-17 22:16 (UTC+7),
image `artex:xfinit-b710bd7`. Only the panel was recreated (`docker compose up -d --no-build
--no-deps --force-recreate artex`): O touches no runner, worker or proxy code, so the runner
(still `artex-runner:xfinit-052f32f`) and all task workers and egress proxies kept running.
Rollback image `artex:xfinit-7fb89b9`. Backup: `~/artex-backups/pre-o-20261217-2212`.
`find data -type s` found no socket before the deploy, so one synthetic stale socket
(`data/tasks/66/i15550/o-patch-test.sock`, root, no listener) was placed directly in a run
directory to force a re-walk. The panel started first time with it present (`run-directory
permissions: reused=5143 migrated=17`, no restart, no error), the socket kept its mode, and it
was removed afterwards. The `find data -type s` check before a restart is no longer needed.

Earlier deploy: `7fb89b9` (patches A-N) on 2026-12-17 20:28 (UTC+7),
image `artex:xfinit-7fb89b9`. Only the panel was recreated (`docker compose up -d --no-build
--no-deps --force-recreate artex`): N touches no runner, worker or proxy code, so the runner
(still the `artex-runner:xfinit-052f32f` image) and all task workers and egress proxies kept
running. Rollback image `artex:xfinit-fe35e7c`. Backup: `~/artex-backups/pre-n-20261217-2010`.
The first start failed in a loop: `prepare exec privilege failed ... share the run directories
with the executor group: out: tls: fwd_4.sock: no such device or address`. Task 66 had left 12
stale Unix socket files in `data/tasks/66/i15550/out/tls/` (2026-12-12, no listener), and the
startup permission walk (`shareWithExecGroup` in `server/execpriv_unix.go`, the same code in
fe35e7c and upstream main) opens every entry, which fails with ENXIO on a socket. The sockets
were deleted (list in the backup folder, `task66-stale-sockets.txt`) and the panel started.
Until that walk skips sockets and FIFOs, any panel restart fails the same way when a task
leaves a socket in its run directory: check `find data -type s` before a restart.
Patch O fixes this (deployed in b710bd7).

Earlier deploy: `fe35e7c` (patches A-M) on 2026-12-11 14:45 (UTC+7),
image `artex:xfinit-fe35e7c` (only the panel was recreated; the runner was left as it was);
rollback image `artex:xfinit-a80949a`. Backup: `~/artex-backups/pre-m-20261211-1443`.
In the same deploy the worker prompt in `agent_prompts` was restored to the current built-in
body (new version 3; the older built-in copy, row 11, is kept in history and in the table
`agent_prompts_backup_pre_m`).

Deploy notes:
- Deploy with `docker compose up -d --no-build --force-recreate artex artex-runner`:
  without `--force-recreate` compose keeps the old runner container after a retag.
  On start the new runner removes an egress proxy whose worker is gone; resuming the
  task recreates both on the new images.
- Build with the host-network override: `docker compose -f docker-compose.yml -f ~/artex-backups/hostnet-build.yml build ...`
  Set `ARTEX_VERSION=$(git describe --tags --always)` and `ARTEX_REVISION=$(git rev-parse HEAD)`
  for the build, or the panel reports version `dev`. Builds run in `~/tools/ARTEX-build`, a git
  worktree of `~/tools/ARTEX`, so the live checkout only moves at deploy time.
- Patch B needs the compose changes it carries (panel on `egress-net`,
  `ARTEX_CAPTURE_UPSTREAM` on the runner); keep `docker-compose.yml` from this branch.
- Capture only records sandbox traffic while traffic capture is switched on in the console.
- Patch C: the first panel start with it removes the workers and task networks of
  tasks that had already finished (workspaces stay on disk).
- Patch D: no schema change, no migration, no new setting. When the provider refuses the goal
  decomposition (stop reason `refusal` or `content_filter`, or an error with a refusal code such as HTTP 400
  `content_policy_violation`), the request is tried once on one other profile, with the streaming mode and
  output cap of that profile. A profile that got the refused request already is never asked again, also not
  when the other one has no quota left: the task then ends with the error of the other one.
  The other profile is the next ready one of the task; without a list in the task, the next healthy one of the
  global failover pool; for a bound role, what the role uses without its binding. A role bound to a profile
  stays on it unless the LLM pool and its bound-profile fallback are both on. This is stricter than before: a
  bound Goal Decomposer without these settings no longer fails over.
  No second try after the first one called a tool: its constraints and scope are already in
  force and the operator may be editing them, so removing them is not safe, and a new run would add them again.
  If the goals were already recorded, they are used. Otherwise the error says that the provider refused and
  where another LLM profile can be chosen: for the Goal Decomposer on the Agent page when it is bound to a
  profile (a profile of the task has no effect then), else for the task. Logs, errors and the activity name a
  stop reason only from the documented list (else `other`) and carry no text of the provider for a refusal.
  Failover for other errors and other roles is unchanged.
- Patch E: a new task seeds from its first enabled exact allow rule (domain, IP
  or URL), else from the earliest URL, IP or domain in its description and goal. The form
  does not matter: a domain before an IP wins ("Scan example.com from 10.0.0.5"), an IP
  before a domain wins too. A candidate is passed over only for what stands right next to it:
  a page or path (`/login.php`), a mail address, a name served from the URL after it
  ("login.do at https://…"), or an exclusion ("do not use", "exclude"). A bare "at" or "on"
  after a host name keeps that host unless the URL is on it; "is at" and "staging on" move to
  the URL. A negated exclusion ("do not exclude", "without excluding", `ไม่ต้องยกเว้น`)
  excludes nothing. If all are passed over, the earliest is used. A URL on the chosen name replaces it only after "start at".
  Thai needs no target word (`เป้าหมาย`), as order decides; the exclusions (`ห้าม`, `อย่า`,
  `ไม่ต้อง`, `ยกเว้น`, `ไม่รวม`), `ที่`/`บน` before a URL and `เริ่มที่`/`เริ่มจาก` are recognised.
  Names in .md, .py and .sh are hosts only under a registry label (`www.example.com.py`) and
  only when nothing else is named; .zip names are always files.
  The upstream PR differs from this branch, also from its review: the global and task
  intercept rules decide first, so a denied target is never seeded; a permitted target in the
  text goes before an exact allow rule; its text parser puts a URL first; the start-up
  fingerprint uses the seeded URL.
- Patch AC: no schema change, no migration, no new setting, no compose or `.env` change; only the panel image changes.
  A regular file with several hard links in `tasks/` or `sessions/` keeps its owner and mode, because a change would also reach
  its other names. The rest of the run directory is shared as before, and the log says `permission migration incomplete for`
  with the run directory. `find <run directory> -type f -links +1` lists the files. That directory is walked again at every
  start until the links are gone. Keep `fs.protected_hardlinks=1` on the host (the default of the usual distributions).
- Patch AD, before traffic retention is switched on:
  - **Time.** For a traffic file of about 60 GB the first pass takes about 6 hours of work in quiet nights, so two
    nights with the window of four hours. With traffic being recorded all the time it takes about 18 hours, up to five
    nights: compressing 1 h, the new word index 4.5 h (quiet, 37 to 42 requests a second) to 16 h (beside 10 new requests
    a second, 5 to 15), removing the old one 0.7 h. This is extrapolated from a file of 4.9 GB. The page measures the
    speed of the server during the first run. Begin on a night without a pentest.
  - **Disk.** Up to 19 GB more while both word indexes exist, and 5 GB that always stay free. A run that lacks this
    only compresses. The job writes several hundred GB in all.
  - **Rules of companies.** A company places an unfinished task only by a domain or network that a person entered
    since this was recorded (table `company_scope_operator`). None of the older rules counts, whoever wrote it: append
    those that matter again (the message counts the confirmed ones too), or give the task a scope of its own. The edit dialog changes only the rows that were
    changed in it, and leaves approval for egress as it was too: to approve a rule of an agent, append it.
  - **Runs that give up.** When people or evidence change something again and again (5 plans in a row for one
    deletion, or 100 in one run), the run ends as "stopped early", what is listed stays listed, and it is tried again
    after 15 minutes.
  - **Dry run.** One made before this version no longer counts (`agingRules` 7).
  - **Way back in the middle of an index replacement.** The older image knows only the new word index, so
    `-traffic-unpack` completes it first: hours for a large file, shown while it works. It can be interrupted and goes on
    from there. It checks the disk before it writes and stops when less than 1 GB is free. Have the space of the dry run
    ("Needed meanwhile") and 6 GB more. The older image also starts without it; then the word search misses
    older traffic, compressed requests show a notice, and the warning in row AD about archives and bindings applies.
- Patch AB: no schema change, no migration, no new setting, no compose or `.env` change; only the panel image
  changes. At each start, before any agent runs, the panel sets `traffic/_index` to 0700, its SQLite files to
  0600 and an existing `traffic/_delete_staging` to 0700, and as root makes itself their owner. That is a
  fixed handful of entries, not a walk, so it does not grow with the store. Contents and inodes stay. Nothing
  under `tasks/` is touched: running workers keep their workspace. An older image runs on the changed folder:
  its server is root too and opens the index as before (it does not widen the modes again).
  The panel does not start when `_index`, `_delete_staging` or an index file is a symlink, when an index file
  has a second hard link (a backup made with `cp -l`, for example), or when a staging journal that
  the server wrote itself is damaged. A journal that is not the panel's own private file (its owner, 0600, in 0700
  directories) decides nothing: it stays where it is and the log says `ignored a staging journal`. So a folder
  restored under another owner keeps its unfinished deletions for a check by hand. Check before a deploy, as root; the
  first three print nothing on a normal folder:
  - `find data/traffic -maxdepth 1 -type l`: a symlinked `_index` or `_delete_staging`, which stops the start. The next two
    commands do not look behind such a link.
  - `find data/traffic/_index -type l -o -type f -links +1`: a symlink or a second hard link in the index, which stops the start.
  - `find data/traffic/_delete_staging -mindepth 1 -maxdepth 1`: an unfinished deletion, which the next start settles,
    ignores or refuses as above.
  - `find data/tasks data/sessions -type f -links +1`: files with several hard links in run directories, for example from a
    local `git clone`. **An image without patch AC does not start with such a file** in a new or changed run directory, also
    after a way back; run it again right before the stop, because agents go on writing. With patch AC they are left as they are.
  Seen by users in the workspace page: `transcripts`, `noa`, `archives`, `egress-audit`, `exec-scripts`,
  `.exec-permissions-v1` and the store's own directories under `traffic` are no longer listed or opened, and
  a file with more than one hard link (a local `git clone`, some package caches) can be deleted there but not
  read, downloaded or overwritten; agents still use such files as before, except as the image of an operator question. Not taken over from #1327: the operator deny
  rules in the sandbox egress proxy (9534bda7), which none of the three advisories needs.
- Patch AA: no schema change, no migration, no new setting. Like Y it decides only about the root asset of a new
  task. New: "Test A and B are out of scope" and "Web: A, B and C are out of scope" (also "Sites:", "URLs:", "ระบบ:",
  "The test sites") exclude every name; "Website: A, B and C are out of scope" still keeps A. "Target: A and B - out of scope" and "Target: A and B excluded: a reason" are read as both, so A gets no root; with
  the note in brackets, or with "is", it is about B only and A keeps it. A list of names
  without bullets below "Out of scope:" goes on behind an empty line, until a line names a target, a new heading or the
  goal of the task; so "Out of scope:", names, an empty line and a bare name in one field give that name no root. "not
  in scope:", "excluding:", "do not test:", "ห้ามทดสอบ:", "ห้ามแตะ:" and the like follow the same rule as "out of scope:":
  behind a host that "Test" or "Target:" names, and with a list of hosts behind them, they are about that list, else
  about the host in front. The price: "Test X - do not test: the payment pages" gives X no root; with a full stop or a
  new line before "do not test" it keeps it. Logs: a line about traffic, enrichment, findings or the
  scope of a task has the task, intent, fact or asset id, the rule ids and the cause, but no host any more; which host
  it was is in the task. A host that is passed through after a failed interception is in no other place: only the
  cause is logged. The first lines of the shared browser are logged without addresses and without page output.
  Database and file errors are logged with their own text, as before. Tasks page: the lock of Z is unchanged.
  The dropped scope entries are logged by the runner: with only the panel recreated, the old runner still names them.
- Patch Z: no schema change, no migration, no new setting, no new request. While a search runs (250 ms after
  the last key plus the answer time, only when a listed goal is cut) the page says "Searching…", and the
  checkboxes, the bulk actions and the pause, resume, pin, archive and delete buttons of the rows are off; view and
  rename stay. After a failed search the rows that match in the other fields can be used one by one, but not
  selected, until a search succeeds. A task that the search or a filter hides leaves the selection and does not come
  back when the search is cleared; the selection still spans pages. The Archived tab does the same for its search,
  state filter and page, and ignores an answer to an earlier one. An open confirmation is locked while its list is
  not current, and stays locked when its tasks are no longer the ones it was opened with.
- Patch Y: no schema change, no migration, no new setting. It decides only about the root asset of a new
  task; tasks that exist, running or paused, keep theirs. Excluded are hosts, wildcards and everything below an
  excluded domain, IP addresses, networks and ranges, URLs, a single page and hosts without a dot. An allow rule
  that the text excludes is passed over and the next exact one is tried. On purpose stricter than upstream: an
  excluded port excludes the whole host; "do not brute force X" and "do not exclude X" also cost X the root;
  "all other *.example.com" covers a named `a.example.com` too; an exact allow rule goes before a target in the text.
  Lists of excluded hosts follow BaaRai/ARTEX#1273 (e0236315), with Thai: "is", a bracket or a dash excludes only
  the name before it, unless "and"/"or" joins more; "are" also goes back over commas, on the same line and never to
  a name with a verb such as "Test" in front; a heading such as "Out of scope:" covers the lines below it. One
  difference: a bare name on the line right below an inline exclusion still counts as excluded, as before.
  "shop.example.com, a.example.org and b.example.org are out of scope" reads as a list of three, so it gives no root.
  A colon behind the exclusion gives a reason, "docs.example.org (out of scope: vendor)", and that host stays
  excluded. The words are about the next hosts only when these follow at once and the line names the host in front
  as the target: "Test shop.example.com (out of scope: docs.example.org)". Without "Test" or "Target:" there is no root.
  "Only this host, not the whole 10.0.0.0/24" keeps a named 10.0.0.5. Behind a host, `ไม่อยู่ในขอบเขต` and, at
  the end of a line or a part, `ให้ข้าม` exclude it too. Not recognised, so an allow rule or a label for such a host still makes it the root:
  behind a host `ไม่รวม` and `ยกเว้น` (they mostly exclude what follows), "must be excluded", ", which is out of
  scope" and "is strictly out of scope"; ranges such as "10.0.0.1 to 10.0.0.20" and "10.0.0.*", netmasks and IPv6
  ranges; `docs[.]example[.]org`; lists joined by ";" or "as well as". "Out of scope: X" is recognised.
  A description that ends with a rule and names no target behind it, such as "No DoS", "Do not delete data" or
  `ห้ามลบข้อมูล`, still excludes the target at the start of the goal below, also with an allow rule for it: no root,
  as in 6e752d6. A description that names the target itself keeps the root with an allow rule.
  Without a root the task starts all the same and the agents read the full text. Log lines about a target
  now carry only the task ID and a fixed reason; the details are in the task itself. Errors of a provider can
  repeat the prompt, so `[goals]`, `[planner]`, `[deadline]`, `[worker]`, `[task-llm]` and `[llmpool]` log only
  the HTTP status and the kind, such as "status 401 Unauthorized" (`llmpool.LogReason`, `runLogReason`); the full
  error is in the activity of the task, and the last one of a profile on the LLM page. A run that fails before its
  model call leaves nothing in the task, so the log names the step and the kind: "transcript unreadable: error type
  *json.SyntaxError", "planning state unreadable: database error 57P01" (`agent.StepError`). `goal_hash` differs after
  each panel start, so open Tasks pages load the list once more then.
- Patch F: the egress audit log gains the decision `resolve_failed`; an in-scope host
  without a public address answers 502 `TARGET_RESOLVE_FAILED` instead of 403.
- Patch G: the planner round input carries a "Sandbox egress denials" block
  (approved_now / no_dns_address / not_approved).
- Patch H: Turbo closes a target request whose name does not resolve as denied by
  the system; a CORS test's Origin header no longer opens a target request.
  A call naming several hosts no longer leaves its later requests open once Turbo
  closes one (deployed with 96c12a4).
- Patch I: UI only; rows an enabled task allow rule covers show "covered by allow rule".
- Patch J: an intent paused by the value-sweep guard (gate_constant) and not answered
  within the planner heartbeat (default 10 min) becomes `exhausted` with a "closed as
  exhausted" activity, and the planner is woken. Other operator handoffs (a worker's
  own ask_operator, poll and failure loops) still wait for a human; patch L covers
  ask_operator.
- Patch L: a worker's ask_operator question with no reply within the planner heartbeat
  closes the intent as `blocked` with `blocked_reason` = `operator_question_unanswered: <question>`;
  the planner may not register a wait on it and sees the question in recent intents. The
  question and a "closed as blocked" note stay in the intent chat, and the worker chat box
  stays open for it: a reply reopens the intent (blocked -> paused -> running) with the answer.
  Poll-loop and failure-loop handoffs still wait for a human.
- Patch N: Approve in the "Scope approval needed" banner on an agent's ip row (kind ip,
  net `x.x.x.x/32`) no longer adds a separate approved cidr row next to
  it: the server stores a single-host prefix as kind ip, so the approval hits the
  existing row, and it also approves any other ip/cidr row of the task with the same net. The
  banner drops unapproved ip/cidr rows inside an approved own ip/cidr row and domain rows equal to
  or under an approved own root_domain/subdomain row (egress already admits them). Egress unchanged.
  QA round 1 fixes: every task_scope write stores one canonical net and kind (`canonicalScopeNet`
  in `upsertTaskScopeResult`, as upstream d62df866: /32 and /128 are kind ip, host bits dropped,
  `::ffff:a.b.c.d` stored as IPv4), so the manual assets page no longer adds a cidr /32 twin;
  revoking an ip/cidr row also deletes the task's other ip/cidr rows with the same net, so egress
  closes even for legacy twins; promoting twins is logged (`[scope] operator approval also approved
  rows for the same net`). The banner parses nets as upstream 63a281f5/a7464a3a (IPv6 as networks,
  malformed nets hide nothing) and a wider grant hides rows only when `enforceableGrant` accepts it
  (not overlapping private, loopback, documentation, NAT64 or mapped ranges); an exact same net always hides.
  At the next upstream merge, resolve conflicts in `db/task_scope.go` and `web/src/lib/scope-approval.ts`
  in favour of upstream (it has the same ip/cidr fix) and re-apply only the domain-row check.
- Patch O: `shareWithExecGroup` (`server/execpriv_unix.go`) opens and shares only regular files
  and directories. Sockets, FIFOs and device nodes are skipped by their `ReadDir` type (`Lstat`
  for a walk root), never opened and left unchanged, so a stale socket such as task 66's
  `out/tls/fwd_4.sock` no longer fails `prepare exec privilege` (ENXIO) and the panel starts.
  Symlinks keep their handling (group on the link only). An entry that vanishes or turns into a
  socket or FIFO during the walk is logged (`[exec] permission walk: skipped ...`) and the walk
  is left unrecorded in the permission cache, so the next start walks it again. Regular files,
  directories and the hard-link refusal are unchanged. Once O is deployed, the
  `find data -type s` check before a restart is no longer needed.
- Patch T: `artex-task-<id>` networks without any container (stopped ones count as attached) are
  removed when they carry our managed-by and task labels, the name matches the task label, and no
  lifecycle operation of the task runs; the sweep holds the task lock from the container check to the
  removal and removes by network ID. The task's next command creates the network again. Upstream main
  (checked at 1a42d611) covers this only in part: since 21f40896 `Recover` adopts networks left
  without a container, and the panel's reaper then deletes them for finished tasks at panel start and for
  paused ones after 30 min idle. It does not react to full pools, and it needs the
  panel. Of that commit only the adoption is taken over here (it makes Delete work for a task that
  has only a network left); the panel reaper with its generations and `scheduler_state` markers comes
  with the next upstream merge. When the pools stay full, the pause reason is a system activity and
  the `pause_reason` of `GET /api/tasks/{id}`, shown above the tabs of the task page. There is no
  warning for few ranges left: Docker does not report the free ranges, its built-in pools depend on
  the engine version, and it also skips ranges the host routes elsewhere, which the runner cannot see.
- Patch X: no schema change, no migration, no new setting. The number is the length of the list the menu
  loaded before: all pending approvals, the same for every user. The approval pages and the dashboard ask as
  often as before and show the same rows; the server still reads them each time, only an unchanged answer is
  not sent again. How approvals are decided is unchanged. A round of `startPolling` does not wait for an open
  request, because intercept rules decide by themselves after 60 s by default: one lost answer costs one round
  (5 s), not the 60 s limit of a request. At most two requests are open, the oldest and the newest; the oldest
  keeps its time, so a connection slower than a round still gets its data, and an answer drops all older ones.
  The polls use `cache: "no-store"`: with the HTTP cache the browser lets a request wait for an open one to the
  same URL. Known limit: over HTTP/1.1 (no `tailscale serve` or other HTTP/2 proxy in front) a browser opens 6
  connections to the panel for all tabs together. If they die silently, the oldest requests of several visible
  tabs or of a page with many polls can hold all 6 until their 60 s end, and new approvals show only then.
- Patch W: no schema change, no migration, no new setting. `GET /api/tasks` cuts a goal after 300
  characters, ends it in "…" and sets `goal_truncated: true`; scripts that need whole goals ask for
  `GET /api/tasks?goal=full` or the task detail. The MCP tool `artex_list_tasks` says so in its
  description. The chat tool `list_tasks` and the chat bridge do not use this answer and are unchanged.
  The goal cell loads the full text when the pointer rests on it, for the tooltip and for copying.
  The search looks in the same fields as before; the goal part comes from the server 250 ms after
  the last key. Go and the browser lower a few letters differently (the capital dotted I, the Greek
  final sigma), so both fold them the same way since patch Z. Only `application/json` of 1 KiB
  and more is compressed, never streams, downloads, ranges or `/api/auth/`. BREACH needs a foreign page
  that sends authenticated requests; the session comes only from the `Authorization` header, never
  from a cookie. If that ever changes, look at `server/compress.go` again.
- Patch V: no schema change and no migration. Lost: the automatic `target_fingerprint` fact with its extra
  probes (`/login`, `/signup`, `/app`, `/docs`). The planner prompt now has the first worker record status,
  redirect, Server header, JSON or HTML, title and other host names from its own first request. An existing
  database gets it at the first start: a stored planner prompt that the system wrote and that is exactly an
  earlier default is replaced by a new version, the old one stays in the history. A prompt saved in the web UI
  is never touched, also not an old default brought back there; the log then says so at each start. Check at
  deploy: the log line `[prompts] planner prompt: replaced the unchanged earlier default with the current one
  (version N)` once, and no such line at the next start; the planner prompt in the agent editor contains "what
  its first request shows" and no longer `target_fingerprint`. With `planner prompt was edited and is kept`
  instead, add the sentence by hand or restore the default. An older image keeps using the new prompt. The
  worker and pentest prompts also contain the word fingerprint, but mean the technology of a site: unchanged.
  Also lost: the root of a text with a restriction but without a label ("test https://shop.example.com, no
  DoS"); the task then starts without a root asset. "Without login", "without credentials" and "no rate limit"
  right behind the only host of a text cost no root; other harmless uses of such words do ("in scope", "do not
  forget"). Known limits: an excluded host can still become the root when the text has no word the server
  knows as a restriction, or when a label names it and only a later sentence takes it back ("Target: X.
  Cancelled."). The server does not contact it; what an agent may contact is up to the task text, the gate and
  the block rules.
- Patch U: no schema change and no migration. A digest keeps its payload fields and signature.
  Old digests stay valid; one with more than 32 members is split at the next major run (one
  extra compression per new block). An older image can run on the new digests: it regroups
  them into its larger blocks again, with its old faults. The nodes themselves are never changed.
  The output cap of a summary is the profile's own cap when that is above 1500, 1500 for a
  smaller one, and 4096 when the profile sets none (then one retry with 8192 if truncated).
  At most `ARTEX_COMPACTION_CONCURRENCY` calls run at once per task (1 to 8, default 2, set in
  `.env`; a wrong value falls back to 2 with a log line at start). A 429 ends the run for that
  round. The blocks that replace one old digest commit together; if they do not fit into the 5
  minutes, that digest stays in force, the finished summaries are kept in memory (at most 4 MiB
  per task) and the next major run goes on with the rest. A panel restart starts them over.
  The log lines "batch aborted" and "compress failed" carry `err` = `rate_limited`,
  `truncated`, `deadline_exceeded` or `compression_failed` (anything else), never the provider's
  text; `reason=run_budget` is the 5 minute budget, `reason=block_error` a failed block.
- Patch M: workers never see the task goal text, so the general assessment rules are a
  code tail of the worker system prompt (after the untrusted-content block, in the static
  cached part); a DB-edited worker body cannot drop them, and operation constraints keep
  priority. Task-specific rules (target, RoE, rates, deny rules, OOB) stay in the task
  template. The role-proof rule is in the finding guidance and only while traffic binding
  is on, because binding off strips traffic_refs and bind_finding_traffic.
