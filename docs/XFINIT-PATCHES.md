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
| A | fix(sandbox): open the recording proxy as a proxy hop for WebFetch and http tools | BaaRai/ARTEX#1241 | gone since the merge of 86a0b018: upstream has it (5689f163) |
| B | fix(sandbox): record worker traffic through the egress proxy while capture is on | BaaRai/ARTEX#1269 | gone since the merge of 86a0b018: upstream has it (1182df1b) |
| C | fix(sandbox): remove a finished task's worker, proxy and network | BaaRai/ARTEX#1270 | gone since the merge of 86a0b018: upstream's BaaRai/ARTEX#1337 and its reaper (BaaRai/ARTEX#1981) do this |
| D | fix(agent,server): a provider refusal of the goal decomposition is a clear error with its stop reason (`llm_usage.status = refusal`) | BaaRai/ARTEX#1272 | **Rule of the owner, 2026-12-27: a provider refusal always stops with its reason and never goes to another LLM profile**, for every role and in every setting: chain, pool, bound profile and stall escalation. The one try on another profile is gone (`goalRefusalFallback`, `Pool.Next`, `WithAttemptSink`). At an upstream merge do NOT take the failover on a refusal of BaaRai/ARTEX#2513: keep the refusal check in `shouldFailover` and in the stream and complete paths of `llmpool/pool.go`, and in `server/task_llm.go` the one before `escalation.fallBack`. Tests: `llmpool/refusal_failover_test.go`, `server/goals_refusal_test.go`, `TestStallEscalationRefusalReachesNoOtherProfile` |
| E | Seed the target the task text names, not a reference URL, and prefer an exact task allow rule | BaaRai/ARTEX#1273 | open, updated after maintainer review; independent. Its repairs are in Y |
| F | fix(sandbox): report an unresolvable in-scope host apart from a scope refusal (`resolve_failed`, 502, SOCKS 0x04) | BaaRai/ARTEX#1274 | gone since the merge of 86a0b018: upstream has it (eb2b52b0); our tests stay |
| G | feat(agent,server): show the planner the hosts the sandbox egress proxy refused | BaaRai/ARTEX#1275 | gone since the merge of 86a0b018: upstream has it (ce1bd3e5); our tests stay |
| H | fix(intercept): skip Origin/Referer header URLs and close unresolvable Turbo target requests; Turbo decides every request of a call after it closes one | fork `zildjiean:fix/target-gate-false-positives` | only the Origin/Referer part is left (`headerValueURL` in `intercept/target_extract.go`); upstream has the Turbo part (BaaRai/ARTEX#2031) and closes only a name that does not exist, a DNS timeout leaves the request open |
| I | fix(web): mark scope rows a task allow rule already covers in the approval banner | fork `zildjiean:fix/scope-banner-allow-rule` | fork only (no upstream PR, by decision). Since the merge of v0.7.3 an `exact_domain` rule covers only an `exact_host` row of the same name (GHSA-rh6h-27q3-r5hw) |
| J | fix(server): close a value-sweep guard pause nobody answers within one planner heartbeat, so the planner re-plans instead of idling | `xfinit/patched` only | fork only (no upstream PR, by decision) |
| L | fix(server,web): close an unanswered ask_operator question as blocked after one planner heartbeat; a late reply reopens the intent | `xfinit/patched` only | fork only (no upstream PR, by decision) |
| M | feat(agent): code-owned assessment rules in the worker system prompt (evidence, POE, CVE/EOL, depth); role-proof binding rule in the finding guidance while binding is on | `xfinit/patched` only | fork only (no upstream PR, by decision) |
| N | fix(db,web): an operator approval of an ip scope row promotes that row (a /32 or /128 is kind ip, and rows with the same net are approved too); the banner hides rows an approved own ip/cidr or domain row already covers | fork `zildjiean:fix/scope-approve-marks-row` | only the domain-row part is left (`approvedDomainCovering` in `web/src/lib/scope-approval.ts`; an approved domain with a port covers that port only); upstream has the ip/cidr part (BaaRai/ARTEX#1185) and merges twins into one row |
| O | fix(server): the startup permission walk skips sockets, FIFOs and device nodes (left unopened and unchanged) instead of failing the panel start on a stale unix socket | BaaRai/ARTEX#1661 | gone since the merge of 86a0b018: upstream has it (5104e78b); our tests stay |
| P | fix(db,intercept): domain block rules match an internationalized name label by label when IDNA refuses one of its labels; allow rules, grants and exemptions do not widen | fork `zildjiean:fix/idn-block-rules` | gone since the merge of 86a0b018: upstream has its own (BaaRai/ARTEX#2427, BaaRai/ARTEX#2440); our tests stay except two corner cases: an empty `xn--` label is kept as written, and a non-ASCII label of 300 characters, which no DNS can hold, is no longer refused by an exact rule |
| Q | deps: golang.org/x/net v0.64.0 (GO-2026-7051), no other module moves. Needs P: v0.64.0 refuses more names | fork `zildjiean:fix/idn-block-rules` | gone since the merge of 86a0b018: upstream is on a newer x/net |
| R | deps: Go 1.26.12 in go.mod and the Dockerfiles; the govulncheck CI job scans with the go.mod version instead of the latest stable Go | fork `zildjiean:chore/go-1.26.12` | gone since the merge of 86a0b018: upstream has the Go version (BaaRai/ARTEX#2438). Only the empty `go-version-input` of the govulncheck job stays, so that the scan uses the version of go.mod |
| S | feat(skills): web-exploitation, cve-research-fingerprint and pentest-web-methodology, rewritten from JoasASantos/artex-arsenal-kit at 413aab2 (MIT); the worker image copies `skills/` to `/app/skills` | fork `zildjiean:feat/arsenal-web-skills` | fork only. Keep the three skill directories and `server/arsenal_skills_test.go` at the next upstream merge. The `Dockerfile.worker` lines are upstream's own (#977): take upstream's version, with its skills bind mount (#1787) |
| T | fix(sandbox,server,web): the runner removes orphaned task networks (at start, every 15 min, and once before a second try when Docker's address pools are full); a pause for full pools says why and what to do | fork `zildjiean:fix/orphan-task-networks` | only the pause reason is left (`addressPoolsPauseReason`, `ErrAddressPoolsExhausted`, `PauseReason`). Upstream adopts and removes unused networks itself (BaaRai/ARTEX#1981); our sweep every 15 minutes and the second try are gone |
| U | fix(agent): background compaction uses the profile's larger output cap, prepares replacements before it retires a digest, works in bounded blocks and stops when its time budget ends | BaaRai/ARTEX#1415, BaaRai/ARTEX#1454, BaaRai/ARTEX#1465, BaaRai/ARTEX#1656, and the `prepareBlocks` part of BaaRai/ARTEX#1619 | upstream has the base (BaaRai/ARTEX#1415, #1454, #1465, #1656, #1619). Ours on top, keep them: `ARTEX_COMPACTION_CONCURRENCY` (default 2, upstream 8), a 429 ends the run, kept summaries (`agent/compaction_kept.go`), one compactor per task (`taskCompactors`), cause codes in the log. Tests: `agent/compaction_budget_test.go`, `agent/compaction_kept_test.go`, `server/task_compactor_test.go`, `server/llm_url_guard_deadline_test.go` |
| V | fix(server): the server contacts and resolves nothing at task start, in any mode; the agents make the first contact under the gate of the task. `ARTEX_START_FINGERPRINT=on` brings back the start fingerprint for a text without any sign of a restriction. Which text gives a root asset is the rule of AL | fork `zildjiean:fix/excluded-host-contact` | fork only. `server/start_target.go` holds the rule, `server/target_fingerprint.go` stays upstream's own; at an upstream merge keep the few lines in `launchTask`, `taskText` (a blank line between description and goal), the slice bound in `parseTarget` (E, BaaRai/ARTEX#1273) the sentence about the first request in the planner prompt, and `server/prompt_refresh.go` with its call. Whenever the default planner prompt changes, add the sum of the old text there |
| W | perf(server,web): the task list carries a 300 character excerpt of a goal (`goal_truncated`), the server searches the full goals (`GET /api/tasks/search`), an unchanged list is a 304, JSON answers of the API are gzipped, and the Tasks page never has more than two list requests open | fork `zildjiean:perf/fast-tasks-page` | upstream has the excerpt and the search (BaaRai/ARTEX#2270), but `GET /api/tasks` gives whole goals unless asked for `goal=excerpt`; the page asks for it. Ours: the 304 of an unchanged list, gzip (`server/compress.go`) and at most two open list requests |
| X | perf(server,web): the side menu asks for the number of waiting approvals only (`GET /api/intercept/pending/count`), and the polled approval lists are a 304 while nothing changed | fork `zildjiean:perf/approval-count` | upstream has the count (BaaRai/ARTEX#2269). Ours: the 304 of the approval lists, `web/src/lib/polled-get.ts` and `startPolling` |
| Y | fix(server,web): repairs made in the reviews of upstream PRs: an exclusion in the task text holds for every candidate of the first target, also one from an allow rule; the server log has no task text and no target; a task's goal is read and written under its lock, and `goal_hash` in the task list refreshes the search and hover text after a retarget | parts of BaaRai/ARTEX#1273 and BaaRai/ARTEX#2270 | upstream has the goal lock (BaaRai/ARTEX#2270). Ours: `server/target_exclusion.go`, `readText` in `server/start_target.go` (rewritten by AL), and the private logs (`llmpool.LogReason`, `runLogReason`) with their tests |
| Z | fix(web,server): the Tasks page acts only on tasks that the present search, filters and company show; old rows, bulk actions and open confirmations wait for the new answer, a failed search is repeated with every reload of the list, and the search folds case the same way in the page and on the server | first part as in BaaRai/ARTEX#2270 | upstream has the search lock (BaaRai/ARTEX#2270). Ours: hidden tasks leave the selection, `useConfirmLock`, `listCompany`, `archivesRequest` |
| AA | fix(server,agent,web): what QA of Y and Z left: a host that the task text excludes is not the root in more wordings, also when an allow rule names it; no log line has task text, a target or a host name; the Tasks page answers a search it can answer alone without drawing the rows twice, shows why a list did not load, and gives up a goal search after 60 s | the log lines and the missing step name are in upstream main too | fork `zildjiean:fix/qa-leftovers`, needs W, Y and Z. At an upstream merge keep `goalMark` in `server/start_target.go`, `localTaskSearch` in `web/src/lib/task-list.ts`, and `agent/log_privacy_test.go`, which with the log tests in `traffic`, `enrich`, `sandbox` and `server` fails when a log line names a host again |
| AB | fix(traffic,server): backport of three published advisories: the index of captured traffic is readable by the server only (GHSA-7c4v-2522-f6rj), the workspace file API refuses a file that is swapped or hard-linked (GHSA-hcmg-76vw-8c4v), and the staging directory of host deletions is closed to that API, with its journals checked before use (GHSA-8539-g4w3-pxwv) | BaaRai/ARTEX#1327 without its sandbox deny rules; the workspace and chat upload parts of BaaRai/ARTEX#2429 (directories are pinned); the denied workspace directories of 21accc3d and BaaRai/ARTEX#1481 | upstream has the base (BaaRai/ARTEX#1327, #2429, #1481). Ours is stricter and stays on top: a root server takes over an index entry that another user owns, narrows an existing `_delete_staging` and follows only a staging journal that is its own private file (`traffic/index_permissions_unix.go`); the egress log, the browser port file and custom tool scripts are opened in pinned directories (`server/task_egress.go`, `server/sharedbrowser.go`, `server/customtool.go`); files in a run directory are opened without waiting and checked again after the open (`openNoBlock`, `server/workspace_open.go`, `server/workspace_opened_linux.go`, `agent/filetools.go`). Keep the tests `server/opened_file_test.go`, `server/workspace_opened_linux_test.go`, `agent/filetools_pipe_unix_test.go`, `traffic/private_store_test.go`, `server/pinned_dirs_test.go`, `server/workspace_final_race_test.go` and `server/datadir_private_root_linux_test.go` (the last one expects the takeover) |
| AC | fix(server): what QA of AB left: a file with several hard links in a run directory no longer stops the start; the workspace page follows a file that is replaced while it is opened and gives the true reason when it refuses one; a name that ends in ` (deleted)` is a name like any other; two root tests no longer depend on the clock tick | the first part is BaaRai/ARTEX#1634 (593ea261), merged upstream | fork `zildjiean:fix/pr20-followup`, needs O and AB. The first part is upstream's since the merge of 86a0b018 (`server/execpriv_unix.go`, `server/execpriv_cache_unix.go`). The rest is fork only and goes or stays with the fork part of AB; the old time in `permissionFixture` (`server/execpriv_cache_root_linux_test.go`) is needed upstream too. Added at that merge, from the QA of this patch: an entry that is replaced while the start walk shares it does not count as shared, so the next start walks the directory again (`server/execpriv_entry_linux.go`, `server/workspace_opened_linux.go`, test `TestPermissionMigrationEntryReplacedDuringWalkAsRoot`), and a file named ` (deleted)` that cannot be watched, because the machine has no inotify instance left, is left for the next start and does not stop this one (`TestPermissionMigrationWithoutInotifyAsRoot`); writing to a pipe or a socket, or below a file, answers 400 with the reason, not 500 (`TestWriteNamesReason`) |
| AD | feat(traffic,server,web): aging of captured traffic. 7 days after the last task of a host is done its exchanges are compressed and leave the word index; after 30 days those without a bound finding are deleted, unless a finding on the host has no bound traffic there and nobody confirmed the deletion, or unfinished or recent work names the host (`server/traffic_aging_names.go`), or no task named it. Free text only adds such holds; an unfinished task holds everything until a person gives it a scope, which `agingPlaced` reads only from rows that prove a person (`task_scope.source`, `task_asset_links.source`, and `company_scope_operator` for the rules of a company: `approved_by_operator` proves nothing there, migration 0025 and the edit dialog before this patch set it for rows of agents). A new source value of a scope row or asset link, a new writer of `task_scope` or `company_scope`, and a new call that approves scope must be decided in `server/traffic_aging_sources_test.go`, tests fail until then. Decided at the merge of 86a0b018: source `turbo` proves no person, and an address that came with the approval of a target request does not place the task (`db.MarkTargetApproval` marks its row). In doubt traffic stays. Off by default; it can be switched on only after a dry run. Raise `agingRules` with every change after which more or other traffic may be deleted: old dry runs then stop counting | none (decision: fork only) | fork `zildjiean:zildjiean/captured-traffic-retention`, `zildjiean:zildjiean/retention-before-switch-on`. Own files: `traffic/aging*.go`, `server/traffic_aging*.go`, `db/traffic_aging.go`, `web/.../traffic-aging-*.tsx`, `aging-note.tsx`. A run lists what it could delete (`traffic_aging_listed`), a run at least `agingWait` later deletes it. No migration: four tables at the end of `db/schema.sql`, one column and three tables in the SQLite file, which older builds and upstream ignore. A new place in PostgreSQL that names hosts must be added to `agingNameQuery` and to `agingMark` when people write it, or `agingWorkMark` when running tasks do: a change of the first stops the next batch, one of the second counts with the next plan. A table that both write is split by its writer (`origin`, `source`, `decided_by`): a row that a task writes by itself in `agingMark` keeps every run from deleting. The assets of `POST /api/assets` look like those of agents, so its calls are counted (`AssetsEntered`). A goal of an agent that a person edits gets the origin `human`. A chat that a trigger started counts as a decision like one of a person. A highest id alone is no mark, count the rows too: a lower id may be committed later. A batch is checked before it waits for the lock of the recorder (`wmu`). After a wait of more than 0.1 seconds, or when the whole check took more than 2 seconds, it gives the lock back and is checked again from the start, with the settings and what running tasks wrote. Never ask PostgreSQL with that lock held; only `NewestOfHost` (SQLite) is asked there. The reader of texts may never find less than its first version, which `server/traffic_aging_spellings_test.go` keeps for comparison. **At an upstream merge:** (1) every statement that reads `exchange_bodies` must read `BodiesSQL` instead (done for 86a0b018; the archive reads the stored rows through `storedBodiesSQL` and unpacks them itself, because it must go on behind a damaged row); `TestEveryBodyReaderUnpacks` lists those that do not. A query over many rows reads `lenientBodiesSQL`, leaves out what `isDamaged` and counts it in its report, so that one damaged row does not stop signals, surface, object flow, planner leads or the decoy check of a host (`TestDamagedRowDoesNotStopTheAnalysis`). The decoy check alone may not stay silent about it: when nothing speaks against an exchange but damaged rows of its host and task were left out, `SuspectedDecoys` fails, so no goal is proved and nothing is bound with it (`TestDamagedRowDoesNotHideADecoy`). Every deletion of ours drops the remembered signals and the causal state, as upstream's do. (2) Every search in `ex_fts` must go through `ftsCond` and run inside `Traffic.steady`, every delete of exchanges through `deleteAged`. (3) Upstream has a sweep of its own (`traffic_retention_days`, `server/traffic_retention.go`): it deletes by age alone and knows nothing of these rules, so it cannot be switched on here: `maxTrafficRetentionDays` is 0, the API refuses any other number, a stored one counts as off, and its card "Traffic retention" is not in the settings page (`TestTrafficRetentionCannotBeSwitchedOn`). Keep it so. (4) A second reader of `ex_fts` in one process is fine, a second writer needs `wmu`. **Before going back to an image without this patch:** stop the panel and run `artex -data <dir> -traffic-unpack` with the present image; it prints the disk space it needs first and changes nothing when that is missing. In the middle of an index replacement it completes the new word index first, which can take hours, see "Patch AD" below the table. Without it the old image starts and works, but shows a notice instead of the content of compressed requests. **On an older image, archive no task and bind no request before `-traffic-unpack` was run:** it would store the notice as content, and the archive deletes the rows. While the replaced index is being dropped, `PRAGMA integrity_check` reports the tables `ex_fts_aged*` as damaged; nothing reads them |
| AE | Turbo is off by default, also for chats | none | fork only. Upstream turns it on for every new task (BaaRai/ARTEX#2031) and, with migration 0040, for every old chat. `db/schema.sql` runs before the migrations and adds `conversations.turbo` with DEFAULT false, so the `ADD COLUMN IF NOT EXISTS` of 0040 changes nothing; a task keeps the value it has. Also `CreateConversation`, the forms and `spawn_task`, which never starts a task with Turbo. Tests: `TestOpenKeepsTurboOffForExistingChats`, `TestConversationTurboHTTPAndSpawn` |
| AF | No scope from the text of a goal | none | fork only. Upstream approves hosts of the goal text as if an operator had (BaaRai/ARTEX#1811); `seedInitialOperatorScope` is not called here. Test: `TestCreateTaskGivesNoScopeFromTheGoal` |
| AG | Limits for silent LLM calls are 40 minutes | none | fork only. Upstream ends a call after 5 minutes without an answer or without a new event; ours have taken up to 31. Per profile: "Request timeout"; for all: `ARTEX_LLM_RESPONSE_HEADER_TIMEOUT`, `ARTEX_LLM_STREAM_IDLE_TIMEOUT`. Test: `agent/llm_slow_call_test.go` |
| AH | Stored prompts of the built-in agents follow the default, edited ones stay | none | fork only, part of V before. At every start `refreshPrompts` (`server/prompt_refresh.go`) gives each agent whose prompt the system wrote the current default as a new version. A prompt saved in the UI is never replaced, and one log line lists those that differ from the default. The agent editor shows the default of the running version beside the saved prompt ("View default", `prompt_default` of `GET /api/agents/{key}`), and "Restore default" also works for reporter and retester. **At an upstream merge:** it replaces upstream's `reseedGoalsPrompt`, `reseedMainAgentPrompt`, `reseedAutoPrompt`, `reseedPlannerPrompt` and `reseedWorkerPrompt`, which overwrite edited prompts whenever upstream moves a flag; do not take these calls, or a new one like them, back in. Tests: `TestPromptRefresh`, `TestPromptDefaultInTheEditor` |
| AI | fix(server): a stored block rule for a single-label name (`localhost`, `*.test`) stays in force and no longer empties the egress scope of every task | BaaRai/ARTEX#2629 | gone since the merge of v0.7.3: upstream has it (e1e25c62, `db.StoredBlockDomain`). What QA added on top is AK |
| AJ | fix(agent,intercept): a block rule for loopback no longer stops WebFetch and `cve_lookup` at our own recording proxy | none | not upstream. With `ARTEX_SANDBOX=required` and capture on, both tools dial the proxy through the target gate, and there a block rule wins over the exemption of the proxy. `dialRecordingProxyHop` marks that one address (`intercept.WithRecordingProxyHop`). Targets on loopback stay blocked at the call, at a redirect and at the connection that the proxy opens. The http tool, enrich, the fingerprint and the wire tools were not hit. Test: `TestLoopbackBlockRuleLeavesTheRecordingProxy`. (AI is the patch of PR 31.) |
| AK | fix(server,web): what QA of AI left: switching on a stored block rule that cannot be enforced, or a stored allow rule that is not valid, is refused with a message that the task page shows too; the edit form can switch such a rule off; a stored allow rule that cannot be read opens nothing and no longer stops the rest of the scope; a name that ends in a hexadecimal number (`192.0.2.0x1`) is refused as the decimal form is, because the target gate reads it as an IP address; a running finding retest follows block rules that change; the note of a stored rule such as `*.com` can be edited; a task whose scope could not be read no longer says that an approval is missing | none | not upstream. `checkRuleSwitchOn` and `keepsStoredPattern` in `server/asset_intercept.go`, `isNumberLabel` in `db/asset_intercept_match.go`, `readStoredAllowRule` (the egress-guard export lists such a rule as skipped), `retestSandboxContext`, `emptyEgressScopeWarning`. A readable rule that is on already is not touched, also not an allow rule for a whole TLD. A stored block rule for a name that ends in a hexadecimal number closes the scope of its tasks while it is on: count these before a deploy. A `fuzzy_domain` rule for a number is still taken; the egress proxy enforces it, the target gate does not. Tests: `TestStoredBlockRuleSwitchAndEditPG`, `TestStoredAllowRuleSwitchAndScopePG`, `TestNameRuleRefusesWhatTheGateReadsAsAnAddress`, `TestRunningRetestFollowsBlockRules`, `TestEmptyEgressScopeWarning` |
| AL | fix(server): no reading of free text is complete, so the text of a task never decides what is tested, and never starts a task (AR). The text is read for what a person is shown: `shown` gives the target to fill in (the only host, or the only one behind a target label with no restriction near it), `found` the hosts to pick from with their marks, `textNotes` the lines that a person compares the target with. The word lists only decide about these marks and lines, so a missing word starts nothing by itself. A block rule in any form (host, wildcard, URL with or without the port or the last slash, IP, network) stops the root | same faults in BaaRai/ARTEX#1273, which stays as it is | fork `zildjiean:fix/start-target-exclusions`, one pull request with AR; they belong together: without AR an unclear task starts without a root. At an upstream merge keep `server/start_target*.go`, `server/target_exclusion.go` and `urlSpellings` in `server/goals.go`. Tests: `server/start_target*_test.go`, `server/target_exclusion_test.go` |
| AM | feat(findings): structured steps to reproduce a finding: an optional `steps` list in report_finding and update_finding_report, a card with "Edit steps" on the finding page, and archive and restore with the task | none, upstream main has no steps | fork only, `zildjiean:feat/finding-steps-merged`. At an upstream merge keep `db/migrations/finding_steps.sql`, `db/finding_steps.go`, `agent/finding_steps.go`, `server/finding_steps.go`, `finding-steps-panel.tsx` and `_state/finding-steps-editor.reducer.ts` with their tests, and these hooks: `steps` and `steps_status` in `addFinding` (`agent/tools.go`), `stripStepTrafficID` in `stripTrafficParameters`, the last sentence of rule 1 in `agent/worker.go`, `steps` in `toolUpdateFindingReport` and the seed call in `server/orchestration.go`, `findingTrafficWithSteps` in `server/finding_traffic.go`, the route line in `server/server.go`, the lines in `db/task_archives.go` and `db/task_archives_restore.go`, and in the finding page the card, `useFindingSteps` and the button in the head of Evidence / PoC (`action` of `FindingEvidenceView`) |
| AN | feat(tasks,browser): task option "Use browser", off by default; the shared browser goes only to tasks with it on, one at a time, and the task overview and the Browser page show who has it and who waits | none | fork only, `docs/TASK-BROWSER.md`. Migration `task_use_browser.sql`. Own files: `server/browserpool.go` (since AV), `web/src/components/task-browser.tsx`. Hooks to keep at a merge: the condition and `taskMCP` in `server/assembly.go`, `Unguarded` (no browser while capture is off and the sandbox is not required), `Check` of `BrowserProxyConfig` with `intercept.CheckURLRules` (URL rules for each request of a page), `TaskGate` in `sharedBrowserTool.Call`, `use_browser` in `restoreTaskStub`. Tests: `server/sharedbrowser_tasks_test.go` |
| AO | feat(findings): picture evidence. The server takes a picture of the page in the shared browser (tool `capture_evidence`) or a person adds one; the steps card shows it as "Not checked" | none | fork only, `docs/FINDING-PICTURES.md`. Migration `finding_pictures.sql`. Own files: `db/finding_pictures.go`, `evidence/pictures.go`, `evidence/disk_*.go`, `server/capture_evidence.go`, `server/finding_pictures.go`, `web/src/components/finding-pictures.tsx`. Hooks to keep at a merge: `CaptureTool` in `server/assembly.go` and `server/sharedbrowser.go`, `collectPictures` in `evidence/store.go`, `linkStepPicturesTx` in `db/finding_steps.go`, the archive table line and `restoreFindingPicturesTx`, `CopyPictures` and `InstallPictures` in `server/task_archives.go`. Tests: `db/finding_pictures_test.go`, `evidence/pictures_test.go`, `server/finding_pictures_test.go`, `server/capture_evidence_test.go` (with a real Chromium when `ARTEX_TEST_CHROMIUM` is its path) |
| AP | feat(findings): a person checks a picture in a window: hide boxes, frames and arrows, suggestions from fixed rules, a copy with the boxes in its pixels, originals deleted 90 days after the check | none | fork only, `docs/FINDING-PICTURES.md`. Needs AO. Migration `finding_pictures_check.sql`. Own files: `db/finding_picture_checks.go`, `evidence/picture_copy.go`, `evidence/picture_text.go`, `evidence/picture_values.go`, `server/finding_picture_check.go`, `server/finding_picture_page.go`, `web/src/components/finding-picture-window.tsx`, `web/src/components/finding-picture-parts.tsx`, `web/src/components/_state/picture-check.reducer.ts`. Hooks to keep at a merge: `Collect` in `evidence/store.go`, the archive table line and `restorePictureChecksTx`, and `ExpireArchived` before the restore in `server/task_archives.go`. **Nothing but the handler may call `ReviewPicture`** (`TestOnlyTheWindowChecksAPicture`). Tests: `evidence/picture_copy_test.go`, `evidence/picture_text_test.go`, `server/finding_picture_check_test.go`, `picture-check.reducer.test.mjs` |
| AQ | feat(findings): read-only views of steps and checked pictures for the Report Portal | none | fork only, `docs/FINDING-PICTURES.md`. Needs AM, AO and AP. The views have no migration: `db/report_views.go` creates them at each start and keeps their grants. The steps view also reads `finding_traffic_bindings` and `traffic_evidence_snapshots` of upstream. Migration `finding_pictures_archived.sql` for what stays of the pictures of an archived task (`noteArchivedPicturesTx` in `CompleteTaskArchive`, before the findings go, and the DELETE in `restoreTaskArchive`: keep both at a merge). Migrations `finding_pictures_hidden.sql` for the hidden words and `finding_pictures_unsure.sql` for `hidden_gap_known`; `db/finding_text_fold.go` says where a hidden value counts, `db/finding_hidden_values.go` has the list of the texts of a finding and the rule that a hidden word goes when it stands in none of them. A new text column of a finding must be put on the list or marked as not printed (`TestEachTextOfAFindingIsListed` fails after a merge that brings one). Hooks to keep at a merge: `pruneHiddenTx` in `PatchFinding` and `SetFindingReportVersionByNodeID`, `PruneHidden` in `Collect`, `dropReportViews` in `applyMigrations`, `schemaWithoutReportViews` and `refreshReportViews` in `openWithMigrations`. The columns are a contract with the portal: add, do not rename or remove. Tests: `db/report_views_test.go`, `db/archived_pictures_test.go`, `db/finding_hidden_values_test.go`, `evidence/picture_joined_test.go`, `server/finding_picture_joined_test.go` |
| AR | feat(tasks): a person sees the target of a task before it starts, and confirms it. The new-task form always shows "Target: <host>" with a field to change it and the lines of the text that may speak against it (`POST /api/tasks/target-preview`); "Create" is the confirmation. It sends the target with the mark of what was shown (`target_shown`); when the text, the rules or the scope changed since, the server refuses (`target_changed`) and the person sees it again. After that the text is not read for a target any more. A second confirmation (`confirm_target`, refused without it as `target_confirm` with the reasons and lines) is needed for a host that the text may exclude, for one outside the scope, for one that stands only in brackets or quotes beside other words, and, when the text names several hosts and refuses anything, for every host but the one that the form filled in from a label on its own line. The activity records the target, who chose it, the lines, and whether they were shown. A task without a clear target waits: nothing runs, no agent, no LLM call, no request, no chat; resume, bulk resume, a changed goal, an archive and a restart leave it waiting. The task page has a banner with the same field, lines and confirmation and "Start without a target" (`GET` and `POST /api/tasks/{id}/target`); the list names the waiting tasks above the table at every width. A block rule and the LLM gateway refuse a target for good. No reading of a text starts a task: without a target from a person or from the request a task waits, also when its text names one host only. The text is read for the suggestion, the marks and the lines. An agent cannot confirm a target: a task from `spawn_task` starts only on exactly the target (host, and port if one was named) that a person confirmed for the task of the agent. It waits for every other host, also one inside the scope; when its own text names or may name another host; when a person added any goal or constraint to the task of the agent later, or renamed it, whatever that says; when a block rule is about it; and always from a chat. A linked task waits, and the target of its source is offered. The form starts a task with the coverage profile `android_apk` without a web target. API and MCP: `target`, `start_without_target`; `awaiting_target`, `waiting_reason` and `target_choice` (the suggestion) in the answer | the owner's decision, 2026-12-30 | fork `zildjiean:fix/start-target-exclusions`, on top of AL; not for upstream. At an upstream merge keep `server/target_wait.go` and `server/target_spawn.go`, the check in `admitTaskWhen`, `queue_mode<>'target'` in `ApplyTaskAdmission` and in the archive restore, and `TaskStartTarget` in `db/task_launch_options.go`. Tests: `server/target_wait*_test.go`, `server/target_confirm_test.go`, `server/target_spawn_test.go`, `server/target_creators_test.go`. Keep `db/task_creators.go` and the calls of `keepCreator` in the deletion and the archive of a task |
| AS | fix(tasks): what people wrote for the tasks that led to a waiting one counts when its target is confirmed, also after such a task was deleted or archived; a placeholder without brackets is not filled in | none | fork `zildjiean:fix/start-target-chain` (PR 37), on top of AR; not for upstream. The rules are described under patch AR below. Own file: `db/task_creators.go`. Hooks to keep at a merge: `scanNode`, which leaves `creators` out of every shown node, and the copy of the texts in the transactions that delete or archive a task. Tests: `server/target_creators_test.go`, `server/target_spawn_test.go`, `server/start_target_placeholder_test.go` |
| AT | fix(findings): `report_finding` links only assets of the finding's own task, of its direct source tasks or of their approved scope, and never one of another company; a wrong id is replaced when the finding names just one host that has an asset in the task, else the finding is stored without an asset and `asset_check` says which ids fit. `list_assets` hides a service or endpoint whose host belongs to another company | none, upstream main only checks that an id exists | fork `zildjiean:fix/finding-asset-task` (PR 38). Own files: `agent/finding_assets.go`, `db/finding_task_assets.go`, `db/finding_link.go`. Hooks to keep at a merge: the call of `checkFindingAssets` and `findingAssetNote` in `report_finding`, and the query of `list_assets` in `db/asset_dsl.go` and `db/task_assets_context.go`. Tests: `agent/finding_assets_test.go`, `db/finding_task_assets_test.go`, `db/finding_link_test.go`. Stored findings are not changed |
| AU | fix(findings): a finding is a repeat only within its own task and its direct source tasks, for the fingerprint and for the decision model. Before, a second task on the same asset row (two customers with one private address) lost its finding. Two separate tasks on one target each keep their own | comparing across tasks is deliberate in upstream | fork `zildjiean:fix/finding-repeat-own-task` (PR 39). `FindingsSharingAssets` is gone: when an upstream merge brings it back, keep it out of `fingerprintDuplicate` and `triageDuplicate`. Test: `agent/finding_repeat_task_test.go` |
| AV | feat(browser): up to N tasks have a browser of their own at the same time (setting, default 3; 1 is the behaviour before), each with its own system user, profile, folders, CDP endpoint and recording proxy; a fair queue, a memory limit, unused browsers close, a crashed one starts again; the Browser page lists all. A partial Thai dictionary (`th.json`) | none | fork `zildjiean:feat/browser-pool`, `docs/TASK-BROWSER.md`. Needs AN and AO. No migration. Own files: `server/browserpool.go` (it replaces `server/sharedbrowser_tasks.go` of AN), `server/browserpool_status.go`, `server/browseridentity*.go`, `traffic/loopback_client_*.go`, `web/src/components/browser-pool.tsx`, `web/src/i18n/locales/th.json`. Hooks to keep at a merge: `ownBrowser` in `server/assembly.go` (a run keeps the browser of its own task; never a browser of the server), the fields `pool`, `scope`, `id`, `gone`, `again` and the calls of `b.id` in `launch`, `watch` and `stopLocked` of `server/sharedbrowser.go`, `mcpEnv` in `prepareSharedBrowserMCP` (the token must not go back into the arguments), the check of the caller's user in `server/sharedbrowser_cdp_proxy.go` and in `acceptLoop` of `traffic/browser_proxy.go`, `named` in `server/sharedbrowser_api.go`, `PARTIAL` in `web/src/i18n/index.ts`. Tests: `server/browserpool_test.go`; run `server/browserpool_chromium_linux_test.go` by hand after a merge that touches the browser |
| AW | fix(browser): with the sandbox required agents can click, type and fill forms: "target" is an element of the page, not an address. A click that opens a tab or a dialog no longer blocks the run, clicks work on a tab behind another one, Chromium's direct UDP is switched off in the shared browser. A call waits up to 30 s for the browser of its task, and a busy browser does not count as a failure loop. After a pause of 30 s the next page no longer shows "Bad Request". The tool schemas have no file names and no required argument with a default | none yet; upstream main has the fault with `target` too | fork `zildjiean:fix/browser-element-target`, `docs/TASK-BROWSER.md`. On top of AV. Own files: `server/sharedbrowser_input.go`, `server/sharedbrowser_wait.go`. Hooks to keep at a merge: `pageTool` in `extractBrowserInputURLs`, `SendRaw` without waiting in `cdpProxy.handleWS`, `Emulation.setFocusEmulationEnabled` in `session`, the UDP flags in `sharedBrowserArgs`, `MayCall` in `sharedBrowserTool.Call` and `captureTool`, `isBrowserBusy` in `agent/failloop.go`, `Peek` in `BrowserProxy.handle`. Tests: `server/sharedbrowser_input_test.go`, `server/sharedbrowser_wait_test.go`, `server/sharedbrowser_{input,udp}_chromium_linux_test.go` (by hand) |
| AX | fix(findings): in a run with the browser, a finding whose effect shows on a web page needs a picture or a reason; without both it is stored at once with "No picture yet", the answer asks for the picture, and the same report again completes it; an agent that ends its run with findings still open is reminded once. An XSS that no browser showed running is Medium at most and carries no chain higher, in every way an agent stores a finding; a proof that comes later gives back the severity first reported, unless a person set one. `capture_evidence` finds a tab whose address differs only in percent-encoding, and says whether the server saw injected script run | none | fork `zildjiean:fix/finding-needs-picture` (PR 43), on top of AV and AW. Rules and limits: `docs/FINDING-PICTURES.md`. Own files: `agent/finding_picture_rule.go`, `agent/finding_negation.go`, `agent/finding_xss_rule.go`, `agent/finding_reminder.go`, `agent/finding_severity_raise.go`, `db/finding_picture_rule.go`, `db/finding_severity_check.go`, `server/script_ran.go`. Hooks to keep at a merge: in `report_finding` the calls of `checkXSSSeverity` (before the input is made), `unfinishedReport` (before the fingerprint, also when forced), `checkPicture`, `pictureForDuplicate` and `proofForDuplicate`; `withPictureReminder` around the hooks of worker and planner; `decideSeverityTx` in `PatchFinding`; `RaiseProven` after a capture with a `finding_id`, in `update_finding_report` and when a person saves steps; `withPictureRule` in `AugmentTools`; `CheckUpdatePicture` in `update_finding_report`; `browserScripts.note` after each call of a browser tool; the User-Agent in `oob.RecordCallback`. Tests: the `_test.go` beside the own files, `server/capture_address_test.go`, and with a real Chromium `server/browserpool_script_chromium_linux_test.go`. No migration, and the views of the Report Portal are unchanged. Stored findings are not changed |
| AY | fix(findings): the fingerprint reads the name of a parameter also before its word ("the name field on /profile"); before, it took the next word ("on"), so two defects of one page became one and the second was lost. Thai words for it are read as well ("ช่อง name"), there only with a Latin identifier or a quoted text. Class, asset and path alone decide nothing any more: a repeat is certain only with the same name, or with the same parameter when the names say nothing different, and never when the reports name different methods or actions (`GET /orders?id=1` and `POST /orders?id=1`; `action=cancel` and `action=refund`), in every class. Else the decision model is asked (at most once for each report, the findings of the page first), and without a clear answer the report is stored. A parameter without a page is no fingerprint any more. A complete finding that is reported again with the same class, name, summary and assets stays one | not sent; the wrong word comes from upstream | fork `zildjiean:fix/finding-repeat-names`, on top of AX (PR 43). Own files: `agent/finding_params.go`, `agent/finding_doubt.go`. Hooks to keep at a merge: `namedParams` in `canonicalFindingEndpointKey` and `placesOf`, `certainRepeat` and `Doubts` in `fingerprintDuplicate`, the doubts and the places in `triage.go`, the `Complete` match and `otherOperation` in `unfinishedReport`. `variant_sweep.go` still uses the old `fpParamRe`: there a wrong word only costs a rank. Known and left: a wrong "same" of the model still loses a finding, and without a model one defect in other words is two. Tests: `agent/finding_params_test.go` (Thai and English), `agent/finding_picture_rule_test.go`. No migration: fingerprints are worked out when they are compared |

Base: upstream `v0.7.3` (`13afe834`, 2026-12-30), merged with a merge commit; before that `86a0b018` (main of 2026-12-29).
The merge is not deployed. "Deployed" below names the running version.

### Merge of v0.7.3

29 files were in conflict. Of the patches that were left, one is gone (AI), the others stay. A script compared, for every file that
both sides changed, the lines each side had added or removed since 86a0b018 with the result: nothing of ours is missing
that is not named here.

| Patch | What happened |
|---|---|
| D | kept. Upstream sends a refusal to the next profile (BaaRai/ARTEX#2513); `llmpool/pool.go` is upstream's new one without that part. Its handling of 429 answers is taken: ten in a row before a profile is closed, and one short retry when there is only one profile. Log lines go through `LogReason` |
| E, H, J, L, M, T, U, V, W, X, Y, Z | kept, no conflict. The stored default prompts are the same in v0.7.3, so V and AH need no new sum |
| I | kept and changed: an `exact_domain` rule no longer covers subdomains in the approval banner. No suite of upstream or ours noticed this |
| N | kept and changed: a row with a port covers that port only |
| S | kept. Five skills of upstream changed, none of ours |
| AA | kept. The new egress-dial route of the runner logged the dropped scope entries; it logs how many |
| AB, AC | kept. `agent/scan_ingest_tool.go` opens files with upstream's flags, which also refuse links |
| AD | kept and extended: the state twin reads compressed bodies and counts damaged ones, and an archive holds the stream messages of exchanges named by id too |
| AE, AG, AH | kept, no conflict |
| AF | kept: a goal gives no scope. The case that upstream added to `TestCreateTaskGivesNoScopeFromTheGoal` (a name without a dot) expects none here |
| AI | **gone**, upstream has it (BaaRai/ARTEX#2629). `db.StoredRuleDomain` is now upstream's `db.StoredBlockDomain` |
| AJ | kept. Upstream merged it after v0.7.3 (BaaRai/ARTEX#2770): drop it at the next merge |
| AK | kept, it holds the rest of AI: the checks at switching on, stored allow rules, names that end in a hexadecimal number |
| AL, AR, AS | kept. The question about a waiting target comes after upstream's new lock of the side questions |
| AM, AO, AP, AQ | kept, in `findings/detail/page.tsx` beside upstream's panel for PoC bundles. The four views are the same |
| AN, AV, AW | kept, beside upstream's notes of browser routes (`ARTEX_CDP_HARVEST`) |
| AT | kept. Upstream merged it after v0.7.3 (BaaRai/ARTEX#2769): drop it at the next merge |
| AU, AX, AY | kept, no conflict. The browser mark of a callback stays in `RecordCallback`; a DNS callback has none |

Two commits from upstream main came with it, both for tests with Go 1.27, which the images do not use:
`50facf88` and `8deb8326`.

The four advisories that v0.7.3 closes. Each test was run once with its fix taken out, and failed:

| Advisory | Test |
|---|---|
| GHSA-rh6h-27q3-r5hw, an exact allow rule opened subdomains | `TestSandboxEgressFromTaskAllowRules`; banner: `scope-approval.test.mjs` |
| GHSA-7m4q-5px5-ch42, saved ScopeSentry key sent to a new address | `TestSyncSSDatasourceDestinationGuard` |
| GHSA-vcmh-866g-f4x2, saved LLM key sent to a new address | `TestLegacyLLMRejectsConcurrentRouteChange`, `TestSaveProfileKeyAndHintFollowRoute` |
| GHSA-wfhx-x3f7-g5pw, `spider_mpa.py` took the cookie to other sites | `skills/api-recon/scripts/test_spider_mpa.py` |

What is different for users and operators:

- **An exact allow rule opens its host only.** A task that needs a subdomain of it needs a rule or an approval of its own.
- A scope value `host:8443` now means that port only. Rows from before keep all ports, also those typed with a port: it was not stored.
- All four images change together: an older runner or egress proxy does not know the `=` of an exact host or a port.
- Migrations 60 (`expnodes_exploration_id_index`) and 61 (`task_scope_port`). **The image before does not start on that database;
  the way back is the dump.** Do not try it: the refused start puts the old index `uq_task_scope_v2` back.
- Three features are new and on by default. For a first start as quiet as possible: `ARTEX_DEFERRED_BUILTIN_TOOLS=off`,
  `ARTEX_CDP_HARVEST=off`, `ARTEX_EXPGRAPH=off`.
- Changing provider, address or proxy of an LLM profile needs its key again.

Numbered migrations: upstream uses 0032 to 0050 and `worker_memory_profile`. Give a migration of ours a name
without a number (upstream does so too since `worker_memory_profile.sql`); a number that upstream uses for
something else stops the panel at start. Ours have no numbered migration now; the tables of AD are in `db/schema.sql`. AD reads
when migration 25 was applied: that is upstream's `0025_company_scope_approved.sql`, the same file on both sides.

Deploy tags on the fork: `xfinit-8132bca`, `xfinit-8529bc5`, `xfinit-052f32f`,
`xfinit-96c12a4`, `xfinit-752135d`, `xfinit-a80949a`, `xfinit-fe35e7c`, `xfinit-7fb89b9`, `xfinit-b710bd7`, `xfinit-20bc2b7`, `xfinit-df8ca72`, `xfinit-6e752d6`, `xfinit-c2318b3`, `xfinit-8c238a9`, `xfinit-51be1d9`, `xfinit-f302d6c`, `xfinit-6f042c5`, `xfinit-701f376`, `xfinit-b12a584`, `xfinit-0187fe3` (the earlier `debeacd` build has no tag; that commit no longer exists).

Deployed on the deployment host: `0187fe3a` (PR 41, 42, 43 and 44 on `b12a5847`; merged as `98115cae`, the same tree) on 2027-01-02 08:10
(UTC+7), only the panel image `artex` of the tag `xfinit-0187fe3`. No migration (schema 59), no change of `.env`, runner, worker,
egress proxy or Postgres. The page was away for 5.5 seconds. The way back is the panel image `xfinit-b12a584`, without a database
step, but **with the panel stopped every file below `data/browser-profiles` must go back to user 10001 first**: the new panel
gives each browser a user of its own (30000 + task), and the old one cannot read those profiles.
No decision model is set on that host, so a finding that is perhaps a repeat is stored (AY).

The deploy before: `b12a5847` (PR 37, 38 and 39 on `701f3764`) on 2027-01-01 16:02 (UTC+7), only the panel image
`artex` of the tag `xfinit-b12a584`. No migration (schema 59), no change of `.env`, runner, worker, egress proxy or Postgres. The
page was away for 6 seconds. The way back is the panel image `xfinit-701f376`, without a database step: it ignores the texts
that AS copies into the tasks, and its `report_finding` takes any asset id that exists again.

Before that: `701f3764` (PR 33 and 36 on `6f042c56`) on 2027-01-01 08:06 (UTC+7), only the panel image, tag `xfinit-701f376`,
no migration. The page was away for 4 seconds.

Before that: `6f042c56` (PR 23, 24, 25 and 26 on `f302d6cc`: finding steps, the browser of a task, finding
pictures and their check) on 2026-12-31 06:39 (UTC+7), tag `xfinit-6f042c5`. Schema 52 to 59: seven migrations, `finding_pictures.sql`,
`finding_pictures_archived.sql`, `finding_pictures_check.sql`, `finding_pictures_hidden.sql`, `finding_pictures_unsure.sql`,
`finding_steps.sql` and `task_use_browser.sql`.

**There is no way back to `f302d6cc` on this database.** Tried: it stops at start with "migration … (finding_pictures.sql)
is applied in the database but missing from this binary". An older image knows these migrations as little. Both need the
database dump from before the change to schema 59, and all that was written since then is lost. The way back from an image with AR and the follow-up of the pictures (PR 33 and PR 36) is
`6f042c56`, without a database step: see "Way back to an image without AR" below.

The deploy before: `f302d6cc` (PR 30 and PR 31 on `51be1d9`) on 2026-12-30 11:47 (UTC+7), only the panel image
`artex` of the tag `xfinit-f302d6c`. Runner, worker, egress proxy and Postgres stayed as below; no migration (schema 52), no `.env`
change. The page was away for 5 seconds. After it the five block rules for single-label names (`localhost`, `*.test` and so on) were
switched on again.

The way back from `f302d6cc` was the panel image `xfinit-51be1d9`, without a database step (schema 52). **First switch off
every block rule for a single-label name, global and of a task, then change the image:** `51be1d9` lets such a rule close the egress scope of every task.

The deploy before that: `51be1d9` (patches A-AH on upstream 86a0b018) on 2026-12-30 07:46 (UTC+7), images
`artex`, `artex-runner`, `artex-worker` and `artex-egress-proxy` of the tag `xfinit-51be1d9`, and the Postgres image of the
compose file. Schema 31 to 52, no `.env` change, new network `capture-net`. The page was away for 2 min 37 s, most of it the
database dump. Traffic retention by task (AD) is off, and so is the sweep of upstream. The LLM settings were taken as found.

The way back from `51be1d9` is `xfinit-8c238a9` for panel and runner, `xfinit-20bc2b7` for worker and egress proxy, the Postgres image from before
**and the database dump made before the upgrade: the old image does not start on the upgraded database.** Stop the
panel and the runner, remove the task containers and networks, give files with several hard links in `data/tasks` and
`data/sessions` one file per name (8c238a9 has no patch AC), rename the upgraded database, create an EMPTY database, restore
the dump into it (never over the upgraded one, also not with `--clean`: that leaves a mix of both), then start the old images. A
start of the old image on the upgraded database ends with an error, but puts some old constraints and indexes back first. Tasks
made after the upgrade are gone then, their folders in `data/tasks` are not: move the sequences on to the values of the upgraded
database, or new tasks get the same numbers and see those files.

Before that: `8c238a9` (patches A-AB) on 2026-12-29 17:56 (UTC+7), panel and runner. Worker and egress proxy stayed on `xfinit-20bc2b7`.

Before that: `c2318b3` (patches A-Z) on 2026-12-27 22:19 (UTC+7), image
`artex:xfinit-c2318b3`. Only the panel was recreated, about 7 seconds: Y and Z touch no runner, worker or
proxy code, so these stay on `:xfinit-20bc2b7` and kept running. No migration, no `.env` change. Running
intents were cut off in their model turn and went back to the queue by themselves after about 90 seconds.
This image is no normal full build: galaxy.ansible.com was down, so `/app/artex` (with the web pages in it)
from the unchanged build stage and the labels were put on top of `artex:xfinit-6e752d6`. Make the next one a
normal full build. Rollback image `artex:xfinit-6e752d6`; the DB can stay. Backup with `rollback.sh`
(`--check` passed, `--go` never run): `~/artex-backups/pre-yz-20261227`.

Before that: `6e752d6` (patches A-X) on 2026-12-25 19:07 (UTC+7), image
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
- Patch AR: no schema change and no migration. A waiting task is a paused one with `queue_mode='target'` (the column is
  free text). A task from before AR has no such mark, so it is not held: a paused one without a root resumes as it
  always did. Changed for callers: a goal that names no target is no 400
  any more, the task is created and waits; the minimum length of a goal stays. **A task that is created over the
  API without `target` or `start_without_target` always waits**, whatever its text says; `resume` does not lift the wait.
  Our own callers:

  | Caller | Since AR |
  |---|---|
  | New-task form | starts: it sends the target that the person sees |
  | `scripts/benchmark/run_bench.py`, `scripts/xbow_bench.py` | start: they send `target` |
  | MCP `artex_create_task` | starts with `target`, else waits; the tool description says so |
  | `spawn_task` from the chat agent Auto | always waits. This is the only agent that has the tool by default |
  | `spawn_task` from an agent of a task, when an operator bound the tool to it | starts on the confirmed target of that task, else waits |
  | Linked task (`source_task_ids`) | waits; the target of the source is offered |
  | **An engine adapter that is pinned to an ARTEX commit** | waits until it sends one of the two. **It has to send them before its pin moves to a commit with AR**: `target` for a single target, `start_without_target: true` for a list of targets |
  | `[targetless]` in the goal | waits: the marker only lifts the check of the goal. Send `start_without_target` |
  | Coverage profile `android_apk` over the API | waits without `target` or `start_without_target`; the form starts it |

  The target that a task started with, whether a person confirmed it, and for which task, stand in the payload of its
  origin fact (`start_target`, `start_target_confirmed`, `start_target_confirmed_for`); a task from before AR has none, so
  it gives a linked task no suggestion, and the tasks that its agents create wait. An app test in another mode than
  `android_apk` waits: use "Start without a target". A task that is only linked to a company waits too; the one domain of
  the one company is offered.

  The confirmation is taken back in the same transaction in which a person moves the task to another host (retarget;
  whatever the request names as the old host), blocks the confirmed host for the task or for all tasks, removes its scope
  row or allow rule, or deletes the company of the task. It ends with a restore from the archive, too, since any of this
  can have happened meanwhile. From then on every task that the agents create waits. The task itself goes on, also after
  Resume and a restart, and taking the change back does not bring the confirmation back. After a move a linked task is not
  offered the old target either. A change of the scope of a company does not count: a running task keeps the scope that it
  was given.

  An agent that calls `spawn_task` does not hand over what people added to its own task: a goal, a constraint (also one
  that was added while that task waited), a new name. So every such addition makes the new task wait, whatever it says,
  and the page of the new task shows it as "#12: ..." among the lines, with the number of the task that it belongs to.
  Nobody can change the description of a running task. A rename is noted as `renamed` in the payload of the origin fact,
  the creating task as `created_by_task`.

  Everything that people wrote for the tasks that led to a waiting one (`created_by_task`, up to the first) counts like
  its own text: name, description, goal, and what was added later. A host that one of them refuses has the same mark and
  needs the same second confirmation, and the lines stand on the page with the number of their task. Whatever was added
  later to one of them always needs the second confirmation (`creator_note`). Nothing is filled in from these texts.
  When such a task is deleted or archived, the same transaction copies its texts into the payload of the origin fact of
  each task that it led to (`creators`), where they go with that task. Only the page of the target reads them: they are left out wherever the node is
  shown (`scanNode`). **So a deleted task leaves its texts there as long as a
  task that its agents led to exists.** When nothing is left, because the creator was deleted before this change or while
  the waiting task was in the archive, a person has to confirm a second time (`creator_lost`). An older image
  ignores `creators`.

  A call of `spawn_task` that was queued while a person paused the task of the
  agent creates nothing; the agent is told to create the task when its own goes on.

  What a person is asked: goals and constraints that were added while the task waited count as part of its text; they
  are always shown and always need the second confirmation. The line that names the target stands first among the lines
  and is never cut. The hosts of the LLM gateway and of every stored LLM profile
  are no target, for good; a profile without an address counts with the default one of its provider. Nothing else but a
  block rule refuses for good: a person can start on every other host that they confirm a second time.

  A host in a placeholder of a template that nobody filled in ("<TARGET URL, for example https://www.example.com>") is
  not filled in, and not offered unless the text names it elsewhere, too; the form says that the placeholder is still
  there. The same without brackets, when words behind the target label call the host an example ("Target: TARGET URL, for
  example https://www.example.com") or the word "target" stands there once more ("Target: https://www.example.com (replace
  with the target)"). A real target can have the same form ("Target: pages such as https://shop.example.com/login",
  "Target: our target https://shop.example.com"): it has to be typed and confirmed a second time. A host that stands only in brackets or quotes beside other
  words ("[https://www.example.com the shop]", `${URL:-www.example.com}`) is offered, not filled in, and needs the second
  confirmation as well. Not seen as a placeholder: an example that stands behind the host ("https://www.example.com
  (example)"), or behind another label than that of a target ("URL: TARGET URL, for example ..."). One host in a line with a word
  of a refusal is not filled in, unless a target label names it on its own line. A block rule of the kind `exact_url`
  refuses exactly the URL that it names: a rule for `/admin` does not refuse `/admin/`, nor the host. To keep a task away
  from a host, block the domain or the address.

  **Way back to an image without AR.** Nothing starts by the change of the image, and a task that still waits then waits
  again when the newer image comes back. But the older image knows a waiting task only as an ordinary paused one: Resume
  (also "resume all") starts it there without a target, and it never waits again; its chat is open and calls the LLM.
  List these tasks before the way back, and choose their target, finish or delete them, or tell everybody not to touch
  them. This only reads:

  ```sql
  BEGIN READ ONLY;
  SELECT id, name, left(description, 80) AS description, created_at
  FROM tasks
  WHERE queue_mode = 'target' AND paused AND deleted_at IS NULL
    AND status NOT IN ('done', 'failed', 'timeout')
  ORDER BY id;
  COMMIT;
  ```

  Tried with `6f042c56` on a database that this version together with PR 36 had used (made-up tasks and a stand-in for the LLM):

  - It starts, and the database stays as it is: 59 migrations before and after, none to undo. No task changed and no LLM call was
    made by the start.
  - The list of tasks shows a waiting task as paused, without a word about the target. Resume started one without a target, with a
    call to the LLM. The query above listed the other one, and no longer the one that was started.
  - A new task does not wait for a target, as before AR.
  - A task with a confirmed target goes on after Resume. **Changing its host there (`POST /api/tasks/{id}/retarget`) leaves the confirmation of the old target in the
    task.** When the newer image is back, a task of its agent for the old host would count as confirmed. So change the target of
    such a task once more in the newer image, with the same old and new host: that removed the old confirmation.
  - Back on the newer image, the task that nobody had touched waited again. The one that was resumed did not.
  - `f302d6cc` did not start on this database (see the deploy above).
- Patch D: no schema change, no migration, no new setting. When the provider refuses a request (stop reason
  `refusal` or `content_filter`, or an error with a refusal code such as HTTP 400 `content_policy_violation`),
  the request is not repeated and not sent to another profile. A refused goal decomposition ends the task with an
  error that says so and where another LLM profile can be chosen: for the Goal Decomposer on the Agent page when it
  is bound to a profile, else for the task. If the goals were already recorded, they are used. Logs, errors and the
  activity name a stop reason only from the documented list (else `other`) and carry no text of the provider.
  Failover for other errors is unchanged.
- Patch AL replaces how patch E picks the target of a new task: no text gives one by itself any more (AR); it only
  suggests one.
  `parseTarget` still reads single targets and works as E describes it. No schema change, no migration, no new setting.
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
- Patch AM: one new table, `xfinit_finding_steps`, made by the migration `finding_steps.sql`, which has no number;
  no change to existing tables, no new setting. A database that already has the table keeps its rows. The comments
  in the migrations of AM to AQ name older letters of these rows (AB, AI, AJ, AK): the text of a migration must not change.
  Steps have their own version and do not change
  `evidence_version`. Broken or too long steps never refuse a finding: they are dropped or shortened and the answer says
  so. Steps that a person saved are not overwritten by an agent; an empty list removes the card and an agent can fill it
  again. A finding without steps has no card, only an "Add steps" button in the head of Evidence / PoC, which opens the
  same window. Steps are shown as plain text: no HTML, no Markdown, no links. They are not in the Markdown and CSV exports.
  Traffic retention by task (patch AD) keeps every request that a step names, also one that is not bound to the finding,
  and holds the hosts that the steps name like those in the report. It only keeps more than before, so a dry run that
  was confirmed still counts. Since AP `writeFindingSteps` holds the evidence lock (`WithEvidenceTx`), so a running deletion
  cannot take a request that a step has just named. The archive of a task takes these requests by their id, because their host need not belong to
  the task (`ArchiveNamedTraffic`), and leaves a host in the store on which the steps or pictures of another task name a request.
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
  - **What a running agent adds.** A scope row or an asset that a running agent adds counts only with the next plan. It
    does not stop the batch that is being deleted; what people decide does.
  - **Runs that give up.** When people or evidence change something again and again (5 plans in a row for one
    deletion, or 100 in one run), the run ends as "stopped early", what is listed stays listed, and it is tried again
    after 15 minutes. The same when one batch had to wait too long for the recorder or the evidence 10 times in a row.
  - **Dry run.** One made before this version no longer counts (`agingRules` 8).
  - **Tasks that hold it up.** A task that waits for its target (AR) and never ran does not hold back every deletion;
    only the hosts that its text names stay. It does hold back every deletion when its text names no host, may name one
    in a form that is not read ("shop dot example dot com", an address as one number), or points to an uploaded file.
    What to do for a task that holds it up: finish or delete it, or add its hosts to its scope by hand. **A confirmed
    target is no scope**: a task that was started with one still holds back every deletion until it ends or has a scope
    that a person set. The card and the dry run say so. A run that leaves a host past the limit because of an unfinished task is
    not "complete": the page and the log name the tasks. It is not repeated before the next night.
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
    ignores or refuses as above. "No such file or directory" is fine too: the folder exists only after a first deletion.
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
- Patch H (as deployed before the merge of 86a0b018): Turbo closes a target request whose name does not resolve as denied by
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
- Patch O: `shareWithExecGroup` (`server/execpriv_unix.go`) opens and shares only regular files
  and directories. Sockets, FIFOs and device nodes are skipped by their `ReadDir` type (`Lstat`
  for a walk root), never opened and left unchanged, so a stale socket such as task 66's
  `out/tls/fwd_4.sock` no longer fails `prepare exec privilege` (ENXIO) and the panel starts.
  Symlinks keep their handling (group on the link only). An entry that vanishes or turns into a
  socket or FIFO during the walk is logged (`[exec] permission walk: skipped ...`) and the walk
  is left unrecorded in the permission cache, so the next start walks it again. Regular files,
  directories and the hard-link refusal are unchanged. Once O is deployed, the
  `find data -type s` check before a restart is no longer needed.
- Patch T (as deployed before the merge of 86a0b018): `artex-task-<id>` networks without any container (stopped ones count as attached) are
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
- Patch W: since the merge of 86a0b018 whole goals are the default and `goal=excerpt` cuts them; before: `GET /api/tasks` cuts a goal after 300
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
  is never touched, also not an old default brought back there; the log then says so at each start. (Since
  patch AH: for every built-in agent, and the log lines are the ones named there.) Check at
  deploy: the log line `[prompts] planner prompt: replaced the unchanged earlier default with the current one
  (version N)` once, and no such line at the next start; the planner prompt in the agent editor contains "what
  its first request shows" and no longer `target_fingerprint`. With `planner prompt was edited and is kept`
  instead, add the sentence by hand or restore the default. An older image keeps using the new prompt. The
  worker and pentest prompts also contain the word fingerprint, but mean the technology of a site: unchanged.
  Also lost: the root of a text with a restriction but without a label ("test https://shop.example.com, no
  DoS"); the task then starts without a root asset. "Without login", "without credentials" and "no rate limit"
  right behind the only host of a text cost no root; other harmless uses of such words do ("in scope", "do not
  forget"). Since patch AR the text of a task without the form gives no root at all: without a confirmed target the
  task waits. The server does not contact the root; what an agent may contact is up to the task text, the gate and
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
