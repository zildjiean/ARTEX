# Picture evidence

A finding can have pictures beside its steps. A picture shows what a person would have seen. It proves
nothing alone: it never makes a finding verified, never closes a goal and does not change the evidence
version. The linked traffic stays the evidence.

Every picture is **Not checked** for now. A picture stays in ARTEX: no report, export or other system gets it.

## How a picture is made

- **By the server.** In a task with "Use browser" on (`docs/TASK-BROWSER.md`), the run that has the shared
  browser also has the tool `capture_evidence`. The server takes the picture itself, over its own DevTools
  connection. It opens nothing and sends no request to the target. The agent gets an id and the checks as
  text, never the picture, and names the id in the step (`picture_id`). A step can say why it needs no
  picture (`no_picture`).
- **By hand.** "Add picture by hand" on the finding takes a PNG or JPEG. The server writes the file anew, so
  place, camera and other hidden data are dropped. It is marked as added by hand.

A finding without a picture says why: the proof changes data, the task does not use the browser, or none
was taken.

For XSS the proof needs a harmless visible marker. An alert box is not part of a page and blocks it.

## What the server records and checks

Address and HTTP status come from the browser, not from the text of the page. The page is read in a world
of its own, so its scripts cannot change the answers. The title is the page's own, the account is what the
agent says. Both are cut and shown as plain text.

A failed check is a warning on the picture, because an error page can be the proof: outside the approved
scope, not on an asset of the finding, HTTP error, no status, password field, human check, page longer than
the picture, not linked to traffic. There is no picture at all when the page did not load, went to another
address meanwhile, or does not answer.

**Link to traffic:** the same task, address and status, since the navigation began. Several requests with
different methods, or none, give "Not linked to traffic". It is never guessed.

## Limits

| What | Limit |
|---|---|
| One picture | 3 MB, 1920 × 2000; a PNG above it is taken as JPEG |
| One finding | 6 pictures |
| One task | 200 pictures or 200 MB |
| Free disk | below 10 GB no picture is saved |
| Time | 4 s for the page to answer, 10 s for the picture, 20 s in all |
| Upload | 10 MB, 25 million pixels and 64 scans of a JPEG before it is written anew |
| Unpacking | one picture at a time, 20 s each; a request waits at most 60 s for its turn |

## Storage and deletion

- Originals: `data/evidence/pictures/<SHA-256>.png` or `.jpg`, for the user of ARTEX only, not encrypted (as
  the bodies of traffic). Rows: `xfinit_finding_pictures`.
- "Delete picture" removes the file at once. With a deleted finding the rows go at once and the files with
  the next clean-up, after a day. A picture that no step names yet belongs to the task and goes with it. The
  finding page does not show such a picture.
- Traffic retention by task never deletes a picture: pictures are not traffic. It keeps the recorded request that
  a picture or a step names, also when it is not bound to the finding, and holds a host that only the address of a
  picture of the finding names, like a host in the report.
- A task archive takes the request that a picture or a step names along by its id, also of a host that does not
  belong to the task.
- A task archive takes rows and files along, and a restore checks the hash. Older archives restore without
  pictures. An original that is gone from the disk does not stop the archive: the rest is archived, and the
  warnings of the archive and the activity after a restore name its picture. An original that was changed, or a
  picture folder that is not there at all, does stop it.
- `checked_at`, `original_until` and `original_deleted_at` are for the check by a person: originals are kept
  for 90 days after it, then only the checked copy and the hash. The check and that clean-up come later.

## Two open problems of upstream

- **Traffic is not recorded when an MCP call is the first call of a sandbox** (upstream issue 1622, PR 1640).
  The shared browser is not on that path: it runs on the panel, behind a recording proxy of its task. With
  traffic capture off, or without a match, the picture says "Not linked to traffic".
- **The DevTools connection has no limits** (upstream PR 2093): no size limit for an answer, and a write to a
  browser that stopped reading waits for ever. So the size of a picture is bounded before it is asked for,
  and the capture ends on time also when the connection hangs. The other browser functions still have the
  problem until upstream fixes it.

Requests of the browser go through the proxy of the task, which checks each connection, redirects and page
resources too. A page outside the scope is blocked there with the sandbox required; otherwise the picture
gets the warning.

## Prompt text

Without the shared browser there is no `capture_evidence`. With it, a run sees the name of the tool (about 4
tokens a request) and reads the text, about 220 tokens, once when it loads the tool; where tools are not
deferred, the text is in each request. `browser_navigate` tells the agent when to call it (about 20 tokens).
`picture_id` in the steps of `report_finding` and `update_finding_report` adds about 15 in every run of the
worker and the report writer. The picture itself is never sent.
