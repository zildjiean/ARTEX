# Picture evidence

A finding can have pictures beside its steps. A picture shows what a person would have seen. It proves
nothing alone: it never makes a finding verified, never closes a goal and does not change the evidence
version. The linked traffic stays the evidence.

A new picture is **Not checked**. Only a signed-in person can check it, and only a checked picture may go into
a report. For now a picture stays in ARTEX: no report, export or other system gets it.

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
| Upload | 10 MB and 25 million pixels before it is written anew |

## Storage and deletion

- Originals: `data/evidence/pictures/<SHA-256>.png` or `.jpg`, for the user of ARTEX only, not encrypted (as
  the bodies of traffic). Rows: `xfinit_finding_pictures`.
- "Delete picture" removes the file at once. With a deleted finding the rows go at once and the files with
  the next clean-up, after a day. A picture that no step names yet belongs to the task and goes with it. The
  finding page does not show such a picture.
- A task archive takes rows and files along, and a restore checks the hash. Older archives restore without
  pictures.
- The check of a person: `xfinit_finding_picture_checks`, one row per picture, with the copy in it. The time
  of the check and the date the original goes stand in `xfinit_finding_pictures`.

## The check by a person

"Check picture" opens the picture in a window. A person draws boxes over what must be hidden, and frames or
arrows for what matters, with the pointer or the keyboard.

**Suggestions** come from fixed rules (`evidence/picture_text.go`) on the words of the page and their places,
which the server read when it took the picture: e-mail addresses, phone, ID and card numbers, tokens, password
and filled-in fields. No model sees the words or the picture. A picture added by hand has no words, so it has
no suggestions. Suggestions miss data: names, addresses and text inside images. The window says so, and a
person must confirm to have looked at the whole picture.

**States.** Not checked, Checked, and Not usable for a report. Only `PUT …/pictures/{id}/check` with a signed-in
operator sets the last two; no tool, MCP call, template or API of an agent does
(`TestOnlyTheWindowChecksAPicture`). The row keeps who, when, and the SHA-256 of original and copy. Any later
change of boxes, marks or texts puts the picture back to Not checked. So does an original whose bytes no longer
fit the hash: it is not shown, and there is nothing to check any more.

**Two people at once.** Each save names the version it started from. If the row has moved on, nothing is saved
and the second person sees who changed it and when, with the choice to load that version or to keep their own.

**The copy** is a new image, made on the server from the decoded original: solid boxes in the pixels, no blur,
no metadata, no layers. It is the only other form of the picture; there are no thumbnails. Address, title and
account that go with the copy are masked too: the values under the boxes, the query string, and everything
that looks like a token, e-mail address or number. The window warns when a hidden value is still in the text of a step,
because ARTEX does not change the steps.

One picture is made at a time, and the size is read before a file is decoded, so a hostile file cannot take the
memory of the panel.

## How long the original stays

The original goes 90 days after the check. Until then the finding shows the date. The clean-up runs with the
one for evidence, every hour, and does one picture after the other: it reads the copy, checks its hash and that
it is an image, notes the deletion, then removes the file. After an interruption it goes on with the next run.
Without a good copy the original stays. After it only the copy and the hashes are left, and a person can still
say that the copy is not usable.

- Pictures that are not checked, or not usable, are not deleted by this. The finding shows how old they are.
- An archived task is not touched by the clean-up: its originals stay in the archive until it is restored or
  deleted. After a restore the next clean-up removes what is past its date.
- An archive takes the check and the copy along. A copy that does not fit its hash comes back as Not checked.
- Deleting the picture, the finding or the task deletes check and copy too.

## For a report (not open yet)

| Report | Gets |
|---|---|
| Masked | the copy, with the masked texts |
| Real values | the picture with frames and arrows but without boxes; the copy when the original is gone |
| Either, picture not checked or not usable | nothing |

`db.ReportPictures` is this rule. The Report Portal reads the database with its own read-only role, so it will
need two views with the text of `MaskedReportPicturesQuery` and `RealReportPicturesQuery`, and `SELECT` on them
alone, never on the tables. Neither the views nor the grant exist yet. Columns of both:
`id, finding_id, captured_at, checked_at, http_status, original_sha256, sha256, mime, data, url, title, role,
real, marks`. `data` is the image and `sha256` its hash, which the reader should check. A row is there only
while the picture is checked, so a reader must not keep it. For real values: take the row of the real view, and
where there is none, the row of the masked view. A step names its picture in `picture_id`.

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
