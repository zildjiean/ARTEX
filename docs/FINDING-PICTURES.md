# Picture evidence

A finding can have pictures beside its steps. A picture shows what a person would have seen. It proves
nothing alone: it never makes a finding verified, never closes a goal and does not change the evidence
version. The linked traffic stays the evidence.

A new picture is **Not checked**. Only a signed-in person can check it, and only a checked picture may go into
a report. Outside ARTEX only the Report Portal can read pictures, through the views below and after a grant.

## How a picture is made

- **By the server.** In a task with "Use browser" on (`docs/TASK-BROWSER.md`), the run that has the shared
  browser also has the tool `capture_evidence`. The server takes the picture itself, over its own DevTools
  connection. It opens nothing and sends no request to the target. The agent gets an id and the checks as
  text, never the picture, and names the id in the step (`picture_id`). A step can say why it needs no
  picture (`no_picture`).
- **By hand.** "Add picture by hand" on the finding takes a PNG or JPEG. The server writes the file anew, so
  place, camera and other hidden data are dropped. It is marked as added by hand.

A finding without a picture says why: a step has the reason, the proof changes data, the task does not use the
browser, or none was taken. "No picture yet" means that a page shows the effect and nobody gave a reason.

For XSS the proof needs a harmless visible marker, see "XSS that nobody saw running". An alert box is not part of a page
and blocks it.

## Which findings need a picture or a reason

In a run that has the browser (`capture_evidence` is in its tools, and "Use browser" is still on), a finding whose effect
shows on a web page needs a picture or a reason in `no_picture`. Without both, `report_finding` and
`update_finding_report` save it at once as unfinished: the page shows "No picture yet", and the answer begins with "NO
PICTURE YET" and says what to do next. Every run without the browser is as before.

Fixed words in the class and the name decide, no model (`agent/finding_picture_rule.go`), in this order:

| Order | Finding | Needs one |
|---|---|---|
| 1 | Chain ("chain", "attack path", "multi-step" in class or name) | when its class, name, summary or steps have a word of row 2, or a finding that it names by number is of row 2 |
| 2 | Class is XSS, HTML/CSS/content/template injection in the browser, open redirect, clickjacking, defacement, IDOR or data of another user, directory listing, exposed admin or debug page | yes |
| 3 | Class is a header, CORS, CSP, cookie flag, version, end-of-life or vulnerable component, TLS, certificate, DNS, SPF/DKIM/DMARC | no |
| 4 | Class is SQL injection, SSTI, RCE, file read, SSRF, XXE, JWT or race | no |
| 5 | Class or name is account, session or admin takeover, cookie or token theft, phishing | as a chain |
| 6 | The name has words of row 2 or 3 | the word that comes first decides: "Missing CSP allows XSS" no, "XSS, no CSP" yes |
| 7 | The summary speaks of a chain | as a chain |
| 8 | Anything else | no |

So a missing `X-Frame-Options` header is not asked for a picture, clickjacking is. A class in other words than these is
not recognised and not asked.

**What a text denies does not count** (`agent/finding_negation.go`): "No XSS found", `no_xss`, "no open redirect", "XSS: not
found", "XSS is fixed", "False positive: XSS in q". What is missing beside a defect denies nothing: "XSS, no CSP", "No output
encoding allows XSS" and "No XSS filter" are about an XSS, and so is "XSS not confirmed". Only plain English forms are
read; in doubt the finding is asked for a picture.

- **One picture or one reason for the finding is enough**, not one for each step. The picture must be one of this task
  that is free or belongs to this finding. A chain may name the picture of another finding, when it also names that
  finding by its number ("finding 12") and a page shows that one. A picture belongs to one finding, so the step then says
  "Shown in picture 7 of finding 12."
- **A reason must say something.** Empty texts and fillers ("n/a", "none", "no picture available", "TODO") do not count.
  Whether the reason is true is not checked; the person reads it on the finding.
- **The picture comes first.** `capture_evidence` needs no finding: the picture belongs to the task and goes to the
  finding with the step that names it. So nothing has to be stored before.
- **No finding is lost.** Nothing is held back: the finding is in the database before the tool answers, so it is there
  after a hard stop of the panel too. The answer is no error, so it pauses no intent, and nothing counts attempts.
- **The picture goes to the stored finding**, in one of two ways: `capture_evidence` with its `finding_id`, or the same
  report again with a picture or a reason. Such a repeat makes no second finding, also by force, in another run or after a
  restart. It is the same one when class and name are equal (case, spaces and punctuation do not count, and all names of XSS
  are one class) and the texts and assets name no different host, path, parameter, HTTP method or action. Where the name says only the kind
  ("Reflected XSS"), and when the report is forced, the summary must be equal too. Anything else is another finding, or
  goes to the check for duplicates as before.
- **A finding that is complete is not stored twice either.** A report with the same class, name, summary and assets is that
  finding, also when its text names no address. With another summary, or by force, it is a finding of its own.
- A repeat does not change the texts of the stored finding. Its severity changes only as in "Raising it later".
- **The agent is reminded once** (`agent/finding_reminder.go`). When a worker or the planner wants to end its run and
  findings of this run still have neither a picture nor a reason, it gets one more turn with their list and what to do for
  each. The turn belongs to the same run and its budget. There is no second reminder and nothing is held back. There is none
  when the run was stopped or paused, or its budget, or that of the task, is used. What is still open then keeps "No picture
  yet", and a person decides. The list is in memory: after a pause or a restart only findings that were reported, or reported
  again, since then are on it. The chat of a person and subagents get no reminder.
- When the database cannot answer, nothing is asked. Steps that a person wrote are not asked about. A saved reason
  stays when an agent replaces the steps without one.
- Findings from before are not changed. They show "No picture yet" where it applies, because the page works that out
  when it is opened.

## XSS that nobody saw running

Text that comes back in an answer is not execution. An XSS that no browser showed running is **Medium at most**, and
carries no chain above that (`agent/finding_xss_rule.go`). This holds for every agent that stores a finding, also by force
and in tasks without the browser. The severity is lowered, the finding is stored. A CVSS vector above the limit
is left out. The counterevidence gets a line "Severity check: reported as high, stored as medium: …", and the answer
and the finding page say how to raise it.

**What counts as running**, either of the two:

1. A picture of this task in a step of the finding, on which the server saw that script ran (`script_ran`). The server
   looks when it takes the picture:
   - the title or a text of the page has `artex-` and a number of five digits or more that is not in the address, not in
     the source of the page, not in an address or body of the newest 500 recorded requests of the task, and that no browser
     tool was given. So the payload has to work it out: `document.title='artex-'+(1234*5678)`;
   - or a dialog opened on that page with such a marker, or with what the address has in `alert(…)`, `confirm(…)` or
     `prompt(…)`. Other dialogs are the application's own.

   After `browser_evaluate` or a `javascript:` address the answer is no until the page is loaded again, and after
   `browser_route` or an init script it stays no, because then the script can be the agent's.
2. A callback that a browser sent (its User-Agent begins with `Mozilla/`) for a request in `traffic_refs`. This is the
   way for stored and blind XSS in the browser of somebody else. The same rules tie it to the request as for other
   callbacks: a token that one request alone carried, or a DNSLog domain of the task.

**Chains.** A chain rests on XSS when its class, name, summary or steps say so, or a finding that it names is one. Its limit
is the highest severity of the findings that it names by number and that are not such an XSS, at least Medium. So a chain
with a proven High SQL injection stays High. "No XSS needed" does not make a chain rest on XSS. When every XSS that it names was seen running, or the chain has such a
picture itself, there is no limit. Dismissed findings do not count. A chain that it names and that was lowered itself
counts as such an XSS.

**Raising it later.** An agent cannot set the severity of a stored finding. The system gives back what was first reported
(`agent/finding_severity_raise.go`) when all of this is true:
- the system lowered it: the line "Severity check: reported as …" is still in the counterevidence;
- no person set the severity or the CVSS vector since, and the finding is not dismissed;
- the same finding now has a proof from the list above: by `capture_evidence` with its `finding_id`, by the same report
  again with the picture or the callback, or by `update_finding_report` or a person with a step that names the picture.

Then the line goes, a vector that was left out comes back, and "Execution check: severity raised from medium to high, as
first reported: …" stands in the reason for the confidence and in the activity of the task. It is no new finding, so no
new notification is sent, as when a person raises it. A chain that was lowered follows when it names its XSS by number and
all of them were seen running; a chain that names none is left to a person.

**A person decides for good.** Every severity or vector that a person sets, also the same one again ("Keep this severity" on
the page), turns the line into "Severity check (a person decided since): …". After that no proof and no repeat changes it.

**What is taken on trust:**
- that the page belongs to the target (a page outside the scope has its own warning);
- that the script came in through the reported flaw, and not by another way;
- that a User-Agent is true: the agent, or a server that calls itself a browser, can send the same. A callback for an image
  tag shows a browser, not script;
- that a finding which a chain names is really part of it, and its severity;
- script that `browser_evaluate` left in the storage of the browser before the page was loaded again.

The listener keeps callbacks in memory and the notes on browser tools are in memory too: after a restart the proof has to
be shown again. A clean-room retest that saw the dialog does not raise a severity; the person who reads it can.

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
  picture of the finding names, like a host in the report. Steps are stored under the same lock as bindings, so the
  clean-up sees a step that names a request, or has deleted the request before the step was stored.
- A step that is stored after its request was deleted, or that has a wrong ID, is stored too. The step says "There is no such
  recorded request", the agent reads the number of the step, and the view gives no request number.
  A request that is bound to the finding is evidence, also when the live traffic has lost it: then nobody is warned.
- A picture can come after its request was deleted. It is stored, and the finding says "The recorded request of this
  picture was deleted"; the agent reads that it has to send the request again before it can bind it.
- A task archive takes the request that a picture or a step names along by its id, also of a host that does not
  belong to the task.
- A task archive takes rows and files along, and a restore checks the hash. Older archives restore without
  pictures. An original that is gone from the disk does not stop the archive: the rest is archived, and the
  warnings of the archive and the activity after a restore name its picture. An original that was changed, or a
  picture folder that is not there at all, does stop it.
- The check of a person: `xfinit_finding_picture_checks`, one row per picture, with the copy in it. The time
  of the check and the date the original goes stand in `xfinit_finding_pictures`.

## The check by a person

"Check picture" opens the picture in a window. A person draws boxes over what must be hidden, and frames or
arrows for what matters, with the pointer or the keyboard.

**Suggestions** come from fixed rules (`evidence/picture_text.go`) on the words of the page and their places,
which the server read when it took the picture: e-mail addresses, phone, ID and card numbers, tokens, password
and filled-in fields. No model sees the words or the picture. A picture added by hand has no words, so it has
no suggestions. Suggestions miss data: names, addresses and text inside images. The window says so.

**A person reads the texts.** ARTEX hides only what it recognises, and no program can promise that a text has no
name left. So nothing here says "complete". For every picture, with a hide box or without, the window says this in one
sentence and shows the texts to read, because a report prints them with the picture: address, title, account, steps and
the other texts of the finding, as the boxes and fields on the screen leave them in a masked report (`POST
…/pictures/{id}/texts`, which saves nothing). The confirmation is "I looked at the whole picture and read the texts". It
cannot be ticked before the texts are there. Every change of a box, a mark, the address, the title or the account takes
it back, and "Save as checked" stays off until the new list is there; when the list does not load, the window offers to
try again. Everything below is help for this reading, not a replacement. The list hides what this picture hides: a word
that only another picture hides can be read in it.

**What the server enforces.** The answer with the texts has a `digest`: the SHA-256 of exactly this list, the hide boxes,
the picture and the number of the signed-in user. `PUT …/check` with `state: "checked"` must send it back as
`texts_digest`. The server makes the list again from what is saved, and answers 409 and saves nothing with `code`
- `texts_not_confirmed` when the digest is missing,
- `texts_changed` when the list, a hide box, the picture or the user is another one: someone changed a step or the
  summary, the title that is sent is not the title that was read, or somebody else loaded the list. The window then loads
  the list again and asks to read it again.

The texts are compared once more in the transaction that saves the check. A draft and "Not usable for a report" need no
digest, because they put nothing into a report.

**What it cannot enforce** is that a person really read. A script with the session of a person can ask for the list and
send its digest back. The row keeps who said it.

**When a text changes after the check** the picture stays checked: the check says that the texts were read as they were at
`checked_at`, and nothing more. ARTEX does not put the picture back and does not tell the portal. Whoever opens the picture
sees the warnings for the texts as they are then, and has to read the new list to save again. So the portal asks its own
person to read the texts of each report (below).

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
that looks like a token, e-mail address or number. The window warns when a hidden value is still in a step or in
another text of the finding, and names them, because ARTEX does not change these texts. For a picture without
known words, such as one added by hand, it cannot warn: the window says that the person has to look at them.

**Where a hidden value counts** (`db/finding_text_fold.go`, one rule for the texts of the copy, the warnings and
the hidden words below). Case, invisible characters, kinds of spaces, dashes and quotes, and the order of marks on
a letter do not matter, and two `เ` count as `แ`. Escapes are read as the characters they stand for, up to three
deep, so also JSON inside JSON: `%E0%B8%AA`, `%CA` (TIS-620), `%u0E2A`, `\u0e2a`, `\u{e2a}`, `\xe0\xb8\xaa`, `\\`,
`&#3626;` and `&#3626`. Not recognised, and without a warning, are a name with tags, spaces or signs between its
letters, named entities without `;`, `%E9` in Latin-1, other encodings such as Base64, and another transcription of
the name. A value of up to five characters counts only as a word of its own, not where a letter or digit is right
beside it. That does not hold when the value or its neighbour is written in a script without spaces (Thai, Lao,
Khmer, Burmese, Chinese, Japanese and some more, also Korean): there it always counts, even inside another word.
Marks on the last letter belong to the value. Values of one or two characters count too, but from a longer phrase
only a Chinese character, two letters of such a script, or two characters with a capital or a digit.

**Words that are written together.** A box often covers more than the secret: `ลูกค้าสมชาย` is a label and a name
without a space. The browser gives the single words, but not which of them is the secret, and hiding each would
take `ลูกค้า` out of the whole report. So ARTEX hides them only where they stand together, and the window always says
so. It lists each of these words that can still be read, with the places: address, title, account, steps and texts
of the finding. "Hide this word too" draws a box over that word alone, and a word with a box of its own is replaced
wherever the rule above recognises it; so does a box that a person draws over the name. There is no such warning when every word is hidden by
itself, or is a form of address (`คุณ`, `さん`). For the parts of a word with signs in it (`Customer:Jane`, `Jane's`,
an e-mail address), for words in an input field, and for a Korean name with a particle (`김철수는`), the page gives no
place: the window names them, and the person changes the text. The list has 50 words at most and says how many more
there are.

The window stays open after "Save as checked" while it has any warning. A line above the buttons then has the most
important one and the number of the others. It covers nothing, can be closed, and goes with the next change, because it speaks
of what was saved. The keyboard goes on from there. When the window closes, it goes on at the picture in the finding.

The window also warns when
- the text under a box is not fully known: the box cuts a word, lies on no known text, on a password, a list or an
  empty field, the text of the page was too long, or it covers a long run without spaces, in which nothing says where the name is;
- a hidden value of three or more characters stays inside a longer word of the address, title, account, steps or
  another text of the finding (`Ann` in `Annual`, a name with a prefix or an ending);
- eight or more different hidden words stand in the finding: a box over a whole sentence or table takes ordinary
  words out of a masked report. ARTEX hides them all the same;
- a value of up to three characters was hidden inside a text without spaces, perhaps in another word.

While a task goes into an archive or comes back, a check is refused, like every other change.

One picture is unpacked at a time, and its size and the number of its scans are read first
(`evidence/picture_decode.go`), so a hostile file cannot take the memory of the panel or hold up the others.

## How long the original stays

The original goes 90 days after the check. Until then the finding shows the date. The clean-up runs with the
one for evidence, every hour, and does one picture after the other: it reads the copy, checks its hash and that
it is an image, notes the deletion, then removes the file. After an interruption it goes on with the next run.
Without a good copy the original stays. After it the copy, the hashes and some hidden words (below) are left, and
a person can still say that the copy is not usable. The address, title and account as the browser and the agent
gave them go in the same step: the picture then has the texts of the copy, and its address no value of the query.

What ARTEX recorded elsewhere is not part of the picture and stays: the request in the traffic, the answer of
`capture_evidence` in the activity of the agent, and the texts of the finding and its steps.

**Hidden words.** With the check ARTEX keeps the phrases and words that the page showed under the hide boxes
(`hidden`), so that a masked report can hide them in the texts of the finding too. When the original goes, only
those stay that still stand in a text of the finding that a report prints. When a word later stands in none of
them any more, it goes too; writing it there again does not bring it back. A change of the steps, the report, the
name or the type does this at once, the hourly clean-up does it for every other change, and a restore of the task
applies the same rule.

The texts are listed in one place, `findingTextColumns` in `db/finding_hidden_values.go`: name, type, summary,
evidence, detailed report, note on the verification, counterevidence, confidence rationale, retests (notes,
summary, evidence), address and note of the bound requests, address, domain, root domain, IP address and app name of
the affected assets (`findings.asset_ids`), and address, title and account of the pictures (as recorded only while
the original is there), with the steps from `FindingStep.Texts`.
`TestEachTextOfAFindingIsListed` fails when a finding gets a text that is neither there nor marked as not printed.

- Pictures that are not checked, or not usable, are not deleted by this. The finding shows how old they are.
- An archived task is not touched by the clean-up: its originals, with address, title and account, stay in the
  file of the archive until the archive is deleted. A restore after the date brings back only what the clean-up would
  have left (`ExpireArchived`): no original, no words of the page, no recorded texts. A backup of
  the database has them too; when it is played back, the next hourly run removes them.
- An archive takes the check and the copy along. A copy that does not fit its hash comes back as Not checked.
- Deleting the picture, the finding or the task deletes check and copy too.
- While a task is archived, the database keeps per picture its number, the time of the check and the hash of the copy
  (`xfinit_archived_pictures`), for the view of that name below. They go with the restore, or with the archive.

## For a report: the views

| Report | Gets |
|---|---|
| Masked | the copy, with the masked texts |
| Real values | the picture with frames and arrows but without boxes; the copy when the original is gone |
| Either, picture not checked or not usable | nothing |

The Report Portal reads the database with a read-only role of its own. For steps and pictures it reads four
views, never the tables. ARTEX creates the views at start and **gives nobody access**.

**Grant, by the operator, once** (as the owner of the database, with the name of the portal's role):

```sql
GRANT SELECT ON xfinit_report_steps, xfinit_report_pictures_masked, xfinit_report_pictures_real, xfinit_report_pictures_archived TO portal_reader;
```

A role that got the first three before needs `GRANT SELECT ON xfinit_report_pictures_archived TO …` once more: ARTEX
grants a new view to nobody.

Leave out `xfinit_report_pictures_real` when the portal makes no reports with real values. To take it back:
`REVOKE SELECT ON … FROM portal_reader;`. The role needs `CONNECT` on the database and `USAGE` on the schema,
which PostgreSQL gives to every role by default. ARTEX cannot see which of its users asks for a real-value
report, so the portal has to check that right itself.

**`xfinit_report_steps`**, one row per step:

| Column | Type | |
|---|---|---|
| `finding_id` | bigint | |
| `position` | int | from 1, in order |
| `action`, `url`, `expected`, `seen`, `detail`, `no_picture` | text | empty when not given, never NULL |
| `picture_id` | bigint | `id` in the views of pictures, or NULL |
| `version`, `updated_at` | bigint, timestamptz | of the whole list; they change with each edit |
| `request_no` | int | the place of the request of this step among the requests bound to the finding, from 1; NULL when it is not bound |
| `request_status` | int | HTTP status of that request, 0 when it was not recorded; NULL when it is not bound |

`request_no` counts the bindings of the finding by `position, id`, the order in which ARTEX shows them. It
changes when a person sorts or removes requests, so read it together with the requests. A step names its request
by itself; only a bound one proves anything, so the view gives no number for the others.

**`xfinit_report_pictures_masked`** and **`xfinit_report_pictures_real`**, one row per picture. The
columns are the same, except `hidden` and `hidden_gap_known`:

| Column | Type | |
|---|---|---|
| `id`, `finding_id` | bigint | |
| `captured_at`, `checked_at` | timestamptz | |
| `http_status` | int | 0 when unknown |
| `original_sha256` | text | of the original |
| `sha256`, `mime`, `data` | text, text, bytea | the image and its hash; `image/png` or `image/jpeg`, 3 MB at most |
| `url`, `title`, `role` | text | masked in the masked view, as recorded in the other |
| `real` | boolean | which of the two views |
| `marks` | int | number of boxes, frames and arrows |
| `frames` | jsonb | the frames and arrows in the order drawn, each `{kind, x, y, w, h}` in pixels of the original, which has the size of both images; `[]` when there are none. An arrow goes from `x,y` to `x+w,y+h`, so `w` and `h` can be negative. Hide boxes are never in it |
| `hidden` | text[] | **only in the masked view**: the phrases and words under the hide boxes, longest first; NULL when not known |
| `hidden_gap_known` | boolean | **only in the masked view**: true when ARTEX knows that `hidden` misses something; false when it knows of no gap, **which does not mean that there is none**; NULL when `hidden` is NULL, or not known |

**`xfinit_report_pictures_archived`**, for reports that the portal made before and keeps. An archive takes the
pictures out of the other views, and with them the news that a picture was checked again or withdrawn. This view
has one row for each picture that a finding of an archived task had, as it stood when the task was archived:

| Column | Type | |
|---|---|---|
| `id`, `finding_id`, `task_id` | bigint | `id` is that of the other views |
| `checked_at` | timestamptz | time of the check that counted then; NULL when no report could show the picture (not checked, not usable, or a damaged copy) |
| `sha256` | text | of the masked copy, the `sha256` of the masked view; NULL together with `checked_at` |

It has no image and no text. The row is written in the transaction that archives the task and goes in the one that
restores it, so a picture is in the live tables or here, never in both.

A stored picture is still good when `checked_at` is the one stored with it, first in the live view, and when the
picture is not there, here. Each save of a check gives a new time. For a masked picture compare `sha256` too. The
image with real values has another hash than the masked copy, so there `checked_at` decides, or the `sha256` of the
masked view when the portal stored that as well. Store the time with its microseconds.

| Live view | This view | The stored picture |
|---|---|---|
| row, same time and hash | (none) | may be shown |
| row, another time or hash | (none) | is out of date: take the new one |
| no row | row, same time and hash | may be shown |
| no row | row, another time or hash, or NULL | must not be shown any more |
| no row | **no row** | **must not be shown any more** |

**No row in both** means that ARTEX no longer stands behind the picture: it is withdrawn or not checked while the task
is live, or the picture, the finding, the task or the archive was deleted. Read both views in one statement, or in
one transaction with `REPEATABLE READ`: between two single reads a task can go into the archive or come back, and
the picture would be in neither. A view that is missing, or that the role may not read, gives an error. That is not "no
row": try again later.

How to read them:

- Always with `WHERE finding_id = …` (or `= ANY(…)`): the view checks the hash of each image that it returns.
- For real values take the row of the real view, and where there is none, the row of the masked view.
- A `picture_id` without a row in the view is a picture that is not checked, or no longer there. Leave the
  picture out.
- A row is there only while the picture is checked, so read again for each report.
- **The texts of the steps are not masked**, in no view. A masked report has to mask them itself, with `hidden` of
  every picture of the finding.
- `hidden` holds the real values. Use it only to replace them in the texts of the finding; never show, log or send
  it. Also in the forms of an address (`Jane%20Sample`, `Jane+Sample`, `jane-sample`, `jane_sample`,
  `janesample`), and by the rule "Where a hidden value counts" above. It can have values of one or two characters:
  use them all. **A reader that takes every short value only where no letter is beside it leaves Thai names readable.**
- `hidden` is NULL for a picture added by hand and where the page could not be read. Nothing can be replaced then:
  the person who checked the picture was told to look at the texts of the finding. An empty list means that
  ARTEX knows no word to replace: none is left in a text, or the boxes lie on nothing that it knows.
- **`hidden` is never a promise that the texts are complete.** Whatever `hidden_gap_known` says, a masked report with a
  picture that has a hide box needs a person who reads the texts before it goes out, because they can have changed since
  the check: the portal has to say so for each such picture (`hidden` is NULL or not empty, or `hidden_gap_known` is true).
- `hidden_gap_known` only makes that sentence stronger. It is true when
  - the text under a box is not fully known (above), or less than half of a box lies on known text;
  - a box covers several words that are written together, also after "Hide this word too";
  - a word has signs inside whose parts are not hidden by themselves (`Jane's`, `Customer:Jane`, `081-234-5678`), or a
    short word was left out (`li` in `li wei`);
  - a word has three or more Korean letters, or a field has text of a script without spaces;
  - a word went out of `hidden` after the original was gone, because someone can write it into a text again.

  False says only that none of these is the case. A name with an ending or a prefix (`Ивана`, `لعلي`), a name written
  together with another word or digits (`JaneSample`, `jane1990`), a number that has signs only in the text, another
  transcription, a text in an image and a name that was in no picture are gaps that ARTEX does not know of.
- After the original is gone, `hidden` has only the words that stand in the texts of the finding listed under
  "Hidden words". Heads and bodies of the bound requests are not among them, nor is the description of the task:
  a word that stands only there is no longer known.
- All texts come from a model, a person or the target: show them as text, never as HTML or a link.
- A finding without rows in `xfinit_report_steps` has no steps; its report text is all there is.
- An older ARTEX has no views, and while an update runs they can be missing for a moment. Then make the report
  without pictures, or try again.

**What keeps them right** (`db/report_views.go`): each start compares the views with the text in the program and
makes a view anew only when it differs. New migrations run without the views, because PostgreSQL refuses to
change a column that a view uses; after them the views come back. `schema.sql` runs again without them when it
fails for that reason. The grants are kept, also when the start is
stopped in between. So a change needs no migration of its own. New columns can come at any time: name the
columns, no `SELECT *`. An error with the views is in the log and does not stop the panel. The views are
`security_barrier` views: a function of the role cannot see the rows that they leave out.

A dump has the views and the grants. Create the role before the restore when the server is a new one, or repeat
the grant after it. Archive and restore of a task need nothing: the rows go with the archive and come back, and
`xfinit_report_pictures_archived` stands in for them meanwhile.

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
`picture_id` and `no_picture` in the steps of `report_finding` and `update_finding_report` add about 45 in every run of
the worker and the report writer. In a run with the browser, `report_finding` also has the rule (about 110 tokens), and
`capture_evidence` how to show that script ran (about 60). The picture itself is never sent.
