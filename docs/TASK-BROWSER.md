# Task option "Use browser"

Off by default. Only a task with it on gets a browser that a person can watch and take over (Function →
Browser). For every other task, and for chats and retests, nothing changes: they run as on a server without it.

Several tasks can have a browser at the same time, each one of its own (patch AV, `server/browserpool.go`).

## What has to be set on the server

1. `ARTEX_SHARED_BROWSER=true` in `.env`, then restart the panel. `docker-compose.yml` passes it on.
2. The MCP server `browser` (Playwright MCP). It is seeded but **off, and no agent sees it**: turn it on under
   Function → MCP, and make it visible to the Worker under Function → Agent.
3. Traffic capture on (the default), or `ARTEX_SANDBOX=required`. With both off nothing stands between the
   browser and the network, so a task with the option on gets no browser at all, also no private one: its
   runs go on without browser tools, `POST /api/browser/start` for the task answers 409, and a run that had
   the browser is refused at its next browser call.

The form of a new task and the task overview say so when one of them is missing.

## What a page may load

Every connection of a page is checked, those of its resources, redirects and scripts too.

- With the network target gate of the task on: block rules on a domain, an address or a range, and the
  approval of a target that nobody approved yet.
- With `ARTEX_SANDBOX=required`: the approved scope of the task as well, whether its gate is on or off. A task
  with the gate off gets the browser too; without a scope it can open nothing, with a scope only the scope.
- With both off: only the addresses that no task may reach (this server, the LLM gateway).

Block rules on a URL (`exact_url`, `fuzzy_url`) hold for each request of the page while the gate and traffic
capture are on. The page then gets 403 without the rule, and the block is in the log of the gate. They do
**not** hold for what the recording proxy cannot read:

- everything while traffic capture is off (sandbox required): only the URL that the agent opens is checked;
- a WebSocket without TLS (`ws://`), and hosts that the recording proxy passes through unread.

A URL rule compares text, so another spelling of the same URL gets past it. To keep a task away from a host,
write a domain or address rule.

## How many tasks at a time

Function → Browser → Limits. Both numbers are in the table `settings` and hold at once, without a restart.
Everybody who can sign in can change them: the panel has one role only.

| Setting | Default | Meaning |
|---|---|---|
| Browsers at the same time (`browser_places`) | 3 | 1 to 10. A lower number ends no run: a browser too many closes once nobody uses it. |
| Memory to keep free (`browser_min_free_mb`) | 2048 MB | Below it no new browser starts and the task waits. 0 turns it off. |

**1 is the behaviour before the pool**: one browser that stays open until another task gets it, no order of the
queue, no memory limit. It is the way back without another image.

More than one needs a server that runs as root on Linux, as the image does: each browser gets a system user of
its own. Anywhere else there is one browser, and the page says why.

### All numbers

The rules are below. What is not a setting is a constant in the file named here.

| What | Number | Where |
|---|---|---|
| Browsers at the same time | 3 (1 to 10) | setting |
| Memory of the host to keep free | 2048 MB (0 = no limit) | setting |
| Memory of one browser with heavy pages | about 1 GB, 3 browsers 3.1 GB at most, 5 browsers 4.4 GB | measured, see "Memory" |
| A run keeps the browser after its last call | 90 seconds | `server/sharedbrowser.go` |
| A call waits for the browser of its task | 30 seconds | `server/sharedbrowser_wait.go` |
| "Take over" ends without input; a run that asked the operator keeps the page | 15 minutes | `-shared-browser-lock-timeout` |
| A free place is kept for the task that waits longest | 5 minutes, then 10, 20, 40 | `server/browserpool.go` |
| A task gets new runs while others wait | 20 minutes | `server/browserpool.go` |
| An unused browser closes | after 10 minutes | `server/browserpool.go` |
| A crashed browser starts again | 3 times in 10 minutes | `server/browserpool.go` |

### Who gets one

- A task has its browser while one of its runs drives it, for 90 seconds after the last browser call or after a
  run got it, while a run waits for an answer of the operator, and while the operator holds it with "Take over".
  In that time nobody takes it away.
- A run that starts when all browsers are in use goes on without: with the sandbox required, or when memory is
  short, it gets no browser tools, otherwise a private headless browser. The task is shown as waiting, and its
  **next run** gets a browser when one is free. A run never gets one in the middle.
- A free place is kept for the task that waits longest. When no run of it comes within 5 minutes, others may have
  it; the task keeps its time, and the place is kept for 10, 20, then 40 minutes the next times.
- While another task waits, a task that has had its browser for 20 minutes gets no *new* run on it. The run that is
  going on is not touched.
- A browser that nobody used for 10 minutes closes, and at once when its task ended or a waiting task needs the
  place. A run that is still going on gets it back with its next browser call, if there is a place.
- A browser that crashed starts again with the next browser call of its task, at most 3 times in 10 minutes. The
  others, and the panel, go on.

The profile (cookies with an end date, storage) stays with the task. **Cookies without an end date end with the
Chromium**, as in every browser: after a browser was closed the task may have to sign in again. A crash can lose
the cookies of the last half minute.

### When a browser or the panel stops

Chromium is told to close and writes its cookies first. It has 5 seconds for it, then it is killed; several close
side by side. This holds for a place that goes to another task, for fewer places, for a browser nobody used, and for
the stop or restart of the panel (SIGTERM, `docker stop`, a new image). Three browsers closed in 0.3 seconds, and
with one that hangs the stop took 5.1, within the 10 seconds that Docker gives by default. A shorter time than
6 seconds (`docker stop -t`) can cut it off.

What a hard kill (SIGKILL, power, out of memory, a stop that ran out of time) still loses, and a browser that hangs:
the cookies of the last half minute. The next start of the panel deletes the temporary folders that were left and
closes the profiles to everybody but root; until then a profile belongs to the user of its browser.

Turning the option off takes effect at the next browser call. A task made by an agent (`spawn_task`) has it off.

## Separation

Tasks belong to different customers. One browser belongs to one task from its start to its end; then the object,
its user, its folders and its addresses are thrown away, and the next task gets new ones.

| What | How |
|---|---|
| Process, memory, DevTools pipe | Chromium and its Playwright MCP run as a user of their own (ids 30000 to 59999, never given to a second task while the panel runs). Another user cannot read or signal them. |
| Profile | `browser-profiles/task-<id>`, closed to everybody but root while its browser is not running. |
| Home, downloads, sockets, pictures on disk | An own folder below `browser-tmp`, deleted with the browser. |
| CDP endpoint | An own port and token per browser and run. The port answers only the user of the browser, so the token is useless to others. It is in the environment of the MCP process, not in its arguments, which everybody can read. |
| Scope, block rules, proxy records | An own recording proxy per browser, bound to the task. It too answers only the user of the browser. |
| Tools, `capture_evidence` | They hold the browser of their own task. There is no "current browser". |
| Live view, take over, typed text | Every call names the browser. Without a name, and with several open, it is refused. |

What stays shared: the kernel, the network of the container, and CPU. Chromium runs without its own sandbox, as
before. The private headless browsers (no sandbox required and no place free) and the commands of agents run as the
common executor user, as before; they cannot reach a browser of the pool, but each other.

## Several runs of one task

One run at a time drives the browser of a task. A call of another run waits up to 30 seconds for it, without an
order among those that wait; then it is told who has the browser and for how long, and to come back later. That
does not count as a failure loop. The runs share one sign-in,
and two runs would type into each other's pages. What it would need, and is not built:

- a tab group per run, and a CDP proxy that shows a run only its own tabs (`Target.*` events and sessions filtered
  by run) instead of the whole browser;
- a lease, "Take over", CAPTCHA hold and live view per tab instead of per browser;
- an answer for what runs share on purpose: a sign-out, a lock-out or a changed password of one run hits all. A
  browser context per run avoids that, but then each run signs in by itself;
- more memory per browser, and a limit of tabs per run.

## Memory

About 1 GB per browser with heavy pages. Measured with Chromium 159 of the image in a container with 3 CPU and
5 GB; each browser with three tabs of heavy invented pages (2.5 MB of script, 48 large pictures, a table of 3000
rows, a moving canvas) and its Playwright MCP. MB, shared pages counted once (PSS):

| Browsers | Chromium | MCP | Highest sum | CPU seconds to start and load | All loaded after |
|---|---|---|---|---|---|
| 1 | 998 | 137 | 1300 | 13 | 9 s |
| 2 | 1813 | 254 | 2390 | 26 | 11 s |
| 3 | 2598 | 358 | 3100 | 44 | 19 s |
| 5 | 3687 | 443 | 4383 | 69 | 21 s |

With 5, two of fifteen pages crashed for want of memory, so that row is too low. While pages load, CPU is the limit.
The page shows the memory of each Chromium without its MCP process.

## Tests

`server/browserpool_test.go` covers queue, limits, crash and settings without a browser and runs in CI, as does
`server/browserpool_stop_test.go` with a stand-in for Chromium: the stop of the panel, one that hangs, fewer places.
`server/browserpool_stop_chromium_linux_test.go` stops with real browsers and is run like the next one.
`server/browserpool_chromium_linux_test.go` opens real browsers for three tasks on invented sites and looks for ways
from one into another. It needs root, a database, `playwright-mcp` and Chromium, so it is skipped in CI, and so is
`server/sharedbrowser_input_chromium_linux_test.go` (the tools work, pages stay in the scope, runs take
turns) and `server/sharedbrowser_udp_chromium_linux_test.go`. Run them in the image:

```
go test -race -c -o server.test ./server
ARTEX_TEST_CHROMIUM=<path of chrome> ARTEX_PG_DSN=<test database> ./server.test -test.v -test.run TestPoolChromium
```

## Clicks, forms and the sandbox

With `ARTEX_SANDBOX=required` two things keep a browser in the scope of its task:

- The **address** that an agent gives to a tool is checked before the call. Playwright MCP names an element of the
  page with `target` ("e12" or a selector), and text fields take any text, so those are not addresses for the tools
  in `browserPageTools` (`server/sharedbrowser_input.go`). An element written as an address, every `url`, and every
  tool that is not in the list are checked as before. Look at the list when Playwright MCP is updated.
- Where a click, a form, a redirect or a script of the page **leads to** is decided by the recording proxy of the
  task, for each connection.

Chromium's direct UDP is switched off in the shared browser (WebRTC, QUIC, mDNS), and it asks no DNS server itself.
A site that needs UDP for calls does not get it here.

The schema that agents see has no file names, which are always refused, and nothing is required that has a default.

Files cannot be uploaded: they would come from the disk of the panel. A file chooser of a page is cancelled, the
answer of the call says so, and the run goes on.

A click that opens a tab or a dialog is answered by Chromium only after Playwright has dealt with it. The CDP proxy
therefore passes commands on without waiting for the reply before. Each tab gets focus emulation, or a click on a
tab behind another one would time out.

## Lines about a GPU in the log

Chromium looks for a graphics card and reports "vkCreateInstance failed" and the like as errors. A headless browser
now starts with `--disable-gpu`: pages look the same to the byte, as there is no card anyway. Such a line is logged
as a warning if it still comes.

## Sites that only have http

Chromium 159 shows a warning page instead of a public site without https. The shared browser now starts
with the two flags that Playwright uses to turn that off.

## Going back

Set the places to 1 on the Browser page: one browser for all tasks as before,
with nothing else to do and no other image.

To start the image before this change, give it the profiles as well. Their files
belong to the users of the single browsers (30000 and up), and the older panel
hands over only the folder of a profile, not what is in it. Its browser then
starts, but cannot read the saved sign-ins or write new ones. With the panel
stopped, as root on the data folder:

```sh
find <data>/browser-profiles -mindepth 1 -exec chown -h 10001:10001 {} +
```

10001 is the user of the agents (`[exec] agent processes run as uid …` in the
log). The folder `browser-profiles` itself stays with root. Coming back to this
version needs nothing: it takes each profile over when the browser starts. The
two settings stay in the table `settings`, where the older panel does not read
them.
