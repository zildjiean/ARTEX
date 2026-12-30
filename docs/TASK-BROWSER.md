# Task option "Use browser"

Off by default. Only a task with it on gets the shared browser (Function → Browser). For every other task,
and for chats and retests, nothing changes: they run as on a server without the shared browser.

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

## One task at a time

There is one browser, with one profile per task. A task has it while one of its runs drives it, and for
90 seconds after the last browser call or after a run got it. The operator holds it with "Take over".

A run of another task that starts meanwhile goes on without the shared browser: with the sandbox required
it gets no browser tools, otherwise a private headless browser. The task is shown as waiting, on its
overview and on the Browser page, and its next run that finds the browser free gets it. When the browser
goes to another task, Chromium restarts with the other profile.

Turning the option off takes effect at the next browser call. A task made by an agent (`spawn_task`) has it off.

## Memory

Measured with Chrome for Testing 159 of the ARTEX image, headless, one tab (proportional memory of all its
processes): about 400 MB with a small page, 480 MB with a page that fills a 1920 × 2000 canvas. Real sites
with much script need more. The Playwright MCP process of a run comes on top. There is one browser however
many tasks have the option on. It keeps running after its task ended, until another task gets it or the
panel stops.

## Sites that only have http

Chromium 159 shows a warning page instead of a public site without https. The shared browser now starts
with the two flags that Playwright uses to turn that off.
