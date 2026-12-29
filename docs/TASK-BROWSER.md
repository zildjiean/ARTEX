# Task option "Use browser"

Off by default. Only a task with it on gets the shared browser (Function → Browser). For every other task,
and for chats and retests, nothing changes: they run as on a server without the shared browser.

## What has to be set on the server

1. `ARTEX_SHARED_BROWSER=true` in `.env`, then restart the panel. `docker-compose.yml` passes it on.
2. The MCP server `browser` (Playwright MCP). It is seeded but **off, and no agent sees it**: turn it on under
   Function → MCP, and make it visible to the Worker under Function → Agent.
3. With `ARTEX_SANDBOX=required`, the task needs its network target gate on, or the panel an egress proxy.
   Targets must be in the approved scope: every request of a page is checked, resources and redirects too.

The form of a new task and the task overview say so when 1 or 2 is missing.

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
