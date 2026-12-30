"use client";

import * as React from "react";

import Link from "next/link";

import { useQuery } from "@tanstack/react-query";
import { GlobeIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import type { SharedBrowserStatus } from "@/lib/types";

// The task option "Use browser": the shared browser goes only to tasks with it on,
// to one of them at a time. See server/sharedbrowser_tasks.go.

function useBrowserStatus(enabled: boolean, refetchInterval?: number) {
  return useQuery({
    queryKey: queryKeys.browserStatus(),
    queryFn: () => api.browserStatus(),
    enabled,
    refetchInterval,
  });
}

/** What is missing on the server, or "" when a task can use the browser. */
function setupProblem(status: SharedBrowserStatus | undefined): string {
  if (!status) return "";
  if (!status.enabled)
    return t("Not available: the shared browser is off on this server. Set ARTEX_SHARED_BROWSER=true and restart.");
  if (status.mcp_ready === false)
    return t(
      'Not available: the MCP server "browser" (Playwright MCP) is off, or no agent sees it. Turn it on under MCP and make it visible to the Worker.',
    );
  if (status.unguarded)
    return t(
      "Not available: traffic capture is off and the sandbox is not required, so block rules and the network target gate would not hold for what a page loads. Turn traffic capture on. ARTEX_SANDBOX=required lets it start too, but without traffic capture URL rules do not hold for what a page loads.",
    );
  return "";
}

const taskHref = (id: string) => `/function/tasks/detail?id=${encodeURIComponent(id)}`;

export function BrowserTaskLink({ task }: { task: { id: string; name: string } }) {
  return (
    <Link prefetch={false} className="font-medium underline-offset-4 hover:underline" href={taskHref(task.id)}>
      #{task.id}
      {task.name && ` ${task.name}`}
    </Link>
  );
}

/** The switch in the form of a new task. */
export function TaskBrowserField({
  open,
  checked,
  onChange,
}: {
  open: boolean;
  checked: boolean;
  onChange: (on: boolean) => void;
}) {
  const problem = setupProblem(useBrowserStatus(open).data);
  return (
    <div className="grid gap-2">
      <div className="flex items-center gap-2">
        <Switch
          id="task-use-browser"
          aria-describedby="task-use-browser-note"
          checked={checked}
          onCheckedChange={onChange}
        />
        <Label htmlFor="task-use-browser">{t("Use browser")}</Label>
      </div>
      <p id="task-use-browser-note" className="text-muted-foreground text-xs">
        {t(
          "Off by default. While on, agents of this task open pages in the shared browser, which you can watch and take over. One task has the browser at a time; others go on without it. With the network target gate on, block rules also hold for what a page loads; rules on a URL only while traffic capture is on. You can change this later on the task overview.",
        )}
      </p>
      {problem && <p className="text-amber-800 text-xs dark:text-amber-300">{problem}</p>}
    </div>
  );
}

/** The switch on the overview of a task, with who has the browser now. */
export function TaskBrowserCard({ taskId, stored, finished }: { taskId: string; stored?: boolean; finished: boolean }) {
  // The answer of the last change, until the task is read again with the same value.
  const [saved, setSaved] = React.useState<boolean | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const on = saved ?? stored;
  const { data: status } = useBrowserStatus(true, on && !finished ? 10_000 : undefined);
  const problem = setupProblem(status);
  const has = status?.task?.id === taskId;
  const waits = status?.waiting_tasks?.some((w) => w.id === taskId) ?? false;

  React.useEffect(() => {
    if (saved !== null && saved === stored) setSaved(null);
  }, [saved, stored]);

  async function change(next: boolean) {
    setBusy(true);
    setError("");
    try {
      setSaved((await api.setTaskUseBrowser(taskId, next)).use_browser === true);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  let note: React.ReactNode = t("Off: agents of this task get no shared browser.");
  if (on) note = t("On: the next agent run of this task that finds the browser free gets it.");
  if (on && problem)
    note = null; // it says why no run gets it
  else if (on && has) note = t("The browser is open with the profile of this task.");
  else if (on && waits)
    note = status?.task ? (
      <>
        {t("Another task has the browser:")} <BrowserTaskLink task={status.task} />
      </>
    ) : (
      t("The browser is busy. A later run of this task gets it when it is free.")
    );

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <GlobeIcon className="size-4 text-sky-500" /> {t("Shared browser")}
          {on && has && !problem && <Badge variant="secondary">{t("Has the browser")}</Badge>}
          {on && waits && !problem && (
            <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-300">
              {t("Waiting for the browser")}
            </Badge>
          )}
          {on && status?.enabled && (
            <Link
              prefetch={false}
              className="ms-auto font-normal text-muted-foreground text-xs underline-offset-4 hover:underline"
              href="/function/browser"
            >
              {t("Open live view")}
            </Link>
          )}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-wrap items-center gap-2 text-sm">
        <Switch
          id={`task-use-browser-${taskId}`}
          aria-describedby={`task-use-browser-note-${taskId} task-use-browser-problem-${taskId}`}
          checked={on === true}
          disabled={busy || typeof on !== "boolean" || finished}
          onCheckedChange={(next) => void change(next)}
        />
        <label htmlFor={`task-use-browser-${taskId}`} className="cursor-pointer font-medium">
          {t("Use browser")}
        </label>
        <span id={`task-use-browser-note-${taskId}`} className="text-muted-foreground text-xs">
          {note}
        </span>
        {problem && (
          <span id={`task-use-browser-problem-${taskId}`} className="w-full text-amber-800 text-xs dark:text-amber-300">
            {problem}
          </span>
        )}
        {error && (
          <span role="alert" className="w-full text-red-600 text-xs dark:text-red-400">
            {error}
          </span>
        )}
      </CardContent>
    </Card>
  );
}
