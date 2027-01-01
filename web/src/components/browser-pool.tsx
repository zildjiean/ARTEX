"use client";

import * as React from "react";

import Link from "next/link";

import { BotIcon, ClockIcon, GlobeIcon, HandIcon, Loader2Icon, ShieldAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import type { SharedBrowserStatus, TaskBrowser } from "@/lib/types";
import { cn } from "@/lib/utils";

// The browsers of all tasks on Function → Browser: who has one, who drives it, who
// waits, and the limits. See server/browserpool.go.

const MB = 1024 * 1024;

const taskHref = (id: string) => `/function/tasks/detail?id=${encodeURIComponent(id)}`;

export function BrowserTaskLink({ task }: { task: { id: string; name: string } }) {
  return (
    <Link prefetch={false} className="font-medium underline-offset-4 hover:underline" href={taskHref(task.id)}>
      #{task.id}
      {task.name && ` ${task.name}`}
    </Link>
  );
}

export function browserClock(at: string | undefined): string {
  const date = new Date(at ?? "");
  if (Number.isNaN(date.getTime())) return "";
  const today = date.toDateString() === new Date().toDateString();
  return date.toLocaleString(intlLocale, {
    ...(today ? {} : { day: "numeric", month: "short" }),
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function BrowserDriver({ browser }: { browser: TaskBrowser }) {
  const at = browserClock(browser.since);
  if (browser.starting)
    return (
      <Badge variant="outline" className="gap-1">
        <Loader2Icon className="size-3 animate-spin" />
        {t("Starting…")}
      </Badge>
    );
  if (browser.operator)
    return (
      <Badge className="gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-300">
        <HandIcon className="size-3" />
        {at ? t("A person has control since {time}", { time: at }) : t("A person has control")}
      </Badge>
    );
  if (browser.agent)
    return (
      <Badge variant="secondary" className="h-auto max-w-full gap-1 whitespace-normal text-start">
        <BotIcon className="size-3 shrink-0" />
        {at
          ? t("Driven by {agent} since {time}", { agent: browser.agent, time: at })
          : t("Agent driving: {agent}", { agent: browser.agent })}
      </Badge>
    );
  return <Badge variant="outline">{t("Idle since {time}", { time: browserClock(browser.last_use) })}</Badge>;
}

function BrowserRow({
  browser,
  selected,
  onSelect,
}: {
  browser: TaskBrowser;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <li
      className={cn(
        "flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border px-3 py-2",
        selected && "border-primary/50 bg-muted/50",
      )}
    >
      <span className="min-w-0 break-words">
        {browser.task ? <BrowserTaskLink task={browser.task} /> : t("Without a task")}
      </span>
      <BrowserDriver browser={browser} />
      {browser.captcha && (
        <Badge variant="outline" className="gap-1 border-amber-500/50 text-amber-700 dark:text-amber-300">
          <ShieldAlertIcon className="size-3" />
          {t("Human check")}
        </Badge>
      )}
      <span className="ms-auto text-muted-foreground text-xs tabular-nums">
        {browser.memory_mb > 0 && t("Memory: {size}", { size: formatBytes(browser.memory_mb * MB) })}
      </span>
      <Button
        size="sm"
        variant={selected ? "secondary" : "outline"}
        className="h-7"
        aria-pressed={selected}
        onClick={onSelect}
      >
        {selected ? t("On view") : t("View")}
      </Button>
    </li>
  );
}

/** All open browsers, and below them the tasks that wait for one. */
export function BrowserList({
  pool,
  selected,
  onSelect,
}: {
  pool: SharedBrowserStatus;
  selected: string;
  onSelect: (browser: string) => void;
}) {
  const browsers = pool.browsers ?? [];
  const waiting = pool.waiting_tasks ?? [];
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <GlobeIcon className="size-4 text-sky-500" /> {t("Open browsers")}
          <Badge variant="outline" className="tabular-nums">
            {t("{used} of {places} in use", { used: browsers.length, places: pool.places ?? 1 })}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="grid gap-3 text-sm">
        {browsers.length > 0 ? (
          <ul className="grid gap-2">
            {browsers.map((b) => (
              <BrowserRow
                key={b.browser}
                browser={b}
                selected={b.browser === selected}
                onSelect={() => onSelect(b.browser)}
              />
            ))}
          </ul>
        ) : (
          <p className="text-muted-foreground">
            {t("No browser is open. One starts when an agent of a task with the browser on needs it.")}
          </p>
        )}
        {waiting.length > 0 && (
          <div className="grid gap-1.5">
            <h3 className="flex items-center gap-1.5 font-medium">
              <ClockIcon className="size-3.5 text-amber-600 dark:text-amber-400" />
              {t("Waiting for a browser")}
            </h3>
            <ol className="grid gap-1">
              {waiting.map((task) => (
                <li key={task.id} className="flex flex-wrap items-baseline gap-x-2">
                  <BrowserTaskLink task={task} />
                  <span className="text-muted-foreground text-xs">
                    {t("since {time}", { time: browserClock(task.since) })} ·{" "}
                    {task.reason === "memory" ? t("too little free memory") : t("all browsers are in use")}
                  </span>
                </li>
              ))}
            </ol>
          </div>
        )}
        {pool.low_memory && (
          <p className="text-amber-800 text-xs dark:text-amber-300">
            {t(
              "No new browser starts now: the server has {free} of free memory and keeps {limit} free. Waiting tasks get one when there is more.",
              { free: formatBytes((pool.free_mb ?? 0) * MB), limit: formatBytes((pool.min_free_mb ?? 0) * MB) },
            )}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

/** How many browsers, and how much memory stays free. In force at once. */
export function BrowserSettings({
  pool,
  onSaved,
}: {
  pool: SharedBrowserStatus;
  onSaved: (status: SharedBrowserStatus) => void;
}) {
  const max = pool.places_max ?? 10;
  // What is typed, until it is saved; then the stored numbers again.
  const [draft, setDraft] = React.useState<{ places?: string; free?: string }>({});
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const places = draft.places ?? String(pool.places_set ?? 1);
  const free = draft.free ?? String(pool.min_free_mb ?? 0);
  const changed = places !== String(pool.places_set ?? 1) || free !== String(pool.min_free_mb ?? 0);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      onSaved(await api.saveBrowserSettings({ places: Number(places), min_free_mb: Number(free) }));
      setDraft({});
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("Limits")}</CardTitle>
      </CardHeader>
      <CardContent className="text-sm">
        <form className="grid gap-3" onSubmit={(e) => void save(e)}>
          <div className="grid gap-1.5">
            <Label htmlFor="browser-places">{t("Browsers at the same time")}</Label>
            <Input
              id="browser-places"
              className="h-8 w-28"
              type="number"
              required
              min={1}
              max={max}
              step={1}
              value={places}
              aria-describedby="browser-places-note"
              onChange={(e) => setDraft((d) => ({ ...d, places: e.target.value }))}
            />
            <p id="browser-places-note" className="text-muted-foreground text-xs">
              {t("1 to {max}. A lower number ends no run: a browser too many closes when nobody uses it.", { max })}
            </p>
            {pool.only_one && (
              <p className="text-amber-800 text-xs dark:text-amber-300">
                {t(
                  "One browser only on this server: ARTEX does not run as root on Linux, so it cannot keep the browsers of several tasks apart.",
                )}
              </p>
            )}
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="browser-free">{t("Memory to keep free (MB)")}</Label>
            <Input
              id="browser-free"
              className="h-8 w-28"
              type="number"
              required
              min={0}
              step={1}
              value={free}
              aria-describedby="browser-free-note"
              onChange={(e) => setDraft((d) => ({ ...d, free: e.target.value }))}
            />
            <p id="browser-free-note" className="text-muted-foreground text-xs">
              {t(
                "Below this no new browser starts and the task waits. 0 turns it off; with one browser it does not apply.",
              )}{" "}
              {(pool.free_mb ?? -1) >= 0 && t("Free now: {size}", { size: formatBytes((pool.free_mb ?? 0) * MB) })}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" size="sm" className="h-8" disabled={busy || !changed}>
              {busy && <Loader2Icon className="size-3.5 animate-spin" />}
              {t("Save")}
            </Button>
            {error && (
              <span role="alert" className="text-red-600 text-xs dark:text-red-400">
                {error}
              </span>
            )}
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
