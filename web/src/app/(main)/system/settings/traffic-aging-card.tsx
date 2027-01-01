"use client";

import * as React from "react";

import { ArchiveIcon, PlayIcon, ScanSearchIcon, TableIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ApiError } from "@/lib/api-fetch";
import { formatBytes, formatDurationMs, formatShortDateTime } from "@/lib/format";
import type { TrafficAging, TrafficAgingConfig, TrafficAgingProgress, TrafficAgingRun } from "@/lib/types";

import { TrafficAgingListedDialog } from "./traffic-aging-listed";
import {
  BlockedNote,
  NoRoomNote,
  RefLinks,
  RoomAndTime,
  TrafficAgingReportDialog,
  workText,
} from "./traffic-aging-report";

const phases: Record<string, string> = {
  compress: t("Compressing"),
  index: t("Building the new full-text index"),
  drop: t("Removing the old full-text index"),
  delete: t("Deleting"),
  shrink: t("Returning free space to the disk"),
};

const stops: Record<string, string> = {
  off: t("it was switched off"),
  window: t("the time window ended"),
  archive: t("a task is being archived or restored"),
  changes: t("findings or unfinished work changed all the time"),
  busy: t("the recorder or the evidence store was busy all the time"),
  disk: t("the disk is nearly full"),
  index_disk: t("the disk is too small for a new full-text index"),
  shutdown: t("ARTEX was stopped"),
  wal: t("a long read kept the database log from shrinking"),
};

const DAY_SECONDS = 86_400;

function progressText(p: TrafficAgingProgress, nights: number): string {
  const amount = (n: number) => (p.step === "drop" || p.step === "shrink" ? formatBytes(n) : n.toLocaleString());
  return [
    phases[p.step] ?? p.step,
    p.total > 0 &&
      t("{done} of {total} ({percent}%)", {
        done: amount(p.done),
        total: amount(p.total),
        percent: Math.floor((100 * p.done) / p.total),
      }),
    p.seconds > 0 && t("left: {time}", { time: workText(p, nights) }),
  ]
    .filter(Boolean)
    .join(" · ");
}

function RunSummary({ run, enabled, noRoom }: { run: TrafficAgingRun; enabled: boolean; noRoom: boolean }) {
  const ended = !run.error && !run.stopped;
  const took = formatDurationMs((run.finished - run.started) * 1000);
  return (
    <div className="flex flex-col gap-1 text-muted-foreground text-xs">
      <p>
        {t("Last run: {time}, took {duration}", {
          time: formatShortDateTime(run.started * 1000, { seconds: false }),
          duration: took,
        })}
        {" · "}
        {run.error
          ? t("failed, see the system log")
          : run.complete
            ? t("complete")
            : ended
              ? t("not complete: {count} hosts past the limit stay because of unfinished tasks", {
                  count: (run.held ?? 0).toLocaleString(),
                })
              : enabled
                ? t("stopped early: {reason}; it goes on in the next run", {
                    reason: stops[run.stopped] ?? run.stopped,
                  })
                : t("stopped early: {reason}", { reason: stops[run.stopped] ?? run.stopped })}
      </p>
      <p className="tabular-nums">
        {t("{packed} requests compressed, {deleted} deleted, file {before} → {after}", {
          packed: run.packed.toLocaleString(),
          deleted: run.deleted.toLocaleString(),
          before: formatBytes(run.file_before),
          after: formatBytes(run.file_after),
        })}
        {run.listed > 0 && ` · ${t("{count} hosts listed for deletion", { count: run.listed.toLocaleString() })}`}
      </p>
      {!!run.held_by?.length && (
        <p>
          {t("Held up by the tasks:")} <RefLinks ids={run.held_by} path="/function/tasks/detail" limit={20} />
          {(run.held_by_count ?? 0) > run.held_by.length && ` +${(run.held_by_count ?? 0) - run.held_by.length}`}
          {". "}
          {t(
            "To free the rest, finish or delete such a task, or add its hosts to its scope by hand. A confirmed target is no scope.",
          )}
        </p>
      )}
      {!ended && !run.index_needs && !!run.progress?.step && (
        <p className="tabular-nums">{t("It got to: {step}", { step: progressText(run.progress, run.nights) })}</p>
      )}
      {noRoom && !!run.index_needs && (
        <NoRoomNote needs={run.index_needs} free={run.disk_free ?? 0} reserve={run.reserve ?? 0} />
      )}
    </div>
  );
}

// TrafficAgingCard sets when the traffic of finished tasks is compressed and deleted.
// Nothing can be switched on before a dry run with the same days was made.
export function TrafficAgingCard() {
  const [data, setData] = React.useState<TrafficAging | null>(null);
  const [draft, setDraft] = React.useState<TrafficAgingConfig | null>(null);
  const [error, setError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [confirming, setConfirming] = React.useState(false);
  const [tableOpen, setTableOpen] = React.useState(false);
  const [listOpen, setListOpen] = React.useState(false);
  const have = React.useRef("");

  const accept = React.useCallback((next: TrafficAging) => {
    if (!next.same_report) have.current = next.report?.id ?? "";
    setData((old) => (next.same_report ? { ...next, report: old?.report } : next));
    setError("");
    setDraft((old) => old ?? next.config ?? null);
  }, []);
  const refresh = React.useCallback(
    () =>
      api
        .trafficAging(have.current)
        .then(accept)
        .catch((e) => setError((e as Error).message)),
    [accept],
  );
  React.useEffect(() => {
    void refresh();
  }, [refresh]);
  const busy = data?.busy ?? "";
  React.useEffect(() => {
    if (!busy) return;
    const timer = setInterval(() => void refresh(), 2000);
    return () => clearInterval(timer);
  }, [busy, refresh]);

  if (data && !data.available) return null;
  const { config, report } = data ?? {};
  const fits =
    !!report &&
    !!draft &&
    report.pack_days === draft.pack_days &&
    report.delete_days === draft.delete_days &&
    Date.now() / 1000 - report.at < DAY_SECONDS;
  const sameDays = config?.pack_days === draft?.pack_days && config?.delete_days === draft?.delete_days;
  const changed = !!config && !!draft && JSON.stringify(config) !== JSON.stringify(draft);

  // What is known last about the room on the disk: a run after the dry run knows better.
  const run = data?.last_run;
  const runIsNewer = !!run && run.finished >= (report?.at ?? 0);
  const noRoomInRun = runIsNewer && !!run?.index_needs;
  const noRoomInReport = !!report?.no_room && !noRoomInRun && !(runIsNewer && run && !run.error && !run.stopped);
  const noRoom = noRoomInRun || noRoomInReport;

  const act = (work: Promise<unknown>, done?: string) => {
    setSaving(true);
    work
      .then(() => {
        if (done) toast.success(done);
        return refresh();
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };
  const save = (enabled: boolean) => {
    if (!draft) return;
    const next = { ...draft, enabled };
    const work = async () => {
      try {
        const r = await api.setTrafficAging({ ...next, report_id: report?.id });
        accept(r);
        setDraft(r.config ?? next);
      } catch (e) {
        if ((e as Partial<ApiError>).status !== 409) throw e;
        const now = await api.trafficAging();
        if (now.config?.version === draft.version) throw e;
        accept(now);
        setDraft(now.config ?? null);
        throw new Error(
          t("the settings were changed elsewhere, for example in another tab. The present ones are shown now."),
        );
      }
    };
    act(work(), enabled ? t("Traffic retention is on") : t("Traffic retention saved"));
  };
  // Whatever the form says and however old this page is.
  const switchOff = () =>
    act(
      api.switchOffTrafficAging().then((r) => {
        accept(r);
        setDraft(r.config ?? null);
      }),
      t("Traffic retention is off"),
    );
  const days = (key: "pack_days" | "delete_days", label: string) => (
    <div className="flex items-center justify-between gap-4">
      <Label htmlFor={`aging-${key}`} className="font-normal text-muted-foreground text-sm">
        {label}
      </Label>
      <div className="flex items-center gap-2">
        <Input
          id={`aging-${key}`}
          type="number"
          min={1}
          max={3650}
          className="w-24 text-end tabular-nums"
          value={draft?.[key] || ""}
          disabled={!draft || saving || !!busy}
          onChange={(e) => draft && setDraft({ ...draft, [key]: Number(e.target.value) })}
        />
        <span className="text-muted-foreground text-sm">{t("days")}</span>
      </div>
    </div>
  );

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ArchiveIcon className="size-4" />
          {t("Traffic retention by task")}
        </CardTitle>
        <CardDescription>
          {t(
            "Compresses the captured traffic of finished tasks, later deletes it. Compressed traffic can be opened, listed and searched by URL, method and status, but its text is no longer in the full-text search. The days count from the end of the last task that uses a host. Evidence bound to a finding is never deleted, and a host keeps its traffic while a finding on it has none bound.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="aging-enabled" className="font-normal text-muted-foreground text-sm">
            {config?.enabled ? t("On · runs every day in the time window") : t("Off · nothing is changed or deleted")}
          </Label>
          <Switch
            id="aging-enabled"
            checked={config?.enabled ?? false}
            disabled={!draft || (!config?.enabled && (saving || !fits || !!busy))}
            onCheckedChange={(on) => (on ? setConfirming(true) : switchOff())}
          />
        </div>
        {days("pack_days", t("Compress after"))}
        {days("delete_days", t("Delete after"))}
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <span className="text-muted-foreground text-sm">{t("Daily time window")}</span>
          <div className="flex items-center gap-2">
            <Input
              type="time"
              aria-label={t("Window start")}
              className="w-36 md:w-32"
              value={draft?.from ?? ""}
              disabled={!draft || saving}
              onChange={(e) => draft && setDraft({ ...draft, from: e.target.value })}
            />
            <span className="text-muted-foreground">–</span>
            <Input
              type="time"
              aria-label={t("Window end")}
              className="w-36 md:w-32"
              value={draft?.to ?? ""}
              disabled={!draft || saving}
              onChange={(e) => draft && setDraft({ ...draft, to: e.target.value })}
            />
          </div>
        </div>
        {data && (
          <p className="text-muted-foreground text-xs">
            {t("Server time now: {time} ({zone}). Traffic file: {size}.", {
              time: data.server_time ?? "",
              zone: data.zone ?? "",
              size: formatBytes(data.file_bytes),
            })}
          </p>
        )}
        {error && (
          <p className="text-destructive text-xs" role="alert">
            {error}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={!draft || saving || !!busy}
            onClick={() => draft && act(api.previewTrafficAging(draft))}
          >
            <ScanSearchIcon data-icon="inline-start" />
            {t("Dry run")}
          </Button>
          {report && (
            <Button variant="outline" size="sm" onClick={() => setTableOpen(true)}>
              <TableIcon data-icon="inline-start" />
              {t("Show table")}
            </Button>
          )}
          {config?.enabled && (
            <Button
              variant="outline"
              size="sm"
              disabled={saving || !!busy || changed}
              onClick={() => act(api.runTrafficAging())}
            >
              <PlayIcon data-icon="inline-start" />
              {t("Run now")}
            </Button>
          )}
          {changed && (
            <Button
              size="sm"
              disabled={saving || !!busy || (config?.enabled && !sameDays && !fits)}
              onClick={() => save(!!config?.enabled)}
            >
              {t("Save")}
            </Button>
          )}
        </div>
        {busy && (
          <p className="text-muted-foreground text-xs tabular-nums" role="status">
            {busy === "preview"
              ? t("The dry run is counting. It changes nothing.")
              : `${t("A run is in progress.")} ${data?.progress?.step ? progressText(data.progress, data.nights ?? 0) : ""}`}
          </p>
        )}
        {data?.preview_error && !busy && (
          <p className="text-destructive text-xs" role="alert">
            {t("The dry run failed: {error}", { error: data.preview_error })}
          </p>
        )}
        {report && !busy && (
          <p className="text-muted-foreground text-xs tabular-nums">
            {t(
              "Dry run of {time}: {compress} hosts to compress, {delete} to delete, {keep} unchanged. File {before} → about {after}.",
              {
                time: formatShortDateTime(report.at * 1000, { seconds: false }),
                compress: report.hosts.compress ?? 0,
                delete: report.hosts.delete ?? 0,
                keep: report.hosts.keep ?? 0,
                before: formatBytes(report.file.bytes),
                after: formatBytes(report.file_after),
              },
            )}
            {runIsNewer && (run?.packed || run?.deleted) ? ` ${t("A run has worked on it since.")}` : ""}
          </p>
        )}
        {report && !busy && <RoomAndTime report={report} window={draft} noRoom={noRoomInReport} />}
        {report && !busy && <BlockedNote report={report} />}
        {!!data?.listed?.hosts && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs">
            <span className="tabular-nums">
              {t("Listed for deletion: {requests} requests on {hosts} hosts.", {
                requests: data.listed.requests.toLocaleString(),
                hosts: data.listed.hosts.toLocaleString(),
              })}{" "}
              {noRoom
                ? t(
                    "The disk has too little room for the new full-text index. Until there is more, a run deletes none of them that is still in the old one.",
                  )
                : t(
                    "The first run at least {hours} hours after the listing deletes them, unless something needs them by then.",
                    { hours: data.listed.wait_hours },
                  )}
            </span>
            <Button variant="outline" size="sm" onClick={() => setListOpen(true)}>
              {t("Show list")}
            </Button>
          </div>
        )}
        {draft && !fits && !busy && (!config?.enabled || !sameDays) && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-600 text-xs dark:text-amber-400">
            {t("Make a dry run with these days first and look at its table. Only then can this be switched on.")}
          </p>
        )}
        {data?.needs_dry_run && !busy && sameDays && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-600 text-xs dark:text-amber-400">
            {t(
              "Nothing is deleted until a new dry run with these days was made: the rules or the clock changed, or ARTEX was off for more than a day.",
            )}
          </p>
        )}
        {data?.last_run && <RunSummary run={data.last_run} enabled={!!config?.enabled} noRoom={noRoomInRun} />}
      </CardContent>
      {report && (
        <TrafficAgingReportDialog
          open={tableOpen}
          onOpenChange={setTableOpen}
          report={report}
          onReleased={accept}
          busy={!!busy}
        />
      )}
      {listOpen && (
        <TrafficAgingListedDialog
          hours={data?.listed?.wait_hours ?? 0}
          noRoom={noRoom}
          onClose={() => setListOpen(false)}
        />
      )}
      <AlertDialog open={confirming} onOpenChange={setConfirming}>
        <AlertDialogContent className="flex max-h-[calc(100dvh-2rem)] flex-col data-[size=default]:sm:max-w-lg">
          {/* Only this part scrolls: the buttons stay in sight however long the lists are. */}
          <div className="flex min-h-0 flex-col gap-4 overflow-y-auto">
            <AlertDialogHeader>
              <AlertDialogTitle>{t("Switch on traffic retention?")}</AlertDialogTitle>
              <AlertDialogDescription>
                {report &&
                  (noRoom
                    ? t(
                        "The disk has too little room for the new full-text index. Until there is more, a run only compresses: by the dry run {compress} requests. After that {delete} requests are deleted. Deleted traffic cannot be brought back.",
                        {
                          compress: (report.requests.compress ?? 0).toLocaleString(),
                          delete: (report.requests.delete ?? 0).toLocaleString(),
                        },
                      )
                    : t(
                        "By the dry run, {compress} requests are compressed and {delete} requests are deleted. The file goes from {before} to about {after}. Deleted traffic cannot be brought back.",
                        {
                          compress: (report.requests.compress ?? 0).toLocaleString(),
                          delete: (report.requests.delete ?? 0).toLocaleString(),
                          before: formatBytes(report.file.bytes),
                          after: formatBytes(report.file_after),
                        },
                      ))}
              </AlertDialogDescription>
            </AlertDialogHeader>
            {report && <RoomAndTime report={report} window={draft} noRoom={noRoom} />}
            {report && <BlockedNote report={report} />}
            <p className="text-muted-foreground text-xs">
              {noRoom
                ? t(
                    "A run lists first what it could delete. It is deleted at least {hours} hours later and once there is room, unless something needs it by then.",
                    { hours: data?.listed?.wait_hours ?? 0 },
                  )
                : t(
                    "A run lists first what it could delete. The first run at least {hours} hours later deletes it, unless something needs it by then.",
                    { hours: data?.listed?.wait_hours ?? 0 },
                  )}
            </p>
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => save(true)}>{t("Switch on")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
