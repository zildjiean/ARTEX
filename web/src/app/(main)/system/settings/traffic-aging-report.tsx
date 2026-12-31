"use client";

import * as React from "react";

import Link from "next/link";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes, formatDurationMs, formatShortDateTime } from "@/lib/format";
import type {
  TrafficAging,
  TrafficAgingConfig,
  TrafficAgingForecast,
  TrafficAgingHolder,
  TrafficAgingReport,
  TrafficAgingRow,
} from "@/lib/types";

const PAGE = 100;

const actions: Record<TrafficAgingRow["action"], { label: string; className: string }> = {
  keep: { label: t("Unchanged"), className: "" },
  compress: { label: t("Compress"), className: "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-400" },
  delete: { label: t("Delete"), className: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400" },
};

export function RefLinks({ ids, path, limit = 5 }: { ids: number[]; path: string; limit?: number }) {
  return (
    <>
      {ids.slice(0, limit).map((id, i) => (
        <React.Fragment key={id}>
          {i > 0 && ", "}
          <Link className="underline underline-offset-2" href={`${path}?id=${id}&tab=overview`}>
            #{id}
          </Link>
        </React.Fragment>
      ))}
      {ids.length > limit && ` +${ids.length - limit}`}
    </>
  );
}

const holderNames: Record<TrafficAgingHolder["kind"], (id: string) => string> = {
  task: (id) => t("task {id}", { id }),
  chat: (id) => t("chat {id}", { id }),
  retest: (id) => t("retest of finding {id}", { id }),
  trigger: (id) => t("agent trigger {id}", { id }),
  rule: (id) => t("traffic rule {id}", { id }),
};

function holderList(holders: TrafficAgingHolder[], limit = 5) {
  const names = holders.slice(0, limit).map((h) => holderNames[h.kind](`#${h.id}`));
  return names.join(", ") + (holders.length > limit ? ` +${holders.length - limit}` : "");
}

function HolderLinks({ holders }: { holders: TrafficAgingHolder[] }) {
  return holders.map((h, i) => (
    <React.Fragment key={`${h.kind}${h.id}`}>
      {i > 0 && ", "}
      {h.kind === "task" || h.kind === "retest" ? (
        <Link
          className="underline underline-offset-2"
          href={`/function/${h.kind === "task" ? "tasks" : "findings"}/detail?id=${h.id}&tab=overview`}
        >
          {holderList([h])}
        </Link>
      ) : (
        holderList([h])
      )}
    </React.Fragment>
  ));
}

// workText is how long some work takes, as far as that is known.
export function workText({ seconds, measured }: TrafficAgingForecast, nights: number): string {
  const duration = formatDurationMs(seconds * 1000);
  const time = !nights
    ? t("about {duration} of work", { duration })
    : nights > 1
      ? t("about {duration} of work, spread over {nights} daily time windows", { duration, nights })
      : t("about {duration} of work, within one daily time window", { duration });
  return measured ? time : `${time} (${t("a first guess, the speed is measured during a run")})`;
}

// nightsFor counts the daily windows that some work fills.
function nightsFor(seconds: number, { from, to }: Pick<TrafficAgingConfig, "from" | "to">): number {
  const minutes = (v: string) => Number(v.slice(0, 2)) * 60 + Number(v.slice(3));
  const window = (minutes(to) - minutes(from) + 1440) % 1440;
  return window > 0 ? Math.ceil(seconds / 60 / window) : 0;
}

// NoRoomNote: what a run leaves undone on a disk that is too small.
export function NoRoomNote({ needs, free, reserve }: { needs: number; free: number; reserve: number }) {
  return (
    <p className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs" role="alert">
      {t(
        "The disk is too small to rebuild the full-text index: that needs about {needs} meanwhile, {free} is free, and {reserve} of it must stay free. Until there is more room a run only compresses. It does not replace the index and deletes nothing that is still in it.",
        { needs: formatBytes(needs), free: formatBytes(free), reserve: formatBytes(reserve) },
      )}
    </p>
  );
}

// RoomAndTime is what a person should know before a large file is begun. window is the one in
// the form, which may be newer than the dry run.
export function RoomAndTime({
  report,
  window,
  noRoom = report.no_room,
}: {
  report: TrafficAgingReport;
  window?: TrafficAgingConfig | null;
  noRoom?: boolean;
}) {
  return (
    <>
      {!!report.work?.seconds && (
        <p className="text-muted-foreground text-xs">
          {t("Time needed: {time}. Work that does not fit goes on in the next window where it stopped.", {
            time: workText(report.work, window ? nightsFor(report.work.seconds, window) : report.nights),
          })}
        </p>
      )}
      {noRoom && report.no_room && (
        <NoRoomNote needs={report.temp_bytes} free={report.file.disk_free} reserve={report.reserve} />
      )}
    </>
  );
}

// BlockedNote says how much goes as soon as the last of what holds back every deletion is
// settled. A dry run that says "0 to delete" would hide it.
export function BlockedNote({ report }: { report: TrafficAgingReport }) {
  if (!report.blocked_requests) return null;
  const { unscoped, unclear, unplaced } = report;
  return (
    <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-700 text-xs dark:text-amber-400">
      <p className="tabular-nums">
        {t(
          "{requests} requests on {hosts} hosts are past the limit and held only by what is named here. They will be deleted once all of it is settled:",
          { requests: report.blocked_requests.toLocaleString(), hosts: report.blocked_hosts.toLocaleString() },
        )}
      </p>
      <ul className="mt-1 list-disc ps-4">
        {!!unscoped?.length && (
          <li>
            {t("Unfinished tasks without a scope set by a person. Settled by such a scope, or when they end")}:{" "}
            <RefLinks ids={unscoped} path="/function/tasks/detail" limit={20} />
          </li>
        )}
        {!!unclear?.length && (
          <li>
            {t(
              "Work that may name a host ARTEX cannot read. Settled when the name is corrected or removed; for a task that waits for its target also by a scope set by a person, or when it ends",
            )}
            : <HolderLinks holders={unclear.slice(0, 20)} />
            {unclear.length > 20 && ` +${unclear.length - 20}`}
          </li>
        )}
        {!!unplaced?.length && (
          <li>
            {t(
              "Findings without bound traffic that lead to no recorded host. Closing one is not enough: bind its traffic, or choose “Allow deletion” in the table of the dry run",
            )}
            : <RefLinks ids={unplaced} path="/function/findings/detail" limit={20} />
          </li>
        )}
      </ul>
    </div>
  );
}

const findingsOf = (row: TrafficAgingRow, report: TrafficAgingReport) =>
  report.finding_lists?.[row.finding_list - 1] ?? [];

function Why({ row, report }: { row: TrafficAgingRow; report: TrafficAgingReport }) {
  const next = row.next ? formatShortDateTime(row.next * 1000, { seconds: false, year: true }) : "";
  switch (row.reason) {
    case "no_task":
      return t("Belongs to no known task. It is never touched.");
    case "task_active":
      return t("A task that uses this host is not finished.");
    case "not_due":
      return row.action === "keep"
        ? t("Compressed from {time}", { time: next })
        : t("Deleted from {time}", { time: next });
    case "finding":
      return (
        <>
          {t("Not deleted: findings that may need this traffic and have none bound here")}{" "}
          <RefLinks ids={findingsOf(row, report)} path="/function/findings/detail" />
        </>
      );
    case "named":
      return t("Not deleted: unfinished or recent work names it or its domain ({work})", {
        work: holderList(report.holder_lists?.[row.holder_list - 1] ?? []),
      });
    case "unclear":
      return (
        <>
          {t("Not deleted: it is not clear whether unfinished or recent work needs this host, see above.")}
          {!!report.unscoped?.length && (
            <>
              {" "}
              {t("Held up by the tasks:")} <RefLinks ids={report.unscoped} path="/function/tasks/detail" />
            </>
          )}
        </>
      );
    case "derived":
      return t(
        "Not deleted: no task named this host, only a domain above it or an address that ARTEX found by itself.",
      );
    case "clock":
      return t("Not deleted: the clocks contradict each other, see above.");
    case "unplaced":
      return t("Not deleted: a finding without bound traffic leads to no recorded host, see above.");
    default:
      return [
        row.listed
          ? t("Listed for deletion on {time}", {
              time: formatShortDateTime(row.listed * 1000, { seconds: false, year: true }),
            })
          : t("The next run lists it, a later one deletes it"),
        row.bound > 0 && t("{count} requests stay as evidence", { count: row.bound.toLocaleString() }),
      ]
        .filter(Boolean)
        .join(" · ");
  }
}

// TrafficAgingReportDialog is the table of the last dry run. A person can confirm here
// that the traffic of a host may go although a finding has none bound.
export function TrafficAgingReportDialog({
  open,
  onOpenChange,
  report,
  onReleased,
  busy,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  report: TrafficAgingReport;
  onReleased: (next: TrafficAging) => void;
  busy: boolean;
}) {
  const [filter, setFilter] = React.useState("");
  const [shown, setShown] = React.useState(PAGE);
  const [asking, setAsking] = React.useState<string | null>(null);
  const [sending, setSending] = React.useState(false);
  const unplaced = report.unplaced ?? [];
  const unscoped = report.unscoped ?? [];
  const waiting = report.waiting ?? [];
  const unclear = (report.unclear ?? []).filter((holder) => holder.kind !== "task" || !waiting.includes(holder.id));
  const rows = (report.rows ?? []).filter((r) => r.host.toLowerCase().includes(filter.trim().toLowerCase()));

  const release = (host: string, findings: number[]) => {
    setSending(true);
    api
      .releaseTrafficAging(host, findings)
      .then((next) => {
        onReleased(next);
        toast.success(t("Deletion confirmed"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => {
        setSending(false);
        setAsking(null);
      });
  };
  // The second click confirms, so one slip deletes nothing.
  const confirm = (host: string, findings: number[]) =>
    asking === host ? (
      <span className="inline-flex flex-wrap items-center gap-1">
        <span className="whitespace-normal text-xs">
          {t("For these findings:")} {findings.map((id) => `#${id}`).join(", ")}
        </span>
        <Button variant="destructive" size="sm" disabled={sending} onClick={() => release(host, findings)}>
          {t("Yes, it may be deleted")}
        </Button>
        <Button variant="ghost" size="sm" disabled={sending} onClick={() => setAsking(null)}>
          {t("Cancel")}
        </Button>
      </span>
    ) : (
      <Button variant="outline" size="sm" disabled={sending || busy} onClick={() => setAsking(host)}>
        {t("Allow deletion")}
      </Button>
    );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] flex-col overflow-y-auto sm:max-w-6xl">
        <DialogHeader>
          <DialogTitle>{t("Dry run of traffic retention")}</DialogTitle>
          <DialogDescription>
            {t(
              "What a run would do now with {pack} and {delete} days, counted {time}. Sizes are estimates from samples; the space is free after the run has returned it to the disk.",
              {
                pack: report.pack_days,
                delete: report.delete_days,
                time: formatShortDateTime(report.at * 1000, { seconds: false }),
              },
            )}
          </DialogDescription>
        </DialogHeader>
        <dl className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-5">
          {[
            [t("File now"), formatBytes(report.file.bytes)],
            [t("File after"), `≈ ${formatBytes(report.file_after)}`],
            [t("Full-text index now"), formatBytes(report.file.full_text)],
            [t("Needed meanwhile"), `≈ ${formatBytes(report.temp_bytes)}`],
            [t("Free on the disk"), report.file.disk_free < 0 ? "–" : formatBytes(report.file.disk_free)],
          ].map(([name, value]) => (
            <div key={name}>
              <dt className="text-muted-foreground text-xs">{name}</dt>
              <dd className="font-medium tabular-nums">{value}</dd>
            </div>
          ))}
        </dl>
        <RoomAndTime report={report} />
        {report.clock && (
          <p className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs">
            {t(
              "The clocks of the server, of PostgreSQL and of the newest traffic contradict each other. Nothing is deleted until they agree.",
            )}
          </p>
        )}
        {report.jump && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs">
            {t(
              "The server clock went from {from} to {to}: it was changed, or ARTEX was off in between. Check the time before you rely on this table.",
              {
                from: formatShortDateTime(report.jump.from * 1000, { seconds: false, year: true }),
                to: formatShortDateTime(report.jump.to * 1000, { seconds: false, year: true }),
              },
            )}
          </p>
        )}
        {unscoped.length > 0 && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs">
            {unscoped.length === 1
              ? t("Nothing is deleted, because one unfinished task has no scope set by a person:")
              : t("Nothing is deleted, because {count} unfinished tasks have no scope set by a person:", {
                  count: unscoped.length,
                })}{" "}
            <RefLinks ids={unscoped} path="/function/tasks/detail" limit={unscoped.length} />.{" "}
            {t(
              "Add a scope by hand under Overview, wait until the task ends, or delete it. A keyword is not enough. A scope or a company rule that an agent entered, and a company rule from before this version, count once you add the same one yourself.",
            )}
          </p>
        )}
        {waiting.length > 0 && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs">
            {t(
              "Nothing is deleted, because the text of a task that waits for its target does not say clearly which host it is about:",
            )}{" "}
            <RefLinks ids={waiting} path="/function/tasks/detail" limit={waiting.length} />.{" "}
            {t("Add a scope by hand under Overview, or delete the task.")}
          </p>
        )}
        {unclear.length > 0 && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs">
            {t("Nothing is deleted, because ARTEX cannot tell which host is meant here:")}{" "}
            <HolderLinks holders={unclear} />.{" "}
            {t(
              "Look for a name, an address or a rule pattern that is incomplete, and correct or remove it. Finished work holds until it is older than the days for deletion.",
            )}
          </p>
        )}
        {unplaced.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs">
            <span>
              {t("Findings without bound traffic that lead to no recorded host. They hold back every deletion:")}{" "}
              <RefLinks ids={unplaced} path="/function/findings/detail" />
            </span>
            {confirm("", unplaced)}
          </div>
        )}
        <BlockedNote report={report} />
        <Input
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder={t("Filter by host")}
          aria-label={t("Filter by host")}
          className="max-w-xs"
        />
        <div className="min-h-64 flex-1 overflow-auto rounded-md border [&>[data-slot=table-container]]:overflow-visible">
          <Table aria-label={t("Dry run of traffic retention")}>
            <TableHeader className="sticky top-0 z-10 bg-background">
              <TableRow>
                <TableHead>{t("Host")}</TableHead>
                <TableHead>{t("Tasks")}</TableHead>
                <TableHead className="text-end">{t("Requests")}</TableHead>
                <TableHead className="text-end">{t("Size now")}</TableHead>
                <TableHead className="text-end">{t("Size after")}</TableHead>
                <TableHead>{t("What happens")}</TableHead>
                <TableHead>{t("Why")}</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.slice(0, shown).map((r) => (
                <TableRow key={r.host}>
                  <TableCell className="min-w-40 max-w-64 whitespace-normal break-all font-mono text-xs">
                    {r.host}
                  </TableCell>
                  <TableCell
                    className="max-w-48 truncate text-xs"
                    title={(r.tasks ?? []).map((x) => `#${x.id} ${x.name}`).join("\n")}
                  >
                    {(r.tasks ?? []).map((x) => `#${x.id}`).join(", ") || "–"}
                    {r.task_count > (r.tasks ?? []).length && ` +${r.task_count - (r.tasks ?? []).length}`}
                  </TableCell>
                  <TableCell className="text-end text-xs tabular-nums">{r.requests.toLocaleString()}</TableCell>
                  <TableCell className="text-end text-xs tabular-nums">{formatBytes(r.bytes_now)}</TableCell>
                  <TableCell className="text-end text-xs tabular-nums">{formatBytes(r.bytes_after)}</TableCell>
                  <TableCell>
                    <Badge variant="outline" className={actions[r.action].className}>
                      {actions[r.action].label}
                    </Badge>
                  </TableCell>
                  <TableCell className="min-w-64 whitespace-normal text-muted-foreground text-xs">
                    <Why row={r} report={report} />
                  </TableCell>
                  <TableCell className="text-end">
                    {r.reason === "finding" && confirm(r.host, findingsOf(r, report))}
                  </TableCell>
                </TableRow>
              ))}
              {rows.length === 0 && (
                <TableRow>
                  <TableCell colSpan={8} className="py-8 text-center text-muted-foreground text-sm">
                    {t("No matching host.")}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </div>
        {rows.length > shown && (
          <Button variant="ghost" size="sm" onClick={() => setShown(shown + PAGE)}>
            {t("Show more ({count} left)", { count: rows.length - shown })}
          </Button>
        )}
      </DialogContent>
    </Dialog>
  );
}
