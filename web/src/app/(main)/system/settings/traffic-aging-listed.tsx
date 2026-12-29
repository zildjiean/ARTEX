"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { TrafficAgingListed } from "@/lib/types";

const PAGE = 100;

// TrafficAgingListedDialog shows what a later run will delete.
export function TrafficAgingListedDialog({
  hours,
  noRoom,
  onClose,
}: {
  hours: number;
  noRoom: boolean;
  onClose: () => void;
}) {
  const [rows, setRows] = React.useState<TrafficAgingListed[] | null>(null);
  const [error, setError] = React.useState("");
  const [shown, setShown] = React.useState(PAGE);
  React.useEffect(() => {
    api
      .trafficAgingListed()
      .then(setRows)
      .catch((e) => setError((e as Error).message));
  }, []);
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="flex max-h-[90vh] flex-col sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t("Listed for deletion")}</DialogTitle>
          <DialogDescription>
            {t(
              "The first run at least {hours} hours after the listing deletes these, unless something needs them by then. The hours count only while ARTEX runs.",
              { hours },
            )}
            {noRoom &&
              ` ${t("The disk has too little room for the new full-text index. Until there is more, a run deletes none of them that is still in the old one.")}`}
          </DialogDescription>
        </DialogHeader>
        {error && (
          <p className="text-destructive text-xs" role="alert">
            {error}
          </p>
        )}
        <div className="min-h-0 flex-1 overflow-auto rounded-md border">
          <Table aria-label={t("Listed for deletion")}>
            <TableHeader>
              <TableRow>
                <TableHead>{t("Host")}</TableHead>
                <TableHead className="text-right">{t("Requests")}</TableHead>
                <TableHead>{t("Listed")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(rows ?? []).slice(0, shown).map((r) => (
                <TableRow key={r.host}>
                  <TableCell className="min-w-32 whitespace-normal break-all font-mono text-xs">{r.host}</TableCell>
                  <TableCell className="text-right text-xs tabular-nums">{r.requests.toLocaleString()}</TableCell>
                  <TableCell className="whitespace-normal text-xs">
                    {formatShortDateTime(r.listed_at, { seconds: false })}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
        {(rows?.length ?? 0) > shown && (
          <Button variant="ghost" size="sm" onClick={() => setShown(shown + PAGE)}>
            {t("Show more ({count} left)", { count: (rows?.length ?? 0) - shown })}
          </Button>
        )}
      </DialogContent>
    </Dialog>
  );
}
