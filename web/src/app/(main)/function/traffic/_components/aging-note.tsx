"use client";

import { ArchiveIcon } from "lucide-react";

import { t } from "@/i18n";
import { formatShortDateTime } from "@/lib/format";
import type { TrafficAgingNote } from "@/lib/types";

// AgingNote says what this list cannot find. A search that runs into compressed
// traffic must not look like "nothing found".
export function AgingNote({ note, searching }: { note?: TrafficAgingNote | null; searching: boolean }) {
  if (!note || (!note.deleted && !note.unsearchable)) return null;
  const count = note.unsearchable.toLocaleString();
  return (
    <div
      role="note"
      className={
        searching && note.unsearchable
          ? "flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-700 text-xs dark:text-amber-400"
          : "flex items-start gap-2 rounded-md border px-3 py-2 text-muted-foreground text-xs"
      }
    >
      <ArchiveIcon className="mt-px size-3.5 shrink-0" />
      <div className="flex flex-col gap-1">
        {note.unsearchable > 0 && (
          <p>
            {note.more
              ? t(
                  "More than {count} older requests are compressed. Their text is not in the full-text search; find them by host, URL, method or status.",
                  { count },
                )
              : t(
                  "{count} older requests are compressed. Their text is not in the full-text search; find them by host, URL, method or status.",
                  { count },
                )}
          </p>
        )}
        {note.deleted > 0 && (
          <p>
            {t("{count} older requests were deleted by the traffic retention, last on {time}.", {
              count: note.deleted.toLocaleString(),
              time: formatShortDateTime(note.deleted_at * 1000, { seconds: false, year: true }),
            })}
          </p>
        )}
      </div>
    </div>
  );
}
