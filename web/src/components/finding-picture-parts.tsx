"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import type { FindingPicture, FindingSteps } from "@/lib/types";

// What the steps card and the picture window share.

export type FindingPicturesContext = {
  findingId: string;
  contextTask?: string;
  readOnly?: boolean;
  onSaved: (steps: FindingSteps) => void;
};

export function pictureTime(picture: FindingPicture): string {
  return new Date(picture.captured_at).toLocaleString(intlLocale);
}

export type PictureImage =
  | { status: "loading" }
  | { status: "ready"; url: string }
  | { status: "failed"; error: string };

/** Loads the original, or with `copy` the copy for masked reports. */
export function usePictureURL(
  picture: FindingPicture,
  findingId: string,
  contextTask?: string,
  copy = false,
): PictureImage {
  const [state, setState] = React.useState<PictureImage>({ status: "loading" });
  const { id, original_deleted_at: deleted, copy_sha256: copyHash } = picture;
  const mime = copy ? picture.copy_mime || "image/png" : picture.mime;
  // Another copy is another picture to load.
  const version = copy ? copyHash : "";
  React.useEffect(() => {
    if (copy ? !version : deleted) {
      setState({ status: "failed", error: t("The original was deleted.") });
      return;
    }
    const controller = new AbortController();
    let url = "";
    setState({ status: "loading" });
    api
      .findingPicture(findingId, id, mime, contextTask, controller.signal, copy)
      .then((blob) => {
        if (controller.signal.aborted) return;
        url = URL.createObjectURL(blob);
        setState({ status: "ready", url });
      })
      .catch((e: Error) => {
        if (!controller.signal.aborted) setState({ status: "failed", error: e.message });
      });
    return () => {
      controller.abort();
      if (url) URL.revokeObjectURL(url);
    };
  }, [findingId, id, mime, deleted, contextTask, copy, version]);
  return state;
}

export function pictureOrigin(picture: FindingPicture): string {
  return picture.source === "operator"
    ? t("Added by hand. ARTEX did not see the page.")
    : t("Taken by the server from the browser of the task. A picture does not verify a finding.");
}

export function PictureStateBadge({ picture }: { picture: FindingPicture }) {
  if (picture.state === "checked") return <Badge variant="secondary">{t("Checked")}</Badge>;
  if (picture.state === "unusable") return <Badge variant="outline">{t("Not usable for a report")}</Badge>;
  return (
    <Badge className="border-amber-500/40 bg-amber-500/15 text-amber-800 dark:text-amber-300" variant="outline">
      {t("Not checked")}
    </Badge>
  );
}

const day = (value: string) => new Date(value).toLocaleDateString(intlLocale);

/** Who decided and when, and how long the original stays. */
export function pictureHistory(picture: FindingPicture): string[] {
  const { state, reviewed_by: name, reviewed_at: at } = picture;
  const out: string[] = [];
  const time = at ? new Date(at).toLocaleString(intlLocale) : "";
  if (state === "checked") out.push(t("Checked by {name}, {time}", { name, time }));
  else if (state === "unusable") out.push(t("Not usable, says {name}, {time}", { name, time }));
  else {
    const days = Math.floor((Date.now() - new Date(picture.captured_at).getTime()) / 86_400_000);
    if (days > 0) out.push(t("Not checked for {days} days", { days }));
    if (name) out.push(t("Last changed by {name}, {time}", { name, time }));
  }
  if (picture.original_deleted_at) {
    out.push(t("Original deleted on {date}; the copy and the hash stay", { date: day(picture.original_deleted_at) }));
  } else if (picture.original_until) {
    out.push(t("Original goes on {date}", { date: day(picture.original_until) }));
  }
  return out;
}

export function PictureFacts({ picture }: { picture: FindingPicture }) {
  const facts: [string, string][] = [
    [t("Address"), picture.url],
    [t("Title"), picture.title],
    [t("HTTP status"), picture.http_status ? String(picture.http_status) : ""],
    [t("Account, as the agent says"), picture.role],
    [t("Time"), pictureTime(picture)],
    [t("Size"), `${picture.width} × ${picture.height}, ${formatBytes(picture.size)}`],
    [t("SHA-256 of the original"), picture.sha256],
    [t("SHA-256 of the copy"), picture.copy_sha256],
  ];
  return (
    <div className="flex min-w-0 flex-col gap-2">
      <ul className="flex flex-col gap-0.5 wrap-anywhere">
        {pictureHistory(picture).map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
      <dl className="grid min-w-0 grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-x-4 gap-y-1">
        {facts.map(([label, value]) =>
          value ? (
            <React.Fragment key={label}>
              <dt className="text-muted-foreground">{label}</dt>
              <dd className="wrap-anywhere min-w-0">{value}</dd>
            </React.Fragment>
          ) : null,
        )}
      </dl>
    </div>
  );
}
