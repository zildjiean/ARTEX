"use client";

import * as React from "react";

import { ImageOffIcon, Trash2Icon, TriangleAlertIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { PictureWindow } from "@/components/finding-picture-window";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import type { FindingPicture, FindingSteps, NoPictureReason } from "@/lib/types";

// Address and title of a picture come from the target, the account from the agent.
// They are shown as plain text, and an address is not a link.

/** The limits of the server (db/finding_pictures.go, server/finding_pictures.go). */
export const MAX_FINDING_PICTURES = 6;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

const WARNINGS: Record<string, string> = {
  out_of_scope: t("The address is outside the approved scope"),
  other_host: t("The address is not on an asset of this finding"),
  http_error: t("The page is an HTTP error"),
  status_unknown: t("The browser gave no HTTP status"),
  login_page: t("The page has a password field"),
  human_check: t("The page shows a human check"),
  page_longer: t("The page is longer than the picture"),
  not_linked: t("Not linked to traffic"),
};

const NO_PICTURE: Record<NoPictureReason, { title: string; text: string }> = {
  changes_data: {
    title: t("No picture: the proof changes data."),
    text: t("ARTEX does not send such a request again for a picture. The linked traffic is the evidence."),
  },
  browser_off: {
    title: t("No picture: the task does not use the browser."),
    text: t('"Use browser" is off in the task, so there was no page to take a picture of.'),
  },
  not_taken: {
    title: t("No picture was taken."),
    text: t("The agent took no picture while it proved this finding. The linked traffic is the evidence."),
  },
};

export function pictureTime(picture: FindingPicture): string {
  return new Date(picture.captured_at).toLocaleString(intlLocale);
}

export type FindingPicturesContext = {
  findingId: string;
  contextTask?: string;
  readOnly?: boolean;
  onSaved: (steps: FindingSteps) => void;
};

export function NoPictureReasonBox({ reason }: { reason: NoPictureReason }) {
  const { title, text } = NO_PICTURE[reason] ?? NO_PICTURE.not_taken;
  return (
    <div className="flex gap-3 rounded-md border p-3 text-sm">
      <ImageOffIcon className="mt-0.5 size-4 shrink-0" />
      <div className="flex min-w-0 flex-col gap-1">
        <p className="font-medium">{title}</p>
        <p className="text-muted-foreground">{text}</p>
      </div>
    </div>
  );
}

export function UncheckedPicturesNote({ pictures }: { pictures: FindingPicture[] }) {
  const count = pictures.filter((p) => p.state === "open").length;
  if (count === 0) return null;
  return (
    <div className="flex gap-3 rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-sm">
      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-amber-700 dark:text-amber-400" />
      <p>
        <span className="font-medium">{t("Pictures not checked: {count}.", { count })}</span>{" "}
        {t("They stay in ARTEX and are left out of every report.")}
      </p>
    </div>
  );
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
function pictureHistory(picture: FindingPicture): string[] {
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

/** One picture with what the server knows about it. `number` is its place in the card. */
export function PictureFigure({
  picture,
  number,
  context,
}: {
  picture: FindingPicture;
  number: number;
  context: FindingPicturesContext;
}) {
  const [open, setOpen] = React.useState(false);
  // A checked picture is shown as a masked report will show it.
  const showCopy = picture.copy_sha256 !== "" && (picture.state === "checked" || !!picture.original_deleted_at);
  const image = usePictureURL(picture, context.findingId, context.contextTask, showCopy);
  const name = t("Picture {n}", { n: number });
  return (
    <figure className="flex min-w-0 flex-col gap-2">
      {image.status === "ready" ? (
        <button
          type="button"
          className="overflow-hidden rounded-md border bg-muted/30 focus-visible:outline-2 focus-visible:outline-ring"
          aria-label={t("Open picture {n}", { n: number })}
          onClick={() => setOpen(true)}
        >
          {/* biome-ignore lint/performance/noImgElement: an object URL of stored evidence, not a static asset. */}
          <img src={image.url} alt={name} className="max-h-72 w-full object-cover object-top" />
        </button>
      ) : image.status === "loading" ? (
        <Skeleton className="h-48 w-full" />
      ) : (
        <p className="rounded-md border p-3 text-muted-foreground text-sm">
          {t("The picture could not be loaded: {error}", { error: image.error })}
        </p>
      )}
      <figcaption className="flex flex-col gap-1.5 text-sm">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="me-auto text-muted-foreground">
            {name} · <time dateTime={picture.captured_at}>{pictureTime(picture)}</time>
          </span>
          {picture.source === "operator" ? <Badge variant="outline">{t("Added by hand")}</Badge> : null}
          {picture.evidence ? (
            <Badge variant="outline">{t("Evidence #{id}", { id: picture.evidence.id })}</Badge>
          ) : null}
          <PictureStateBadge picture={picture} />
          {!context.readOnly && picture.state === "open" && image.status === "ready" ? (
            <Button variant="outline" size="sm" onClick={() => setOpen(true)}>
              {t("Check picture")}
            </Button>
          ) : null}
          {context.readOnly ? null : <DeletePictureButton picture={picture} number={number} context={context} />}
        </div>
        {showCopy ? <p className="text-xs">{t("This is the copy for a masked report.")}</p> : null}
        <ul className="flex flex-col gap-0.5 text-muted-foreground text-xs wrap-anywhere">
          {pictureHistory(picture).map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        {picture.warnings.length > 0 ? (
          <ul className="flex flex-col gap-0.5 text-amber-800 text-xs dark:text-amber-300">
            {picture.warnings.map((code) => (
              <li key={code}>{WARNINGS[code] ?? code}</li>
            ))}
          </ul>
        ) : null}
      </figcaption>
      {open ? (
        <PictureWindow
          picture={picture}
          number={number}
          context={context}
          image={image}
          onClose={() => setOpen(false)}
        />
      ) : null}
    </figure>
  );
}

function DeletePictureButton({
  picture,
  number,
  context,
}: {
  picture: FindingPicture;
  number: number;
  context: FindingPicturesContext;
}) {
  const [busy, setBusy] = React.useState(false);
  async function remove() {
    setBusy(true);
    try {
      context.onSaved(await api.deleteFindingPicture(context.findingId, picture.id, context.contextTask));
      toast.success(t("Picture deleted"));
    } catch (e) {
      toast.error((e as Error).message);
      setBusy(false);
    }
  }
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>
        <Button variant="ghost" size="icon-sm" disabled={busy} aria-label={t("Delete picture {n}", { n: number })}>
          <Trash2Icon />
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t("Delete picture {n}?", { n: number })}</AlertDialogTitle>
          <AlertDialogDescription>
            {t("The picture is removed from the disk at once and cannot be brought back.")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => void remove()}>
            {t("Delete")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function AddPictureButton({ context, count }: { context: FindingPicturesContext; count: number }) {
  const input = React.useRef<HTMLInputElement>(null);
  const [busy, setBusy] = React.useState(false);
  async function add(file: File) {
    if (file.size > MAX_UPLOAD_BYTES) {
      toast.error(t("The file is larger than 10 MB."));
      return;
    }
    setBusy(true);
    try {
      context.onSaved(await api.addFindingPicture(context.findingId, file, context.contextTask));
      toast.success(t("Picture added"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <input
        ref={input}
        type="file"
        accept="image/png,image/jpeg"
        className="hidden"
        aria-hidden="true"
        tabIndex={-1}
        onChange={(e) => {
          const file = e.target.files?.[0];
          e.target.value = "";
          if (file) void add(file);
        }}
      />
      <Button
        variant="outline"
        size="sm"
        disabled={busy || count >= MAX_FINDING_PICTURES}
        onClick={() => input.current?.click()}
      >
        <UploadIcon data-icon="inline-start" />
        {t("Add picture by hand")}
      </Button>
    </>
  );
}
