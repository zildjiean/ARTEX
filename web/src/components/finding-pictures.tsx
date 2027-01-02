"use client";

import * as React from "react";

import { ImageOffIcon, Trash2Icon, TriangleAlertIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import {
  type FindingPicturesContext,
  PictureStateBadge,
  pictureHistory,
  pictureTime,
  usePictureURL,
} from "@/components/finding-picture-parts";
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
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { FindingPicture, NoPictureReason } from "@/lib/types";

// Address and title of a picture come from the target, the account from the agent.
// They are shown as plain text, and an address is not a link.

/** The limits of the server (db/finding_pictures.go, server/finding_pictures.go). */
export const MAX_FINDING_PICTURES = 6;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

/** Comes with the warnings of a picture, but is none: the server saw injected script run. */
const SCRIPT_RAN = "script_ran";

const WARNINGS: Record<string, string> = {
  out_of_scope: t("The address is outside the approved scope"),
  other_host: t("The address is not on an asset of this finding"),
  http_error: t("The page is an HTTP error"),
  status_unknown: t("The browser gave no HTTP status"),
  login_page: t("The page has a password field"),
  human_check: t("The page shows a human check"),
  page_longer: t("The page is longer than the picture"),
  not_linked: t("Not linked to traffic"),
  request_gone: t("The recorded request of this picture was deleted"),
};

const NO_PICTURE: Record<Exclude<NoPictureReason, "given">, { title: string; text: string }> = {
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
  missing: {
    title: t("No picture yet."),
    text: t("A web page shows the effect of this finding, but there is no picture of it and no reason why."),
  },
};

export function NoPictureReasonBox({ reason }: { reason: NoPictureReason }) {
  if (reason === "given") return null; // the step says it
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
  const button = React.useRef<HTMLButtonElement>(null);
  const warnings = picture.warnings.filter((code) => code !== SCRIPT_RAN);
  return (
    <figure className="flex min-w-0 flex-col gap-2">
      {image.status !== "failed" ? (
        // It stays while another picture loads: after a check it has the keyboard focus.
        <button
          ref={button}
          type="button"
          className="overflow-hidden rounded-md border bg-muted/30 focus-visible:outline-2 focus-visible:outline-ring"
          aria-label={t("Open picture {n}", { n: number })}
          onClick={() => setOpen(true)}
        >
          {image.status === "ready" ? (
            // biome-ignore lint/performance/noImgElement: an object URL of stored evidence, not a static asset.
            <img src={image.url} alt={name} className="max-h-72 w-full object-cover object-top" />
          ) : (
            <Skeleton className="h-48 w-full" />
          )}
        </button>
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
          {picture.warnings.includes(SCRIPT_RAN) ? (
            <Badge variant="secondary">{t("Script ran on this page")}</Badge>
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
        {warnings.length > 0 ? (
          <ul className="flex flex-col gap-0.5 text-amber-800 text-xs dark:text-amber-300">
            {warnings.map((code) => (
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
          returnFocus={() => button.current?.focus()}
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
