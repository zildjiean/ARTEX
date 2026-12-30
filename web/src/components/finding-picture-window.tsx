"use client";

import * as React from "react";

import {
  ArrowUpRightIcon,
  CheckIcon,
  EyeOffIcon,
  MousePointer2Icon,
  SquareIcon,
  Trash2Icon,
  TriangleAlertIcon,
  Undo2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  editsToSave,
  initialPictureCheckState,
  type Keyed,
  moveEdit,
  openSuggestions,
  type PictureTexts,
  pictureCheckReducer,
  type Size,
  textsReady,
  textsRequest,
} from "@/components/_state/picture-check.reducer";
import {
  type FindingPicturesContext,
  PictureFacts,
  type PictureImage,
  PictureStateBadge,
  pictureOrigin,
  usePictureURL,
} from "@/components/finding-picture-parts";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { intlLocale, t } from "@/i18n";
import { api, PictureConflictError, PictureTextsError } from "@/lib/api";
import type {
  FindingPicture,
  FindingTextKind,
  PictureCheck,
  PictureConflict,
  PictureEdit,
  PictureMaskedText,
  PictureState,
  PictureSuggestion,
  PictureTextField,
  PictureWordLeft,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// The window where a person hides data in a picture, marks what matters and says
// that the picture is checked. The server makes the copy (evidence/picture_copy.go).

type Tool = "select" | PictureEdit["kind"];

const TOOLS: { tool: Tool; label: string; icon: React.ReactNode }[] = [
  { tool: "select", label: t("Select"), icon: <MousePointer2Icon data-icon="inline-start" /> },
  { tool: "hide", label: t("Hide"), icon: <EyeOffIcon data-icon="inline-start" /> },
  { tool: "frame", label: t("Frame"), icon: <SquareIcon data-icon="inline-start" /> },
  { tool: "arrow", label: t("Arrow"), icon: <ArrowUpRightIcon data-icon="inline-start" /> },
];

const SUGGESTION_KINDS: Record<PictureSuggestion["kind"], string> = {
  email: t("Email address"),
  phone: t("Phone number"),
  id_number: t("ID number"),
  card: t("Card number"),
  token: t("Token or key"),
  secret: t("Password or secret"),
  personal: t("Personal data"),
  field: t("Filled-in field"),
};

const TEXT_KINDS: Record<FindingTextKind, string> = {
  name: t("Name"),
  type: t("Vulnerability type"),
  summary: t("Summary"),
  evidence: t("Evidence"),
  report: t("Detailed report"),
  verification: t("Verification"),
  counterevidence: t("Counterevidence"),
  rationale: t("Confidence rationale"),
  retest: t("Retests"),
  traffic: t("Related traffic"),
  asset: t("Related assets"),
  picture: t("Texts of another picture"),
};

const TEXT_FIELDS: { field: keyof PictureTexts; label: string; max: number }[] = [
  { field: "url", label: t("Address"), max: 2000 },
  { field: "title", label: t("Title"), max: 200 },
  { field: "role", label: t("Account"), max: 60 },
];

const fieldLabels = (fields: PictureTextField[]) =>
  TEXT_FIELDS.filter(({ field }) => fields.includes(field)).map(({ label }) => label);

/** Where a value that is hidden in the picture still stands, or may stand. What a masked report leaves there comes first. */
function stillShown(check: PictureCheck): string[] {
  const out: string[] = [];
  const labels = (fields: PictureTextField[]) => fieldLabels(fields).join(", ");
  const kinds = (texts: FindingTextKind[]) => texts.map((kind) => TEXT_KINDS[kind]).join(", ");
  if (check.fields_left.length > 0) {
    out.push(
      t("A value you hid is part of a longer word in these fields and stays there: {fields}", {
        fields: labels(check.fields_left),
      }),
    );
  }
  if (check.steps_left.length > 0) {
    out.push(
      t("A value you hid is part of a longer word in these steps and stays there: {steps}", {
        steps: check.steps_left.join(", "),
      }),
    );
  }
  if (check.texts_left.length > 0) {
    out.push(
      t("A value you hid is part of a longer word in these texts of the finding and stays there: {texts}", {
        texts: kinds(check.texts_left),
      }),
    );
  }
  if (check.boxes_unsure) {
    out.push(
      t(
        "ARTEX does not know all of the text under your hide boxes. Look at the address, title and account, the steps and the other texts of the finding yourself.",
      ),
    );
  }
  if (check.steps_showing.length > 0) {
    out.push(
      t("A value you hid is still in the text of these steps: {steps}", { steps: check.steps_showing.join(", ") }),
    );
  }
  if (check.texts_showing.length > 0) {
    out.push(
      t("A value you hid is still in these texts of the finding: {texts}", {
        texts: kinds(check.texts_showing),
      }),
    );
  }
  if (check.fields_cut.length > 0) {
    out.push(
      t(
        "A very short value was hidden in these fields, perhaps inside another word. Check that they can still be read: {fields}",
        { fields: labels(check.fields_cut) },
      ),
    );
  }
  if (check.words_many > 0) {
    out.push(
      t(
        "Your boxes cover {count} different words that the finding uses. A masked report loses all of them. Make the boxes smaller if they cover more than the secret.",
        { count: check.words_many },
      ),
    );
  }
  return out;
}

const MARK = "#e02424";

/** These change nothing that is saved. */
const KEEP_NOTICE = ["loaded", "confirmed", "selected", "suggestionIgnored"];

function editName(edit: PictureEdit, number: number): string {
  if (edit.kind === "hide") return t("Hide box {n}", { n: number });
  return edit.kind === "frame" ? t("Frame {n}", { n: number }) : t("Arrow {n}", { n: number });
}

/** Boxes and marks with a number for each kind. */
function numbered(edits: Keyed<PictureEdit>[]) {
  const count = { hide: 0, frame: 0, arrow: 0 };
  return edits.map((edit) => ({ edit, name: editName(edit, ++count[edit.kind]) }));
}

const percent = (n: number, of: number) => `${(n / of) * 100}%`;

function place(e: { x: number; y: number; w: number; h: number }, size: Size): React.CSSProperties {
  return {
    left: percent(Math.min(e.x, e.x + e.w), size.width),
    top: percent(Math.min(e.y, e.y + e.h), size.height),
    width: percent(Math.abs(e.w), size.width),
    height: percent(Math.abs(e.h), size.height),
  };
}

function Arrow({ edit, size }: { edit: PictureEdit; size: Size }) {
  // The same shape as drawArrow on the server.
  const thick = Math.max(3, size.width / 400);
  const length = Math.hypot(edit.w, edit.h) || 1;
  const [ux, uy] = [edit.w / length, edit.h / length];
  const head = Math.min(thick * 5, length);
  const [x2, y2] = [edit.x + edit.w, edit.y + edit.h];
  const [bx, by] = [x2 - ux * head, y2 - uy * head];
  return (
    <g>
      <line x1={edit.x} y1={edit.y} x2={bx} y2={by} stroke={MARK} strokeWidth={thick} />
      <polygon
        fill={MARK}
        points={`${x2},${y2} ${bx - (uy * head) / 2},${by + (ux * head) / 2} ${bx + (uy * head) / 2},${by - (ux * head) / 2}`}
      />
    </g>
  );
}

// Places on the picture are physical: they do not turn in a right-to-left language.
const HANDLES: { id: string; style: React.CSSProperties }[] = [
  { id: "nw", style: { top: -6, left: -6, cursor: "nwse-resize" } },
  { id: "ne", style: { top: -6, right: -6, cursor: "nesw-resize" } },
  { id: "sw", style: { bottom: -6, left: -6, cursor: "nesw-resize" } },
  { id: "se", style: { bottom: -6, right: -6, cursor: "nwse-resize" } },
];

/** The edit after its corner `handle` went by dx, dy. */
function resized(edit: PictureEdit, handle: string, dx: number, dy: number): PictureEdit {
  // For an arrow that points left or up the start is on the other side.
  const west = handle.includes("w") !== edit.w < 0;
  const north = handle.includes("n") !== edit.h < 0;
  return {
    ...edit,
    x: west ? edit.x + dx : edit.x,
    w: west ? edit.w - dx : edit.w + dx,
    y: north ? edit.y + dy : edit.y,
    h: north ? edit.h - dy : edit.h + dy,
  };
}

type Drag = { x: number; y: number; moved: boolean; key?: number; handle?: string; from?: PictureEdit };

type Dispatch = React.Dispatch<Parameters<typeof pictureCheckReducer>[1]>;

/** The picture with everything that is drawn on it. */
function Stage({
  image,
  size,
  tool,
  preview,
  actualSize,
  edits,
  suggestions,
  pointed,
  selected,
  dispatch,
}: {
  image: string;
  size: Size;
  tool: Tool;
  preview: boolean;
  actualSize: boolean;
  edits: Keyed<PictureEdit>[];
  suggestions: Keyed<PictureSuggestion>[];
  /** The suggestion whose line in the list has the pointer or the focus. */
  pointed: number | null;
  selected: number | null;
  dispatch: Dispatch;
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  const drag = React.useRef<Drag | null>(null);
  const [draft, setDraft] = React.useState<PictureEdit | null>(null);
  const drawing = tool !== "select" && !preview;

  function point(e: React.PointerEvent): { x: number; y: number } {
    const box = ref.current?.getBoundingClientRect();
    if (!box) return { x: 0, y: 0 };
    return {
      x: ((e.clientX - box.left) / box.width) * size.width,
      y: ((e.clientY - box.top) / box.height) * size.height,
    };
  }

  function down(e: React.PointerEvent) {
    if (preview || e.button !== 0) return;
    const at = point(e);
    if (drawing) {
      drag.current = { ...at, moved: false };
      return;
    }
    const target = e.target as Element;
    const key = Number(target.closest("[data-edit]")?.getAttribute("data-edit"));
    const from = edits.find((o) => o.key === key);
    dispatch({ type: "selected", key: from ? key : null });
    if (from)
      drag.current = { ...at, moved: false, key, from, handle: target.getAttribute("data-handle") ?? undefined };
  }

  function move(e: React.PointerEvent) {
    const d = drag.current;
    if (!d) return;
    const at = point(e);
    const [dx, dy] = [at.x - d.x, at.y - d.y];
    const first = !d.moved;
    if (first) {
      const scale = (ref.current?.getBoundingClientRect().width ?? size.width) / size.width;
      if (Math.hypot(dx, dy) * scale < 4) return;
      d.moved = true;
      // Only now, so that a click still reaches the suggestion under it.
      ref.current?.setPointerCapture(e.pointerId);
    }
    if (d.key !== undefined && d.from) {
      const edit = d.handle ? resized(d.from, d.handle, dx, dy) : moveEdit(d.from, dx, dy, size);
      dispatch({ type: "changed", key: d.key, edit, size, first });
    } else if (tool !== "select") {
      setDraft({ kind: tool, x: d.x, y: d.y, w: dx, h: dy });
    }
  }

  function up() {
    if (draft) dispatch({ type: "added", edit: draft, size });
    drag.current = null;
    setDraft(null);
  }

  function cancel() {
    drag.current = null;
    setDraft(null);
  }

  function keyDown(e: React.KeyboardEvent, edit: Keyed<PictureEdit>) {
    const [dx, dy] =
      { ArrowLeft: [-5, 0], ArrowRight: [5, 0], ArrowUp: [0, -5], ArrowDown: [0, 5] }[e.key] ?? ([0, 0] as const);
    if (dx || dy) {
      e.preventDefault();
      const next = e.shiftKey ? { ...edit, w: edit.w + dx, h: edit.h + dy } : moveEdit(edit, dx, dy, size);
      const tooSmall = edit.kind !== "arrow" && (next.w < 4 || next.h < 4);
      if (!tooSmall) dispatch({ type: "changed", key: edit.key, edit: next, size, first: true });
    } else if (e.key === "Delete" || e.key === "Backspace") {
      e.preventDefault();
      dispatch({ type: "removed", key: edit.key });
    }
  }

  const arrows: PictureEdit[] = edits.filter((e) => e.kind === "arrow");
  if (draft?.kind === "arrow") arrows.push(draft);
  return (
    // Drawing with a pointer; the buttons above and the boxes themselves take the keyboard.
    <div
      ref={ref}
      data-picture-stage=""
      className={cn(
        "relative mx-auto select-none overflow-hidden",
        drawing && "cursor-crosshair touch-none",
        actualSize ? "" : "w-full",
      )}
      style={{ width: actualSize ? size.width : undefined, maxWidth: actualSize ? undefined : size.width }}
      onPointerDown={down}
      onPointerMove={move}
      onPointerUp={up}
      onPointerCancel={cancel}
    >
      {/* biome-ignore lint/performance/noImgElement: an object URL of stored evidence, not a static asset. */}
      <img
        src={image}
        alt={t("The picture that is checked")}
        draggable={false}
        width={size.width}
        height={size.height}
        className="block h-auto w-full max-w-none"
      />
      {draft && draft.kind !== "arrow" ? (
        <div
          className={cn("absolute", draft.kind === "hide" ? "bg-black/70" : "border-2")}
          style={{ ...place(draft, size), borderColor: MARK }}
        />
      ) : null}
      {numbered(edits).map(({ edit, name }) => {
        const isSelected = edit.key === selected && !preview;
        return (
          <button
            key={edit.key}
            type="button"
            tabIndex={preview ? -1 : 0}
            data-edit={edit.key}
            aria-label={name}
            aria-describedby="picture-keys"
            aria-pressed={isSelected}
            className={cn(
              "absolute block focus-visible:outline-3 focus-visible:outline-ring focus-visible:outline-offset-2",
              edit.kind === "hide" && (preview ? "bg-black" : "bg-black/75"),
              edit.kind === "frame" && "border-3",
              isSelected && "outline-2 outline-ring outline-offset-2",
              drawing || preview ? "pointer-events-none" : "cursor-move touch-none",
            )}
            style={{ ...place(edit, size), borderColor: MARK, minWidth: 4, minHeight: 4 }}
            onFocus={() => dispatch({ type: "selected", key: edit.key })}
            onKeyDown={(e) => keyDown(e, edit)}
          >
            {isSelected && !drawing
              ? HANDLES.map(({ id, style }) => (
                  <span
                    key={id}
                    aria-hidden="true"
                    data-handle={id}
                    className="absolute size-3 rounded-full border-2 border-white bg-foreground"
                    style={style}
                  />
                ))
              : null}
          </button>
        );
      })}
      {preview
        ? null
        : suggestions.map((s) => (
            <button
              key={s.key}
              type="button"
              title={SUGGESTION_KINDS[s.kind]}
              aria-label={t("Hide suggestion: {kind}", { kind: SUGGESTION_KINDS[s.kind] })}
              className={cn(
                "absolute block border border-amber-600 border-dashed bg-amber-400/25 hover:bg-amber-400/50 focus-visible:outline-3 focus-visible:outline-ring sm:border-2",
                s.key === pointed && "bg-amber-400/50 outline-3 outline-amber-600 outline-offset-2",
              )}
              style={place(s, size)}
              onClick={() => dispatch({ type: "suggestionHidden", key: s.key })}
            />
          ))}
      <svg
        aria-hidden="true"
        viewBox={`0 0 ${size.width} ${size.height}`}
        className="pointer-events-none absolute inset-0 size-full"
      >
        {arrows.map((edit, i) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: a drawing without state.
          <Arrow key={i} edit={edit} size={size} />
        ))}
      </svg>
    </div>
  );
}

function Section({ title, action, children }: { title: string; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium">{title}</h3>
        {action}
      </div>
      {children}
    </section>
  );
}

const JOINED = t(
  "Your hide boxes cover several words that are written together. ARTEX hides them in the texts only where they stand together.",
);

/** So many words fit into a message. */
const MESSAGE_WORDS = 5;

/** All warnings of a save, the words that can still be read first. */
function saveWarnings(check: PictureCheck): string[] {
  const more = check.words_left.length + check.words_left_more - MESSAGE_WORDS;
  const some = check.words_left
    .slice(0, MESSAGE_WORDS)
    .map((word) => word.text)
    .join(", ");
  const words = more > 0 ? t("{words} and {count} more", { words: some, count: more }) : some;
  return [
    // One box in the window, so one warning.
    ...(words ? [`${t("Words that can still be read")}: ${words}`] : []),
    ...(!words && check.words_joined ? [JOINED] : []),
    ...stillShown(check),
  ];
}

const isBoxOf = (word: PictureWordLeft) => (e: PictureEdit) =>
  e.kind === "hide" && e.x === word.x && e.y === word.y && e.w === word.w && e.h === word.h;

/** The words under the hide boxes that the texts still show. A box over one word alone hides it too. */
function WordsLeft({
  check,
  edits,
  onHide,
}: {
  check: PictureCheck;
  edits: PictureEdit[];
  onHide: (word: PictureWordLeft) => void;
}) {
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-3">
      <h3 className="flex items-center gap-2 font-medium">
        <TriangleAlertIcon className="size-4 shrink-0 text-amber-700 dark:text-amber-400" />
        {t("Words that can still be read")}
      </h3>
      {check.words_joined ? <p>{JOINED}</p> : null}
      <p>
        {check.words_left.length > 0
          ? t(
              "If one of these is secret, hide it too. ARTEX then replaces it where it recognises it. If a name is cut into parts, draw one box over the whole name.",
            )
          : t("None of them stands alone in the texts now. A text that is written later can still have one.")}
      </p>
      <ul className="flex max-h-60 flex-col gap-2 overflow-y-auto">
        {check.words_left.map((word) => (
          <li key={word.text} className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="me-auto min-w-0 wrap-anywhere">
              <bdi className="font-medium">{word.text}</bdi>
              <span className="block text-muted-foreground text-xs">
                {[
                  ...fieldLabels(word.fields),
                  ...(word.steps.length > 0 ? [t("Steps {steps}", { steps: word.steps.join(", ") })] : []),
                  ...word.texts.map((kind) => TEXT_KINDS[kind]),
                ].join(" · ")}
              </span>
            </span>
            {word.w === 0 ? (
              <span className="text-xs">{t("Change this text yourself")}</span>
            ) : (
              <HideWord word={word} hidden={edits.some(isBoxOf(word))} onHide={onHide} />
            )}
          </li>
        ))}
      </ul>
      {check.words_left_more > 0 ? (
        <p className="font-medium">
          {t("More words that can still be read, not in this list: {count}", { count: check.words_left_more })}
        </p>
      ) : null}
    </div>
  );
}

/** Stays a button after the press, so the keyboard goes on from here to the next word. */
function HideWord({
  word,
  hidden,
  onHide,
}: {
  word: PictureWordLeft;
  hidden: boolean;
  onHide: (word: PictureWordLeft) => void;
}) {
  const label = hidden ? t("Hidden when you save") : t("Hide this word too");
  return (
    <Button
      size="sm"
      variant={hidden ? "ghost" : "outline"}
      aria-disabled={hidden}
      aria-label={hidden ? `${label}: ${word.text}` : t("Hide this word too: {word}", { word: word.text })}
      onClick={() => (hidden ? undefined : onHide(word))}
    >
      {hidden ? <CheckIcon data-icon="inline-start" /> : <EyeOffIcon data-icon="inline-start" />}
      {label}
    </Button>
  );
}

function maskedTextLabel({ kind, step }: PictureMaskedText): string {
  if (kind === "steps") return t("Step {n}", { n: step });
  if (kind in TEXT_KINDS) return TEXT_KINDS[kind as FindingTextKind];
  return fieldLabels([kind as PictureTextField]).join("");
}

type MaskedTexts = {
  texts: PictureMaskedText[] | null;
  /** The server compares it with the texts at the save. */
  digest: string;
  /** The texts belong to the boxes and fields on the screen. */
  ready: boolean;
  error: string;
  retry: () => void;
};

/** The texts that a person has to read, as they are with the boxes and fields on the screen. */
function useMaskedTexts(request: string, findingId: string, pictureId: string, contextTask?: string): MaskedTexts {
  const [loaded, setLoaded] = React.useState<{ request: string; texts: PictureMaskedText[]; digest: string } | null>(
    null,
  );
  const [error, setError] = React.useState("");
  const [again, setAgain] = React.useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: `again` loads once more.
  React.useEffect(() => {
    setError("");
    if (!request) return;
    let stale = false;
    const timer = setTimeout(() => {
      api
        .pictureTexts(findingId, pictureId, JSON.parse(request), contextTask)
        .then((list) => stale || setLoaded({ request, ...list }))
        .catch((e: Error) => stale || setError(e.message));
    }, 300);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [request, findingId, pictureId, contextTask, again]);
  return {
    texts: loaded?.texts ?? null,
    digest: loaded?.digest ?? "",
    ready: textsReady(request, loaded) && !error,
    error,
    retry: () => {
      setLoaded(null);
      setAgain((n) => n + 1);
    },
  };
}

/** ARTEX cannot promise that it hides everything in the texts, so a person reads them. */
function TextsToRead({ masked, ref }: { masked: MaskedTexts; ref: React.Ref<HTMLElement> }) {
  return (
    <section ref={ref} tabIndex={-1} className="flex min-w-0 scroll-mt-4 flex-col gap-2 outline-none">
      <h3 className="font-medium">{t("Texts to read")}</h3>
      <p>
        {t(
          "ARTEX hides only what it recognises. A report prints the address, title, account, steps and other texts of the finding with the picture, so please read them. Here they are as this picture leaves them in a masked report.",
        )}
      </p>
      {masked.error ? (
        <div className="flex flex-wrap items-center gap-2">
          <p className="wrap-anywhere">{t("The texts could not be loaded: {error}", { error: masked.error })}</p>
          <Button size="sm" variant="outline" onClick={masked.retry}>
            {t("Retry")}
          </Button>
        </div>
      ) : null}
      {masked.texts ? (
        // biome-ignore lint/a11y/useSemanticElements: a list that scrolls, with a name for the keyboard.
        <div
          role="group"
          aria-label={t("Texts to read")}
          aria-busy={!masked.ready}
          // biome-ignore lint/a11y/noNoninteractiveTabindex: without it the keyboard cannot scroll.
          tabIndex={0}
          className={cn(
            "max-h-96 overflow-y-auto rounded-md border p-3 focus-visible:outline-2 focus-visible:outline-ring",
            !masked.ready && "opacity-60",
          )}
        >
          <dl className="flex flex-col gap-2">
            {masked.texts.map((text, i) => {
              const label = maskedTextLabel(text);
              const before = masked.texts?.[i - 1];
              return (
                // biome-ignore lint/suspicious/noArrayIndexKey: the texts have no name of their own.
                <div key={i}>
                  {before && maskedTextLabel(before) === label ? null : (
                    <dt className="text-muted-foreground text-xs">{label}</dt>
                  )}
                  <dd className="wrap-anywhere whitespace-pre-wrap">
                    <bdi>{text.text}</bdi>
                  </dd>
                </div>
              );
            })}
          </dl>
        </div>
      ) : masked.error ? null : (
        <Skeleton className="h-32 w-full" />
      )}
    </section>
  );
}

/** What a save did, while the window stays open. It has its own place and covers no button. */
type Notice = { kind: "done" | "warning" | "error"; title: string; text?: string; more?: string };

function NoticeLine({ notice, onClose }: { notice: Notice; onClose: () => void }) {
  return (
    <div
      className={cn(
        "mb-3 flex items-start gap-2 rounded-md border p-2",
        notice.kind === "warning" && "border-amber-500/40 bg-amber-500/5",
        notice.kind === "error" && "border-destructive/40 text-destructive",
      )}
    >
      {notice.kind === "done" ? (
        <CheckIcon className="mt-0.5 size-4 shrink-0" />
      ) : (
        <TriangleAlertIcon
          className={cn("mt-0.5 size-4 shrink-0", notice.kind === "warning" && "text-amber-700 dark:text-amber-400")}
        />
      )}
      <div className="me-auto min-w-0">
        <p className="wrap-anywhere font-medium">{notice.title}</p>
        {notice.text ? <p className="line-clamp-3 wrap-anywhere">{notice.text}</p> : null}
        {notice.more ? <p className="text-muted-foreground text-xs">{notice.more}</p> : null}
      </div>
      <Button size="icon-sm" variant="ghost" className="shrink-0" aria-label={t("Close")} onClick={onClose}>
        <XIcon />
      </Button>
    </div>
  );
}

export function PictureWindow({
  picture,
  number,
  context,
  image,
  onClose,
  returnFocus,
}: {
  picture: FindingPicture;
  number: number;
  context: FindingPicturesContext;
  /** What the card shows: the original, or the copy of a checked picture. */
  image: PictureImage;
  onClose: () => void;
  /** The window has no trigger of its own, so the card says where the keyboard goes on. */
  returnFocus: () => void;
}) {
  const { findingId, contextTask, readOnly, onSaved } = context;
  const originalGone = !!picture.original_deleted_at;
  const original = usePictureURL(picture, findingId, contextTask, originalGone);
  const shown = originalGone ? image : original;
  const [check, setCheck] = React.useState<PictureCheck | null>(null);
  const [loadError, setLoadError] = React.useState("");
  const [state, update] = React.useReducer(pictureCheckReducer, initialPictureCheckState);
  const [pointed, setPointed] = React.useState<number | null>(null);
  const [tool, setTool] = React.useState<Tool>("hide");
  const [preview, setPreview] = React.useState(false);
  const [actualSize, setActualSize] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [conflict, setConflict] = React.useState<PictureConflict | null>(null);
  const [leaving, setLeaving] = React.useState(false);
  const size: Size = { width: picture.width, height: picture.height };
  const canEdit = !readOnly && !originalGone && check !== null;
  const open = openSuggestions(state);
  const list = numbered(state.edits);
  const [notice, setNotice] = React.useState<Notice | null>(null);
  // What a save said is not true of a later change.
  const dispatch: Dispatch = (action) => {
    if (!KEEP_NOTICE.includes(action.type)) setNotice(null);
    update(action);
  };
  const request = readOnly ? "" : textsRequest(state);
  const masked = useMaskedTexts(request, findingId, picture.id, contextTask);
  const textsRef = React.useRef<HTMLElement>(null);
  const footerRef = React.useRef<HTMLDivElement>(null);
  // The button that saved is locked meanwhile, so the keyboard would start again at the top.
  const focusFooter = () => footerRef.current?.focus({ preventScroll: true });

  const load = React.useCallback(() => {
    setLoadError("");
    setNotice(null);
    api
      .pictureCheck(findingId, picture.id, contextTask)
      .then((c) => {
        setCheck(c);
        setConflict(null);
        update({ type: "loaded", check: c });
      })
      .catch((e: Error) => setLoadError(e.message));
  }, [findingId, picture.id, contextTask]);
  React.useEffect(load, [load]);

  async function save(next: PictureState) {
    if (state.version === null) return;
    setBusy(true);
    setNotice(null);
    try {
      const saved = await api.savePictureCheck(
        findingId,
        picture.id,
        {
          version: state.version,
          state: next,
          edits: editsToSave(state),
          ...state.texts,
          texts_digest: masked.digest,
        },
        contextTask,
      );
      onSaved(saved.steps);
      if (next === "open") {
        setCheck(saved.check);
        dispatch({ type: "loaded", check: saved.check });
        setNotice({ kind: "done", title: t("Draft saved. The picture is not checked.") });
        focusFooter();
        return;
      }
      const title = next === "checked" ? t("Picture checked") : t("Picture marked as not usable for a report");
      const [first, ...others] = saveWarnings(saved.check);
      if (next === "checked" && first) {
        // The window stays and has all warnings: here a person can still hide something.
        const more =
          others.length > 0
            ? t("Warnings in the picture window besides this one: {count}", { count: others.length })
            : undefined;
        setNotice({ kind: "warning", title, text: first, more });
        setCheck(saved.check);
        dispatch({ type: "loaded", check: saved.check });
        focusFooter();
        return;
      }
      toast.success(title);
      onClose();
    } catch (e) {
      focusFooter();
      if (e instanceof PictureConflictError) setConflict(e.current);
      else if (e instanceof PictureTextsError) {
        dispatch({ type: "confirmed", value: false });
        masked.retry();
        setNotice({
          kind: "error",
          title: t(
            "Nothing was saved: the texts of the finding changed after they were loaded. Please read them again.",
          ),
        });
      } else setNotice({ kind: "error", title: (e as Error).message });
    } finally {
      setBusy(false);
    }
  }

  // Several suggestions have the same name, so its place lights up in the picture.
  const pointing = (key: number) => ({
    onPointerEnter: () => setPointed(key),
    onPointerLeave: () => setPointed(null),
    onFocus: () => setPointed(key),
    onBlur: () => setPointed(null),
  });

  function close() {
    if (busy) return;
    if (state.dirty) setLeaving(true);
    else onClose();
  }

  function choose(next: Tool, byKeyboard: boolean) {
    setTool(next);
    setPreview(false);
    // Without a pointer nothing can be drawn, so the box or mark is put in the middle.
    if (byKeyboard && next !== "select") {
      const [w, h] = [Math.min(200, size.width / 3), Math.min(60, size.height / 3)];
      dispatch({ type: "added", size, edit: { kind: next, x: (size.width - w) / 2, y: (size.height - h) / 2, w, h } });
    }
  }

  return (
    <Dialog open onOpenChange={(next) => (next ? undefined : close())}>
      <DialogContent
        className="max-h-[94dvh] sm:max-w-[min(96vw,100rem)]"
        onInteractOutside={(e) => e.preventDefault()}
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          returnFocus();
        }}
        onEscapeKeyDown={(e) => {
          e.preventDefault();
          close();
        }}
        onKeyDown={(e) => {
          const typing = (e.target as Element).tagName === "INPUT";
          if (canEdit && !typing && (e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === "z") {
            e.preventDefault();
            dispatch({ type: "undone" });
          }
        }}
      >
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2">
            {t("Picture {n}", { n: number })} <PictureStateBadge picture={picture} />
          </DialogTitle>
          <DialogDescription>{pictureOrigin(picture)}</DialogDescription>
        </DialogHeader>
        {conflict ? (
          <Alert variant="destructive">
            <TriangleAlertIcon />
            <AlertDescription className="flex flex-col gap-2">
              <p className="wrap-anywhere">
                {t("Nothing was saved: {name} changed this picture at {time}, after you opened it.", {
                  name: conflict.updated_by || "ARTEX",
                  time: conflict.updated_at ? new Date(conflict.updated_at).toLocaleString(intlLocale) : "–",
                })}
              </p>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" onClick={load}>
                  {t("Show the other version and drop mine")}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    dispatch({ type: "rebased", version: conflict.version });
                    setConflict(null);
                  }}
                >
                  {t("Keep mine; my next save replaces the other version")}
                </Button>
              </div>
            </AlertDescription>
          </Alert>
        ) : null}
        {loadError ? (
          <Alert variant="destructive">
            <AlertDescription>
              {t("The picture could not be loaded: {error}", { error: loadError })}
              <Button variant="link" onClick={load}>
                {t("Retry")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {canEdit ? (
          <div className="flex flex-wrap items-center gap-2" role="toolbar" aria-label={t("Tools")}>
            {TOOLS.map(({ tool: id, label, icon }) => (
              <Button
                key={id}
                size="sm"
                variant={tool === id && !preview ? "default" : "outline"}
                aria-pressed={tool === id && !preview}
                onClick={(e) => choose(id, e.detail === 0)}
              >
                {icon}
                {label}
              </Button>
            ))}
            <Button
              size="sm"
              variant="outline"
              disabled={state.history.length === 0}
              onClick={() => dispatch({ type: "undone" })}
            >
              <Undo2Icon data-icon="inline-start" />
              {t("Undo")}
            </Button>
            <div className="ms-auto flex flex-wrap gap-2">
              <Button
                size="sm"
                variant={actualSize ? "default" : "outline"}
                aria-pressed={actualSize}
                onClick={() => setActualSize(!actualSize)}
              >
                {t("Actual size")}
              </Button>
              <Button
                size="sm"
                variant={preview ? "default" : "outline"}
                aria-pressed={preview}
                onClick={() => setPreview(!preview)}
              >
                {t("Preview of the copy")}
              </Button>
            </div>
          </div>
        ) : null}
        <div className="grid min-w-0 gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
          <div className="flex min-w-0 flex-col gap-2">
            <div className="max-h-[68dvh] min-w-0 overflow-auto rounded-md border bg-muted/40 p-2">
              {shown.status === "ready" ? (
                originalGone || readOnly ? (
                  // biome-ignore lint/performance/noImgElement: an object URL of stored evidence, not a static asset.
                  <img src={shown.url} alt={t("Picture {n}", { n: number })} className="mx-auto h-auto max-w-full" />
                ) : (
                  <Stage
                    image={shown.url}
                    size={size}
                    tool={tool}
                    preview={preview || !canEdit}
                    actualSize={actualSize}
                    edits={state.edits}
                    suggestions={open}
                    pointed={pointed}
                    selected={state.selected}
                    dispatch={dispatch}
                  />
                )
              ) : shown.status === "loading" ? (
                <Skeleton className="h-96 w-full" />
              ) : (
                <p className="p-3 text-muted-foreground">
                  {t("The picture could not be loaded: {error}", { error: shown.error })}
                </p>
              )}
            </div>
            {canEdit ? (
              <p id="picture-keys" className="text-muted-foreground text-xs">
                {t(
                  "Draw with the pointer. With the keyboard: a tool button adds a box or mark in the middle, the arrow keys move it, Shift and the arrow keys change its size, Delete removes it, Ctrl+Z takes back.",
                )}
              </p>
            ) : null}
          </div>
          <div className="flex min-w-0 flex-col gap-5">
            {canEdit && check ? (
              <>
                {check.words_joined || check.words_left.length > 0 ? (
                  <WordsLeft
                    check={check}
                    edits={state.edits}
                    onHide={({ x, y, w, h }) => dispatch({ type: "added", size, edit: { kind: "hide", x, y, w, h } })}
                  />
                ) : null}
                {stillShown(check).length > 0 ? (
                  <ul className="flex flex-col gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-amber-800 dark:text-amber-300">
                    {stillShown(check).map((warning) => (
                      <li key={warning}>{warning}</li>
                    ))}
                  </ul>
                ) : null}
                <TextsToRead masked={masked} ref={textsRef} />
                <div className="flex gap-2.5 rounded-md border border-amber-500/40 bg-amber-500/5 p-3">
                  <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-amber-700 dark:text-amber-400" />
                  <p>
                    <span className="font-medium">
                      {t("Suggestions can miss data. Look at the whole picture yourself.")}
                    </span>{" "}
                    {t(
                      "They come from fixed rules on the text of the page, not from a model. Names, addresses and text inside images are often missed.",
                    )}
                  </p>
                </div>
                <Section
                  title={t("Suggestions ({count})", { count: open.length })}
                  action={
                    open.length > 0 ? (
                      <Button size="sm" variant="outline" onClick={() => dispatch({ type: "allHidden" })}>
                        <EyeOffIcon data-icon="inline-start" />
                        {t("Hide all")}
                      </Button>
                    ) : null
                  }
                >
                  {check.page_known ? null : (
                    <p className="text-muted-foreground">
                      {t("ARTEX does not know the text of this page, so it cannot suggest anything.")}
                    </p>
                  )}
                  {check.page_known && open.length === 0 ? (
                    <p className="text-muted-foreground">
                      {t("No open suggestion. This does not mean that nothing is left to hide.")}
                    </p>
                  ) : null}
                  <ul className="flex max-h-60 flex-col gap-1 overflow-y-auto">
                    {open.map((s) => (
                      <li key={s.key} className="flex items-center gap-1">
                        <span className="me-auto min-w-0 wrap-anywhere">{SUGGESTION_KINDS[s.kind]}</span>
                        <Button
                          size="sm"
                          variant="ghost"
                          {...pointing(s.key)}
                          onClick={() => dispatch({ type: "suggestionHidden", key: s.key })}
                        >
                          {t("Hide")}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          {...pointing(s.key)}
                          onClick={() => dispatch({ type: "suggestionIgnored", key: s.key })}
                        >
                          {t("Ignore")}
                        </Button>
                      </li>
                    ))}
                  </ul>
                </Section>
                <Section title={t("Boxes and marks ({count})", { count: list.length })}>
                  {list.length === 0 ? <p className="text-muted-foreground">{t("None")}</p> : null}
                  <ul className="flex max-h-60 flex-col gap-1 overflow-y-auto">
                    {list.map(({ edit, name }) => (
                      <li
                        key={edit.key}
                        className={cn(
                          "flex items-center gap-1 rounded-md ps-2",
                          edit.key === state.selected && "bg-muted",
                        )}
                      >
                        <button
                          type="button"
                          className="me-auto min-w-0 text-start wrap-anywhere"
                          onClick={() => {
                            setTool("select");
                            dispatch({ type: "selected", key: edit.key });
                          }}
                        >
                          {name}
                        </button>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          aria-label={t("Remove: {name}", { name })}
                          onClick={() => dispatch({ type: "removed", key: edit.key })}
                        >
                          <XIcon />
                        </Button>
                      </li>
                    ))}
                  </ul>
                </Section>
                <Section title={t("Texts in a masked report")}>
                  <p className="text-muted-foreground text-xs">
                    {t(
                      "When you save, ARTEX also replaces values you hid in the picture and everything that looks like a token, an email address or a phone, ID or card number with ***.",
                    )}
                  </p>
                  {TEXT_FIELDS.map(({ field, label, max }) => (
                    <Field key={field} className="gap-1">
                      <FieldLabel htmlFor={`picture-${field}`}>{label}</FieldLabel>
                      <Input
                        id={`picture-${field}`}
                        maxLength={max}
                        value={state.texts[field]}
                        onChange={(e) => dispatch({ type: "text", patch: { [field]: e.target.value } })}
                      />
                    </Field>
                  ))}
                  {check.page_known ? null : (
                    <p className="text-amber-800 dark:text-amber-300">
                      {t(
                        "ARTEX also does not know what you hide here. Look at the steps and the other texts of the finding yourself: a masked report cannot replace these words there.",
                      )}
                    </p>
                  )}
                </Section>
              </>
            ) : null}
            {originalGone && !readOnly ? <TextsToRead masked={masked} ref={textsRef} /> : null}
            <Section title={t("Details")}>
              <PictureFacts picture={picture} />
            </Section>
          </div>
        </div>
        {readOnly || !check ? null : (
          <div
            ref={footerRef}
            tabIndex={-1}
            className="-mx-4 sticky -bottom-4 -mb-4 border-t bg-popover p-4 outline-none"
          >
            <div aria-live="polite">
              {notice ? (
                <NoticeLine
                  notice={notice}
                  onClose={() => {
                    setNotice(null);
                    focusFooter();
                  }}
                />
              ) : null}
            </div>
            <div className="flex flex-wrap items-center justify-end gap-2">
              <div className="me-auto flex min-w-0 flex-col gap-1">
                {/* biome-ignore lint/a11y/noLabelWithoutControl: the checkbox is inside the label. */}
                <label className="flex items-center gap-2 font-medium">
                  <Checkbox
                    checked={state.confirmed}
                    disabled={!masked.ready}
                    onCheckedChange={(v) => dispatch({ type: "confirmed", value: v === true })}
                  />
                  {t("I looked at the whole picture and read the texts")}
                </label>
                {/* Always there: a screen reader reads out only what changes in it. */}
                <p aria-live="polite" className="wrap-anywhere empty:sr-only">
                  {masked.error ? t("The texts could not be loaded: {error}", { error: masked.error }) : null}
                </p>
                {masked.error ? (
                  <Button size="sm" variant="outline" className="self-start" onClick={masked.retry}>
                    {t("Retry")}
                  </Button>
                ) : (
                  <Button
                    size="sm"
                    variant="link"
                    className="h-auto self-start p-0 underline"
                    onClick={() => {
                      textsRef.current?.scrollIntoView({ block: "start" });
                      textsRef.current?.focus({ preventScroll: true });
                    }}
                  >
                    {t("Show the texts")}
                  </Button>
                )}
                <p className="text-muted-foreground text-xs">
                  {originalGone
                    ? t("The original was deleted. You can only decide whether the copy may be used.")
                    : t("A report only gets a checked picture. The original goes {days} days after the check.", {
                        days: 90,
                      })}
                  {open.length > 0 && canEdit ? (
                    <Badge variant="outline" className="ms-2 border-amber-500/40 text-amber-800 dark:text-amber-300">
                      {t("Suggestions not hidden: {count}", { count: open.length })}
                    </Badge>
                  ) : null}
                </p>
              </div>
              <Button variant="outline" disabled={busy || !!conflict} onClick={() => void save("unusable")}>
                {t("Not usable for a report")}
              </Button>
              {originalGone ? null : (
                <Button variant="outline" disabled={busy || !!conflict} onClick={() => void save("open")}>
                  {t("Save draft")}
                </Button>
              )}
              <Button
                disabled={busy || !state.confirmed || !masked.ready || !!conflict}
                onClick={() => void save("checked")}
              >
                <CheckIcon data-icon="inline-start" />
                {t("Save as checked")}
              </Button>
            </div>
          </div>
        )}
        <AlertDialog open={leaving} onOpenChange={setLeaving}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t("Close without saving?")}</AlertDialogTitle>
              <AlertDialogDescription>
                {t("Your boxes, marks and texts since the last save are lost.")}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
              <AlertDialogAction variant="destructive" onClick={onClose}>
                <Trash2Icon data-icon="inline-start" />
                {t("Close without saving")}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </DialogContent>
    </Dialog>
  );
}
