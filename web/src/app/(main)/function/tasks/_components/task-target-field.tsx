"use client";

import * as React from "react";

import { CrosshairIcon, TriangleAlertIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import {
  noTargetText,
  refusalText,
  type TargetPreview,
  type TargetRefusal,
  type TargetSuggestion,
  targetRefusal,
} from "@/lib/task-target";

const PREVIEW_DELAY_MS = 400;

export type TargetPreviewInput = Parameters<typeof api.previewTaskTarget>[0];

type PreviewState = { key: string; preview: TargetPreview | null; refusal: TargetRefusal | null };

// useTargetPreview asks the server what a task with this text and these rules would start
// with. pending: the answer for the current input is not here yet. A failed request leaves
// both answers empty; creating the task applies the same rules.
export function useTargetPreview(input: TargetPreviewInput | null) {
  const key = input ? JSON.stringify(input) : "";
  const [state, setState] = React.useState<PreviewState>({ key: "", preview: null, refusal: null });
  React.useEffect(() => {
    if (!key) {
      setState({ key: "", preview: null, refusal: null });
      return;
    }
    const ctl = new AbortController();
    const timer = setTimeout(() => {
      api.previewTaskTarget(JSON.parse(key) as TargetPreviewInput, ctl.signal).then(
        (preview) => {
          if (!ctl.signal.aborted) setState({ key, preview, refusal: null });
        },
        (error) => {
          if (!ctl.signal.aborted) setState({ key, preview: null, refusal: targetRefusal(error) });
        },
      );
    }, PREVIEW_DELAY_MS);
    return () => {
      ctl.abort();
      clearTimeout(timer);
    };
  }, [key]);
  return { preview: state.preview, refusal: state.refusal, pending: key !== state.key };
}

// TargetSuggestions offers the hosts that the text names. A click only fills the field.
export function TargetSuggestions({
  suggestions,
  picked,
  disabled,
  onPick,
}: {
  suggestions: TargetSuggestion[];
  picked: string;
  disabled: boolean;
  onPick: (target: string) => void;
}) {
  const id = React.useId();
  if (suggestions.length === 0) return null;
  return (
    <div className="grid gap-1.5">
      <p id={id} className="font-medium text-xs">
        {suggestions.length === 1 ? t("Is this the target?") : t("Is one of these the target?")}
      </p>
      <ul aria-labelledby={id} className="flex flex-wrap gap-1.5">
        {suggestions.map(({ target, excluded }) => (
          <li key={target} className="min-w-0 max-w-full">
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-auto min-h-7 max-w-full flex-wrap justify-start gap-x-2 gap-y-0 whitespace-normal py-1 text-start text-foreground"
              aria-pressed={picked === target}
              disabled={disabled}
              onClick={() => onPick(target)}
            >
              <code className="break-all font-mono text-xs">{target}</code>
              {excluded && <span className="text-destructive text-xs">{t("excluded in the text")}</span>}
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}

export type TaskTargetChoice = { target: string; confirmTarget: boolean; startWithoutTarget: boolean };

// TaskTargetField shows, before the start, the target that was read. When there is none it
// says so and lets the person name one or start without.
export function TaskTargetField({
  preview,
  refusal,
  pending,
  choice,
  disabled,
  onChange,
}: {
  preview: TargetPreview | null;
  refusal: TargetRefusal | null;
  pending: boolean;
  choice: TaskTargetChoice;
  disabled: boolean;
  onChange: (patch: Partial<TaskTargetChoice>) => void;
}) {
  const id = React.useId();
  const { target, confirmTarget, startWithoutTarget } = choice;
  // The answer to a typed target has no suggestions; those of the text stay on screen.
  const [suggestions, setSuggestions] = React.useState<TargetSuggestion[]>([]);
  React.useEffect(() => {
    if (preview && target === "") setSuggestions(preview.suggestions ?? []);
  }, [preview, target]);
  // The field stays while it has text, also when the text of the task names a target by then.
  const android = preview?.reason === "android" && target === "";
  const choosing = !android && (target !== "" || refusal !== null || (preview !== null && preview.target === ""));
  const confirming = refusal?.code === "target_confirm" || (confirmTarget && target !== "");

  if (!choosing) {
    return (
      <div className="flex min-h-9 items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2 text-sm" role="status">
        {pending ? <Spinner /> : <CrosshairIcon className="size-4 shrink-0 text-muted-foreground" />}
        {preview?.target ? (
          <span className="min-w-0">
            <span className="font-medium">{t("Target")}</span>{" "}
            <code className="break-all font-mono text-xs">{preview.target}</code>
            <span className="block text-muted-foreground text-xs">
              {t("Read from the text and rules of the task. The task starts here.")}
            </span>
          </span>
        ) : (
          <span className="text-muted-foreground text-xs">
            {android
              ? t("An Android task needs no web target. It starts without one.")
              : t("The target is read from the text and rules of the task, and shown here before the start.")}
          </span>
        )}
      </div>
    );
  }

  return (
    <div className="grid gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3">
      <div className="flex items-start gap-2 text-amber-900 text-sm dark:text-amber-200" role="status">
        {pending ? <Spinner className="mt-0.5 shrink-0" /> : <TriangleAlertIcon className="mt-0.5 size-4 shrink-0" />}
        <span className="min-w-0 break-words">
          {preview?.target ? (
            <>
              <span className="font-medium">{t("Target")}</span>{" "}
              <code className="break-all font-mono text-xs">{preview.target}</code>
            </>
          ) : (
            <span className="font-medium">
              {preview ? noTargetText(preview.reason) : t("The target below cannot be used yet.")}
            </span>
          )}
          {preview && !preview.target && !startWithoutTarget && (
            <span className="block text-xs">
              {t("Without a choice here the task is created but waits: no agent runs and no request goes out.")}
            </span>
          )}
        </span>
      </div>
      <TargetSuggestions
        suggestions={suggestions}
        picked={target}
        disabled={disabled || startWithoutTarget}
        onPick={(picked) => onChange({ target: picked })}
      />
      <div className="grid gap-1.5">
        <Label htmlFor={`${id}-target`}>{t("Target")}</Label>
        <Input
          id={`${id}-target`}
          className="bg-background"
          placeholder="https://shop.example.com"
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          value={target}
          disabled={disabled || startWithoutTarget}
          aria-invalid={refusal !== null}
          aria-describedby={refusal ? `${id}-refusal` : undefined}
          onChange={(e) => onChange({ target: e.target.value })}
        />
        <p id={`${id}-refusal`} role="alert" className="break-words text-destructive text-xs empty:hidden">
          {refusal && refusalText(refusal)}
        </p>
      </div>
      {confirming && (
        <div className="flex items-start gap-2">
          <Checkbox
            id={`${id}-confirm`}
            className="mt-0.5 bg-background"
            checked={confirmTarget}
            disabled={disabled}
            onCheckedChange={(checked) => onChange({ confirmTarget: checked === true })}
          />
          <Label htmlFor={`${id}-confirm`} className="leading-5">
            {t("Use this target anyway (recorded in the activity with your name)")}
          </Label>
        </div>
      )}
      <div className="flex items-start gap-2">
        <Checkbox
          id={`${id}-without`}
          className="mt-0.5 bg-background"
          checked={startWithoutTarget}
          disabled={disabled || target !== ""}
          onCheckedChange={(checked) => onChange({ startWithoutTarget: checked === true })}
        />
        <Label htmlFor={`${id}-without`} className="leading-5">
          {t("Start without a target")}
        </Label>
      </div>
    </div>
  );
}
