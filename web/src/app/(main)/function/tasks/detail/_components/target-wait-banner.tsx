"use client";

import * as React from "react";

import { CrosshairIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import {
  noTargetText,
  refusalText,
  suggestionWarning,
  type TargetPreview,
  type TargetRefusal,
  targetRefusal,
} from "@/lib/task-target";
import { cn } from "@/lib/utils";

import { REFUSAL_TEXT, TargetSuggestions } from "../../_components/task-target-field";

// TargetWaitBanner ends the wait of a task without a target: a person names the target, or
// starts the task without one. A host that the text excludes or that is outside the scope
// needs a second click; a block rule is final.
export function TargetWaitBanner({ taskId, onStarted }: { taskId: string; onStarted: () => void }) {
  const id = React.useId();
  const [target, setTarget] = React.useState("");
  const [refusal, setRefusal] = React.useState<TargetRefusal | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [state, setState] = React.useState<TargetPreview | null>(null);
  const input = React.useRef<HTMLInputElement>(null);
  const suggestions = state?.suggestions ?? [];
  const only = state?.fill ?? "";
  const filled = only !== "" && target === only;
  const warning = filled && !refusal ? suggestions.map(suggestionWarning).join("") : "";
  React.useEffect(() => {
    const ctl = new AbortController();
    api.taskTargetState(taskId, ctl.signal).then(
      (found) => {
        if (ctl.signal.aborted) return;
        setState(found);
        // Filled beforehand, so that one click confirms it. It never starts by itself.
        setTarget((typed) => typed || (found.fill ?? ""));
      },
      () => {
        // the field works without it
      },
    );
    return () => ctl.abort();
  }, [taskId]);

  const start = async (choice: Parameters<typeof api.chooseTaskTarget>[1]) => {
    setBusy(true);
    setRefusal(null);
    try {
      const task = await api.chooseTaskTarget(taskId, choice);
      if (task.start_error) {
        toast.error(t("The choice is stored, but the task did not start: {error}", { error: task.start_error }));
      } else {
        toast.success(task.queued ? t("Task queued") : t("Task started"));
      }
      onStarted();
    } catch (error) {
      const refused = targetRefusal(error);
      setRefusal(refused);
      if (refused) input.current?.focus(); // the button was disabled and lost the focus
      if (!refused) toast.error(t("Operation failed: {error}", { error: (error as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-labelledby={`${id}-title`}
      className="grid shrink-0 gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2.5 text-amber-900 text-sm dark:text-amber-200"
    >
      <div className="flex items-start gap-2">
        <CrosshairIcon className="mt-0.5 size-4 shrink-0" />
        <div className="min-w-0">
          <h2 id={`${id}-title`} className="font-semibold">
            {t("This task waits for a target")}
          </h2>
          <p className="text-xs">
            {state?.reason && `${noTargetText(state)} `}
            {t("No agent runs and no request goes out until you choose the target or start the task without one.")}
          </p>
          {filled && <p className="text-xs">{t("The only suggestion is filled in for you. Check it, then start.")}</p>}
        </div>
      </div>
      <TargetSuggestions
        suggestions={suggestions}
        picked={target}
        disabled={busy}
        onPick={(picked) => {
          setTarget(picked);
          setRefusal(null);
        }}
      />
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (target.trim()) void start({ target: target.trim(), warningShown: warning !== "" });
        }}
      >
        <Input
          ref={input}
          className="h-8 min-w-0 basis-full bg-background text-foreground sm:max-w-sm sm:flex-1 sm:basis-auto"
          aria-label={t("Target")}
          placeholder="https://shop.example.com"
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          value={target}
          readOnly={busy}
          aria-invalid={refusal !== null}
          aria-describedby={refusal || warning ? `${id}-refusal` : undefined}
          onChange={(e) => {
            setTarget(e.target.value);
            setRefusal(null);
          }}
        />
        <Button type="submit" disabled={busy || !target.trim()}>
          {t("Start with this target")}
        </Button>
        <Button
          type="button"
          variant="outline"
          className="text-foreground"
          disabled={busy}
          onClick={() => void start({ startWithoutTarget: true })}
        >
          {t("Start without a target")}
        </Button>
      </form>
      <div role="alert" className={cn("flex flex-wrap items-center gap-2 text-xs empty:hidden", REFUSAL_TEXT)}>
        {(refusal || warning) && (
          <span id={`${id}-refusal`} className="min-w-0 break-words">
            {refusal ? refusalText(refusal) : warning}
          </span>
        )}
        {refusal?.code === "target_confirm" && (
          <Button
            size="sm"
            variant="outline"
            className="text-foreground"
            disabled={busy}
            onClick={() => void start({ target: target.trim(), confirmTarget: true })}
          >
            {t("Use this target anyway")}
          </Button>
        )}
      </div>
    </section>
  );
}
