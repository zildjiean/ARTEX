"use client";

import * as React from "react";

import { CrosshairIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { noTargetText, refusalText, targetRefusal } from "@/lib/task-target";

import {
  TargetCheckFailed,
  TargetConfirm,
  TargetNotes,
  TargetSuggestions,
  TargetTextNotes,
  targetIsReady,
  useTargetCheck,
} from "../../_components/task-target-field";

// TargetWaitBanner ends the wait of a task without a target: a person names the target, or
// starts the task without one. What speaks against the target stands beside it, as in the
// form of a new task.
export function TargetWaitBanner({ taskId, onStarted }: { taskId: string; onStarted: () => void }) {
  const id = React.useId();
  const [typed, setTyped] = React.useState<string | null>(null);
  const [confirmed, setConfirmed] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const input = React.useRef<HTMLInputElement>(null);
  const check = useTargetCheck({ id: taskId, target: typed === null ? null : typed.trim() }, api.taskTargetState);
  const { target, ofText, reasons, problem } = check;
  const choose = (next: string) => {
    setTyped(next);
    setConfirmed(false);
  };

  const start = async (choice: Parameters<typeof api.chooseTaskTarget>[1]) => {
    setBusy(true);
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
      setConfirmed(false);
      check.retry(); // the task or its rules may have changed
      input.current?.focus(); // the button was disabled and lost the focus
      toast.error(refused ? refusalText(refused) : t("Operation failed: {error}", { error: (error as Error).message }));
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
            {ofText?.reason && `${noTargetText(ofText)} `}
            {t("No agent runs and no request goes out until you choose the target or start the task without one.")}
          </p>
          {typed === null && target !== "" && (
            <p className="text-xs">{t("The target of the text is filled in for you. Check it, then start.")}</p>
          )}
          <p className="text-xs empty:hidden">
            <TargetTextNotes
              ofText={ofText}
              filledIn={typed === null && target !== ""}
              before={t("The text was not checked for its meaning. Read it before you start the task.")}
            />
          </p>
        </div>
      </div>
      <TargetSuggestions suggestions={ofText?.suggestions ?? []} picked={target} disabled={busy} onPick={choose} />
      <TargetNotes id={id} check={check} />
      {check.error !== "" && <TargetCheckFailed error={check.error} onRetry={check.retry} />}
      {reasons.length > 0 && (
        <TargetConfirm id={id} target={target} checked={confirmed} disabled={busy} onChange={setConfirmed} />
      )}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (target && targetIsReady(check, confirmed)) {
            void start({ target, targetShown: check.shown, confirmTarget: confirmed });
          }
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
          value={typed ?? target}
          readOnly={busy}
          aria-invalid={problem !== null || reasons.length > 0}
          aria-describedby={problem || reasons.length > 0 ? `${id}-refusal` : undefined}
          onChange={(e) => choose(e.target.value)}
        />
        <Button type="submit" disabled={busy || !target || !targetIsReady(check, confirmed)}>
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
    </section>
  );
}
