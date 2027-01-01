"use client";

import * as React from "react";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownIcon, ArrowUpIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  type FindingStepDraft,
  findingStepsEditorReducer,
  initialFindingStepsEditorState,
  MAX_FINDING_STEPS,
  STEP_LIMITS,
  stepsComplete,
  stepsToSave,
} from "@/components/_state/finding-steps-editor.reducer";
import { type FindingPicturesContext, pictureTime } from "@/components/finding-picture-parts";
import {
  AddPictureButton,
  NoPictureReasonBox,
  PictureFigure,
  UncheckedPicturesNote,
} from "@/components/finding-pictures";
import { EVIDENCE_ROLES } from "@/components/finding-traffic-panel";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { statusMeta } from "@/lib/status";
import type {
  FindingPicture,
  FindingStep,
  FindingStepInput,
  FindingSteps,
  FindingTrafficBinding,
  SeverityLimit,
} from "@/lib/types";

// Every text of a step can come from a model or from the target. It is shown as
// plain text only: no Markdown, no HTML, and an address is not a link.
const TEXT = "min-w-0 whitespace-pre-wrap wrap-anywhere";
const NO_TRAFFIC = "none";

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className={TEXT}>{children}</dd>
    </>
  );
}

function StepView({
  step,
  number,
  picture,
  context,
}: {
  step: FindingStep;
  number: number;
  /** The picture the step names, with its number in the card. */
  picture?: { data: FindingPicture; number: number };
  context: FindingPicturesContext;
}) {
  return (
    <li className={`grid min-w-0 gap-4 rounded-md border p-3 ${picture ? "@3xl:grid-cols-2" : ""}`}>
      <div className="flex min-w-0 gap-2.5">
        <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-foreground font-medium text-background text-xs tabular-nums">
          {number}
        </span>
        <div className="flex min-w-0 flex-1 flex-col gap-2 text-sm">
          <p className={`font-medium ${TEXT}`}>{step.action}</p>
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1">
            {step.url ? (
              <Row label={t("Address")}>
                <span className="break-all font-mono text-xs">{step.url}</span>
              </Row>
            ) : null}
            {step.expected ? <Row label={t("Expected")}>{step.expected}</Row> : null}
            {step.seen ? <Row label={t("Seen")}>{step.seen}</Row> : null}
            {step.traffic_id ? (
              <Row label={t("Traffic")}>
                {step.evidence ? (
                  <span className="flex flex-wrap gap-1.5">
                    <Badge variant="outline">{t("Evidence #{id}", { id: step.evidence.id })}</Badge>
                    <Badge variant="secondary">{EVIDENCE_ROLES[step.evidence.role]}</Badge>
                  </span>
                ) : (
                  <span className="text-muted-foreground">{t("Not linked: {id}", { id: step.traffic_id })}</span>
                )}
                {step.warnings?.includes("request_gone") ? (
                  <span className="block text-amber-800 dark:text-amber-300">
                    {t("There is no such recorded request. It was deleted, or its ID is wrong.")}
                  </span>
                ) : null}
              </Row>
            ) : null}
          </dl>
          {step.detail ? (
            <pre className={`max-h-64 overflow-y-auto rounded-md bg-muted px-3 py-2 font-mono text-xs ${TEXT}`}>
              {step.detail}
            </pre>
          ) : null}
          {!picture && step.no_picture ? (
            <p className={`text-muted-foreground ${TEXT}`}>{t("No picture: {reason}", { reason: step.no_picture })}</p>
          ) : null}
        </div>
      </div>
      {picture ? <PictureFigure picture={picture.data} number={picture.number} context={context} /> : null}
    </li>
  );
}

export type FindingStepsState = {
  findingId: string;
  contextTask?: string;
  /** null until the steps of this finding are loaded. */
  data: FindingSteps | null;
  error: string;
  reload: () => void;
  onSaved: (steps: FindingSteps) => void;
};

/**
 * The steps of one finding, for the card and for the "Add steps" button, which
 * sit in different places of the page.
 */
export function useFindingSteps(
  findingId: string,
  contextTask: string | undefined,
  enabled: boolean,
): FindingStepsState {
  const queryClient = useQueryClient();
  const queryKey = queryKeys.findingSteps(findingId, contextTask);
  const query = useQuery({ queryKey, queryFn: () => api.findingSteps(findingId, contextTask), enabled });
  return {
    findingId,
    contextTask,
    data: query.data ?? null,
    error: query.isError ? query.error.message : "",
    reload: () => void refreshQueries(queryClient, { queryKey }),
    onSaved: (steps) => void writeQueryData(queryClient, queryKey, steps),
  };
}

/**
 * The way to the first steps or picture of a finding that has neither, for the head
 * of a card; nothing for any other finding.
 */
export function AddFindingStepsButton({ steps, readOnly }: { steps: FindingStepsState; readOnly?: boolean }) {
  // The list the open window started from. If an agent adds steps meanwhile, the
  // window stays with its text, and saving it reports the conflict.
  const [editing, setEditing] = React.useState<FindingSteps | null>(null);
  const data = editing?.finding_id === steps.findingId ? editing : steps.data;
  if (readOnly || !data || data.steps.length > 0 || data.pictures.length > 0) return null;
  return (
    <>
      <FindingStepsEditor
        key={steps.findingId}
        steps={steps}
        data={data}
        onOpenChange={(open) => setEditing(open ? data : null)}
      />
      <AddPictureButton context={steps} count={0} />
    </>
  );
}

/** Why the severity is lower than the agent reported it. */
export function severityLimitText({ reported, script_ran, browser_off }: SeverityLimit) {
  const label = statusMeta("severity", reported).label;
  if (script_ran)
    return t(
      'Reported as "{label}". A picture now shows that the script of the XSS runs. Raise the severity if it fits.',
      {
        label,
      },
    );
  if (browser_off)
    return t(
      'Reported as "{label}", but nothing showed that the script of the XSS runs in a browser, and this task does not use one. If you have seen it run, raise the severity.',
      { label },
    );
  return t(
    'Reported as "{label}", but no browser showed that the script of the XSS runs. Once a picture shows it, this severity comes back by itself, unless you choose one. If you have seen it run, raise the severity.',
    { label },
  );
}

export function FindingStepsPanel({ steps, readOnly }: { steps: FindingStepsState; readOnly?: boolean }) {
  const { data, error, reload } = steps;
  // A finding without steps and pictures has no card, only the note that a picture is missing. A failed reload keeps the card, and with
  // it a window that is open.
  return (
    <>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            {t("The steps could not be loaded: {error}", { error })}
            <Button variant="link" onClick={reload}>
              {t("Retry")}
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}
      {data && (data.steps.length > 0 || data.pictures.length > 0) ? (
        <StepsCard steps={steps} data={data} readOnly={readOnly} />
      ) : data?.no_picture_reason === "missing" ? (
        <NoPictureReasonBox reason="missing" />
      ) : null}
    </>
  );
}

function StepsCard({ steps, data, readOnly }: { steps: FindingStepsState; data: FindingSteps; readOnly?: boolean }) {
  const { pictures } = data;
  const context: FindingPicturesContext = { ...steps, readOnly };
  const find = (id?: string) => {
    const index = id ? pictures.findIndex((p) => p.id === id) : -1;
    return index < 0 ? undefined : { data: pictures[index], number: index + 1 };
  };
  const inSteps = new Set(data.steps.map((step) => step.picture_id));
  const others = pictures.flatMap((picture, index) =>
    inSteps.has(picture.id) ? [] : [{ data: picture, number: index + 1 }],
  );
  return (
    <Card className="@container">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-semibold">
            {t("Steps and pictures")} ({data.steps.length} · {pictures.length})
          </h2>
          {readOnly ? null : (
            <div className="flex flex-wrap gap-2">
              <FindingStepsEditor key={steps.findingId} steps={steps} data={data} />
              <AddPictureButton context={context} count={pictures.length} />
            </div>
          )}
        </div>
        <CardDescription>{t("What to do, what should happen and what happened, in order.")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <UncheckedPicturesNote pictures={pictures} />
        {data.no_picture_reason ? <NoPictureReasonBox reason={data.no_picture_reason} /> : null}
        <ol className="flex flex-col gap-3">
          {data.steps.map((step, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: a step has no id, and its number is its place in the list.
            <StepView key={index} step={step} number={index + 1} picture={find(step.picture_id)} context={context} />
          ))}
        </ol>
        {others.length > 0 ? (
          <section className="flex flex-col gap-3">
            {data.steps.length > 0 ? (
              <h3 className="font-medium text-sm">{t("Pictures that belong to no step")}</h3>
            ) : null}
            <div className="grid @3xl:grid-cols-2 gap-4">
              {others.map(({ data: picture, number }) => (
                <PictureFigure key={picture.id} picture={picture} number={number} context={context} />
              ))}
            </div>
          </section>
        ) : null}
      </CardContent>
    </Card>
  );
}

/** The button and its window: "Edit steps", or "Add steps" while the finding has none. */
function FindingStepsEditor({
  steps,
  data,
  onOpenChange,
}: {
  steps: FindingStepsState;
  data: FindingSteps;
  onOpenChange?: (open: boolean) => void;
}) {
  const { findingId, contextTask, onSaved } = steps;
  const adding = data.steps.length === 0;
  const label = adding ? t("Add steps") : t("Edit steps");
  const [state, dispatch] = React.useReducer(findingStepsEditorReducer, initialFindingStepsEditorState);
  const [bindings, setBindings] = React.useState<FindingTrafficBinding[]>([]);
  const [busy, setBusy] = React.useState(false);

  function open() {
    dispatch({ type: "opened", version: data.version, steps: data.steps });
    onOpenChange?.(true);
    api
      .findingTraffic(findingId, contextTask)
      .then((traffic) => setBindings(traffic.bindings))
      .catch((e: Error) => toast.error(e.message));
  }

  function close() {
    dispatch({ type: "closed" });
    onOpenChange?.(false);
  }

  async function save() {
    if (state.version === null) return;
    setBusy(true);
    try {
      onSaved(await api.saveFindingSteps(findingId, state.version, stepsToSave(state), contextTask));
      close();
      toast.success(t("Steps updated"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Button variant="outline" size="sm" onClick={open}>
        {adding ? <PlusIcon data-icon="inline-start" /> : <PencilIcon data-icon="inline-start" />}
        {label}
      </Button>
      <Dialog
        open={state.version !== null}
        onOpenChange={(next) => {
          if (!next && !busy) close();
        }}
      >
        {/* A click beside the window must not throw an edit away. */}
        <DialogContent className="max-h-[90vh] sm:max-w-3xl" onInteractOutside={(e) => e.preventDefault()}>
          <DialogHeader>
            <DialogTitle>{label}</DialogTitle>
            <DialogDescription>
              {t("Steps are plain text. After you save, the agents no longer change them.")}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-4">
            {state.steps.map((step, index) => (
              <StepFields
                key={step.key}
                step={step}
                number={index + 1}
                last={index === state.steps.length - 1}
                bindings={bindings}
                pictures={data.pictures}
                onChange={(patch) => dispatch({ type: "changed", key: step.key, patch })}
                onMove={(delta) => dispatch({ type: "moved", key: step.key, delta })}
                onRemove={() => dispatch({ type: "removed", key: step.key })}
              />
            ))}
            {state.steps.length === 0 && !adding ? (
              <Alert>
                <AlertDescription>
                  {t("Without steps this card disappears. You or an agent can add steps again.")}
                </AlertDescription>
              </Alert>
            ) : null}
            <div className="flex flex-wrap items-center gap-3">
              <Button
                variant="outline"
                size="sm"
                disabled={state.steps.length >= MAX_FINDING_STEPS}
                onClick={() => dispatch({ type: "added" })}
              >
                <PlusIcon data-icon="inline-start" />
                {t("Add step")}
              </Button>
              <span className="text-muted-foreground text-xs">
                {t("{count} of {max} steps", { count: state.steps.length, max: MAX_FINDING_STEPS })}
              </span>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" disabled={busy} onClick={close}>
              {t("Cancel")}
            </Button>
            <Button
              disabled={busy || !stepsComplete(state) || (adding && state.steps.length === 0)}
              onClick={() => void save()}
            >
              {t("Save steps")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function StepFields({
  step,
  number,
  last,
  bindings,
  pictures,
  onChange,
  onMove,
  onRemove,
}: {
  step: FindingStepDraft;
  number: number;
  last: boolean;
  bindings: FindingTrafficBinding[];
  pictures: FindingPicture[];
  onChange: (patch: Partial<FindingStepInput>) => void;
  onMove: (delta: 1 | -1) => void;
  onRemove: () => void;
}) {
  const id = (field: string) => `step-${step.key}-${field}`;
  const pictureKnown = pictures.some((p) => p.id === step.picture_id);
  const linked = bindings.some((b) => b.snapshot.source_traffic_id === step.traffic_id);
  return (
    <fieldset className="flex min-w-0 flex-col gap-3 rounded-md border p-3">
      <div className="flex items-center justify-between gap-2">
        <legend className="float-left font-medium text-sm">{t("Step {n}", { n: number })}</legend>
        <div className="flex gap-1">
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={t("Move step {n} up", { n: number })}
            disabled={number === 1}
            onClick={() => onMove(-1)}
          >
            <ArrowUpIcon />
          </Button>
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={t("Move step {n} down", { n: number })}
            disabled={last}
            onClick={() => onMove(1)}
          >
            <ArrowDownIcon />
          </Button>
          <Button variant="ghost" size="icon-sm" aria-label={t("Remove step {n}", { n: number })} onClick={onRemove}>
            <Trash2Icon />
          </Button>
        </div>
      </div>
      <FieldGroup className="gap-3">
        <Field>
          <FieldLabel htmlFor={id("action")}>{t("What to do")}</FieldLabel>
          <Input
            id={id("action")}
            required
            maxLength={STEP_LIMITS.action}
            value={step.action}
            onChange={(e) => onChange({ action: e.target.value })}
          />
        </Field>
        <Field>
          <FieldLabel htmlFor={id("url")}>{t("Address")}</FieldLabel>
          <Input
            id={id("url")}
            className="font-mono md:text-xs"
            maxLength={STEP_LIMITS.url}
            value={step.url}
            onChange={(e) => onChange({ url: e.target.value })}
          />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field>
            <FieldLabel htmlFor={id("expected")}>{t("Expected")}</FieldLabel>
            <Textarea
              id={id("expected")}
              className="max-h-40 min-h-9"
              maxLength={STEP_LIMITS.expected}
              value={step.expected}
              onChange={(e) => onChange({ expected: e.target.value })}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor={id("seen")}>{t("Seen")}</FieldLabel>
            <Textarea
              id={id("seen")}
              className="max-h-40 min-h-9"
              maxLength={STEP_LIMITS.seen}
              value={step.seen}
              onChange={(e) => onChange({ seen: e.target.value })}
            />
          </Field>
        </div>
        <Field>
          <FieldLabel htmlFor={id("detail")}>{t("Request or command, and the key response")}</FieldLabel>
          <Textarea
            id={id("detail")}
            className="max-h-48 min-h-9 font-mono md:text-xs"
            maxLength={STEP_LIMITS.detail}
            value={step.detail}
            onChange={(e) => onChange({ detail: e.target.value })}
          />
        </Field>
        <Field>
          <FieldLabel htmlFor={id("traffic")}>{t("Linked traffic")}</FieldLabel>
          <Select
            value={step.traffic_id || NO_TRAFFIC}
            onValueChange={(v) => onChange({ traffic_id: v === NO_TRAFFIC ? "" : v })}
          >
            <SelectTrigger id={id("traffic")} className="w-full min-w-0 *:data-[slot=select-value]:truncate">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value={NO_TRAFFIC}>{t("None")}</SelectItem>
                {step.traffic_id && !linked ? (
                  <SelectItem value={step.traffic_id}>{t("Not linked: {id}", { id: step.traffic_id })}</SelectItem>
                ) : null}
                {bindings.map((b) => (
                  <SelectItem key={b.id} value={b.snapshot.source_traffic_id}>
                    {t("Evidence #{id}", { id: b.id })} · {EVIDENCE_ROLES[b.role]}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          {pictures.length > 0 ? (
            <Field>
              <FieldLabel htmlFor={id("picture")}>{t("Picture")}</FieldLabel>
              <Select
                value={pictureKnown ? step.picture_id : NO_TRAFFIC}
                onValueChange={(v) => onChange({ picture_id: v === NO_TRAFFIC ? "" : v })}
              >
                <SelectTrigger id={id("picture")} className="w-full min-w-0">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value={NO_TRAFFIC}>{t("None")}</SelectItem>
                    {pictures.map((p, index) => (
                      <SelectItem key={p.id} value={p.id}>
                        {t("Picture {n}", { n: index + 1 })} · {pictureTime(p)}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
          ) : null}
          {pictureKnown ? null : (
            <Field>
              <FieldLabel htmlFor={id("no-picture")}>{t("Why there is no picture")}</FieldLabel>
              <Input
                id={id("no-picture")}
                maxLength={STEP_LIMITS.no_picture}
                value={step.no_picture}
                onChange={(e) => onChange({ no_picture: e.target.value })}
              />
            </Field>
          )}
        </div>
      </FieldGroup>
    </fieldset>
  );
}
