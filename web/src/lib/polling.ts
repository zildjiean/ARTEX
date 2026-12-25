// Background browser tabs must not keep downloading snapshots. A poll that
// returns a promise completes before the next interval starts; focus refreshes
// immediately, without creating a second request while one is still running.
export function setVisibleInterval(callback: () => unknown | Promise<unknown>, delay: number): () => void {
  let stopped = false;
  let running = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const visible = () => typeof document === "undefined" || document.visibilityState !== "hidden";
  const clear = () => {
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
  };
  const schedule = () => {
    clear();
    if (!stopped && visible()) timer = setTimeout(() => void run(), delay);
  };
  const run = async () => {
    clear();
    if (stopped || running || !visible()) return;
    running = true;
    try {
      await callback();
    } catch {
      // Existing loaders own their error UI; transient polling failures retry.
    } finally {
      running = false;
      schedule();
    }
  };
  const onVisibility = () => {
    clear();
    if (visible()) void run();
  };
  if (typeof document !== "undefined") document.addEventListener("visibilitychange", onVisibility);
  schedule();
  return () => {
    stopped = true;
    clear();
    if (typeof document !== "undefined") document.removeEventListener("visibilitychange", onVisibility);
  };
}

// A request is given up after REQUEST_TIMEOUT_MS, and when no answer has begun
// after NO_ANSWER_MS: its connection may be dead, and it holds one of the few the
// browser opens. After PATIENT_AFTER such requests in a row the line may just be
// slow, so the later ones get PATIENT_NO_ANSWER_MS.
const REQUEST_TIMEOUT_MS = 60_000;
const NO_ANSWER_MS = 10_000;
const PATIENT_AFTER = 3;
const PATIENT_NO_ANSWER_MS = 30_000;

export type Poller = {
  /** For use after a user action: drops the open requests, whose answers may
   * predate the action, and asks at once. Resolves when an answer came or all failed. */
  refresh: () => Promise<void>;
  /** Drops the open requests; polling goes on. */
  cancel: () => void;
  stop: () => void;
};

// startPolling asks at once and then every delay ms while the tab is visible.
// One lost answer must not hold back the later ones, and a connection slower
// than one round must still get its data. So a round does not wait for the open
// request, and at most two are open: the oldest, which keeps its time, and
// the newest, which the next round replaces. An answer drops all older requests,
// so an older answer never replaces a newer one. ask should pass its signal on.
export function startPolling<T>({
  ask,
  apply,
  failed,
  delay,
}: {
  ask: (signal: AbortSignal) => Promise<T>;
  apply: (answer: T) => void;
  failed?: (error: unknown) => void;
  delay: number;
}): Poller {
  type Timer = ReturnType<typeof setTimeout>;
  type Request = { controller: AbortController; timeout: Timer; noAnswer: Timer };
  let open: Request[] = []; // oldest first
  let waiting: (() => void)[] = [];
  let lastStart = 0;
  let unanswered = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  const visible = () => typeof document === "undefined" || document.visibilityState !== "hidden";
  const drop = (requests: Request[]) => {
    open = open.filter((request) => !requests.includes(request));
    for (const { controller, timeout, noAnswer } of requests) {
      clearTimeout(timeout);
      clearTimeout(noAnswer);
      controller.abort();
    }
  };
  const release = () => {
    const done = waiting;
    waiting = [];
    for (const resolve of done) resolve();
  };
  const schedule = () => {
    clearTimeout(timer);
    if (!stopped && visible()) timer = setTimeout(start, Math.max(0, lastStart + delay - performance.now()));
  };
  const start = () => {
    drop(open.slice(1));
    const controller = new AbortController();
    const fail = (error: unknown) => {
      if (!open.includes(request)) return;
      drop([request]);
      failed?.(error);
      if (open.length === 0) release();
    };
    const giveUp = () => fail(new Error("Request timed out"));
    const request: Request = {
      controller,
      timeout: setTimeout(giveUp, REQUEST_TIMEOUT_MS),
      noAnswer: setTimeout(
        () => {
          unanswered++;
          giveUp();
        },
        unanswered < PATIENT_AFTER ? NO_ANSWER_MS : PATIENT_NO_ANSWER_MS,
      ),
    };
    // Sent by apiFetch. Once every answer of this round has begun, a large one may take its time.
    let waitingFor = 0;
    controller.signal.addEventListener("request", () => waitingFor++);
    controller.signal.addEventListener("answer", () => {
      if (--waitingFor === 0) clearTimeout(request.noAnswer);
    });
    open.push(request);
    lastStart = performance.now();
    schedule();
    ask(controller.signal).then((answer) => {
      if (!open.includes(request)) return;
      drop(open.slice(0, open.indexOf(request) + 1));
      unanswered = 0;
      apply(answer);
      release();
    }, fail);
  };
  const onVisibility = () => {
    clearTimeout(timer);
    if (!visible()) return;
    if (open.length === 0) start();
    else schedule();
  };
  if (typeof document !== "undefined") document.addEventListener("visibilitychange", onVisibility);
  start();
  return {
    refresh: () => {
      if (stopped) return Promise.resolve();
      const answered = new Promise<void>((resolve) => waiting.push(resolve));
      drop(open);
      start();
      return answered;
    },
    cancel: () => {
      drop(open);
      release();
    },
    stop: () => {
      stopped = true;
      clearTimeout(timer);
      if (typeof document !== "undefined") document.removeEventListener("visibilitychange", onVisibility);
      drop(open);
      release();
    },
  };
}
