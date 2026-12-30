// Concurrent refreshes of the same resource share one request. Separate loaders
// can refresh independently, even when one resource takes longer to respond.
export function createNonOverlappingLoader(load: () => Promise<void>): () => Promise<void> {
  let pending: Promise<void> | undefined;
  return () => {
    pending ??= Promise.resolve()
      .then(load)
      .finally(() => {
        pending = undefined;
      });
    return pending;
  };
}

// Abort a stale or superseded read and settle its caller even if the network ignores abort.
export function loadWithDeadline<T>(
  load: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  parentSignal?: AbortSignal,
): Promise<T> {
  const controller = new AbortController();
  let cleanup: (() => void) | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    const cancel = (reason: unknown) => {
      controller.abort(reason);
      reject(reason);
    };
    const onAbort = () => cancel(parentSignal?.reason ?? new Error("Request cancelled"));
    if (parentSignal?.aborted) {
      onAbort();
      return;
    }
    const timer = setTimeout(() => cancel(new Error("Request timed out")), timeoutMs);
    parentSignal?.addEventListener("abort", onAbort, { once: true });
    cleanup = () => {
      clearTimeout(timer);
      parentSignal?.removeEventListener("abort", onAbort);
    };
  });
  const request = Promise.resolve().then(() => {
    if (controller.signal.aborted) throw controller.signal.reason;
    return load(controller.signal);
  });
  return Promise.race([request, deadline]).finally(cleanup);
}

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

// A request without an answer after this time is given up.
export const REQUEST_TIMEOUT_MS = 60_000;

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
// request, and at most two are open: the oldest, which keeps its full time, and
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
  type Request = { controller: AbortController; timeout: ReturnType<typeof setTimeout> };
  let open: Request[] = []; // oldest first
  let waiting: (() => void)[] = [];
  let lastStart = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  const visible = () => typeof document === "undefined" || document.visibilityState !== "hidden";
  const drop = (requests: Request[]) => {
    open = open.filter((request) => !requests.includes(request));
    for (const { controller, timeout } of requests) {
      clearTimeout(timeout);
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
    const request: Request = {
      controller,
      timeout: setTimeout(() => fail(new Error("Request timed out")), REQUEST_TIMEOUT_MS),
    };
    open.push(request);
    lastStart = performance.now();
    schedule();
    ask(controller.signal).then((answer) => {
      if (!open.includes(request)) return;
      drop(open.slice(0, open.indexOf(request) + 1));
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

// Drain a completed turn's remaining pages before stopping. Only fast-follow
// a page that advances the cursor, so a stale response cannot spin the poller.
export function conversationPollDelay(
  since: number,
  page: { cursor: number; running: boolean; hasMore: boolean },
  initialHistory: "loaded" | "failed",
): number | null {
  // A failed history request replays from zero. Pace the entire replay, even
  // after the first page advances the cursor, without dropping the final page.
  if (page.hasMore && page.cursor > since) return initialHistory === "loaded" ? 0 : 1000;
  return page.running ? 1000 : null;
}
