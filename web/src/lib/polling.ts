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

// createReloader keeps at most one load open. poll joins the open one. refresh,
// for use after a user action, cancels it and loads at once: its answer may
// predate the action, and the user must not wait for it. load gets a signal and
// must drop its result once that is aborted. A load that hangs (a dropped VPN link)
// is given up after RELOAD_TIMEOUT_MS, so that it cannot block the later ones.
const RELOAD_TIMEOUT_MS = 60_000;

export function createReloader(load: (signal: AbortSignal) => Promise<void>) {
  let open: { controller: AbortController; done: Promise<void> } | undefined;
  const start = (): Promise<void> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), RELOAD_TIMEOUT_MS);
    const done = load(controller.signal).finally(() => {
      clearTimeout(timer);
      if (open?.controller === controller) open = undefined;
    });
    open = { controller, done };
    return done;
  };
  const cancel = () => {
    open?.controller.abort();
    open = undefined;
  };
  return {
    poll: (): Promise<void> => open?.done ?? start(),
    refresh: (): Promise<void> => {
      cancel();
      return start();
    },
    cancel,
  };
}

// pollNow runs an async callback at once and then like setVisibleInterval. The
// first interval run also waits for the immediate one, so they never overlap.
export function pollNow(callback: () => Promise<unknown>, delay: number): () => void {
  let first: Promise<unknown> | undefined = callback()
    .catch(() => undefined)
    .finally(() => {
      first = undefined;
    });
  return setVisibleInterval(() => first ?? callback(), delay);
}
