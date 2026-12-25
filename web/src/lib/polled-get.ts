import { ApiError, apiFetch, errorMessage } from "@/lib/api-fetch";

// For callers without a signal; startPolling has its own limit.
const POLLED_GET_TIMEOUT_MS = 60_000;

type Held = { path: string; etag: string; value: unknown };

// createPolledGet returns a GET for answers that are polled, large and mostly
// the same. It keeps the last answer per slot and sends its ETag along; on 304
// the caller gets the kept answer again, on any change the new one at once. The
// server is asked every time, so nothing outdated is shown. Do not modify the result.
export function createPolledGet(request: typeof apiFetch = apiFetch) {
  const slots = new Map<string, Held>();
  return async <T>(slot: string, path: string, signal?: AbortSignal): Promise<T> => {
    const last = slots.get(slot);
    const held = last?.path === path ? last : undefined;
    const r = await request(path, {
      cache: "no-store", // see get in api.ts; the ETag is sent here, not by the browser
      headers: held ? { "If-None-Match": held.etag } : {},
      signal: signal ?? AbortSignal.timeout(POLLED_GET_TIMEOUT_MS),
    });
    if (r.status === 304 && held) return held.value as T;
    if (!r.ok) throw new ApiError(await errorMessage(r, `GET ${path}: ${r.status}`), r.status);
    const value: T = await r.json();
    const etag = r.headers.get("ETag");
    if (etag) slots.set(slot, { path, etag, value });
    else slots.delete(slot);
    return value;
  };
}
