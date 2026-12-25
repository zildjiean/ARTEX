// A connection can die without the browser noticing (a VPN or relay lost its
// state). Over HTTP/2 all requests share one connection, so every later request
// would wait on the dead one until the browser gives it up, a minute or more.
// Browsers never share a connection between requests with and without cookies.
// The API needs no cookie (the session is the Authorization header), so when no
// answer has begun after STALL_MS the later requests take the other kind.
const STALL_MS = 4000;

export function createRouteFetch(request: (path: string, init: RequestInit) => Promise<Response>) {
  let credentials: "same-origin" | "omit" = "same-origin";
  let needsCookie = false;
  return async (path: string, init: RequestInit): Promise<Response> => {
    const used = credentials;
    const stall = setTimeout(() => {
      // Only the first stalled request switches, not each of those beside it.
      if (credentials === used) credentials = used === "omit" || needsCookie ? "same-origin" : "omit";
    }, STALL_MS);
    // startPolling gives a request without a begun answer less time.
    init.signal?.dispatchEvent(new Event("request"));
    try {
      const r = await request(path, { ...init, credentials: used });
      init.signal?.dispatchEvent(new Event("answer"));
      if (used === "same-origin" || (r.status !== 401 && r.status !== 403)) return r;
      // A proxy in front of the panel may want its own cookie. The request was
      // refused, so it is safe to send again; the answer with cookies counts.
      const again = await request(path, { ...init, credentials: "same-origin" });
      if (again.status !== r.status) {
        needsCookie = true;
        credentials = "same-origin";
      }
      return again;
    } catch (error) {
      // Such a proxy may also answer with a redirect, which apiFetch refuses.
      if (used === "omit" && !init.signal?.aborted) credentials = "same-origin";
      throw error;
    } finally {
      clearTimeout(stall);
    }
  };
}
