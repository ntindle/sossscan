/**
 * The RateLimit-Policy and RateLimit headers for the per-address limits in lib/limits.ts, as
 * draft-ietf-httpapi-ratelimit-headers-12 (https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/)
 * describes them. RateLimit-Policy is the limit itself: `"scan-minute";q=6;w=60`. RateLimit is what's left of it:
 * `"scan-minute";a=5;w=60`, where `a` is the requests still allowed and `w` the seconds until the oldest counted one
 * stops counting. The draft may still change, so the format lives only here.
 *
 * Each server instance counts on its own (lib/limits.ts), so RateLimit gives the count of the instance that answered.
 * The draft treats both fields as hints ("Conveyed quota hints do not imply any service guarantee"); Retry-After on a
 * 429 is the one to obey.
 */

/** One of a bucket's limits, and how much of it one address has left. */
export type LimitItem = {
  /** The policy's name, such as "scan-minute". */
  name: string;
  /** Requests allowed in the window. */
  quota: number;
  /** The window, in seconds. */
  window: number;
  /** Requests still allowed now. */
  available: number;
  /** Seconds until the oldest request counted in the window stops counting (the whole window when none counts). */
  reset: number;
};

/** The headers for these limits. Without `state`, only the policy, which is the same for everyone. */
export function limitHeaders(items: readonly LimitItem[], { state = true } = {}): Record<string, string> {
  const headers: Record<string, string> = {
    'RateLimit-Policy': items.map((i) => `"${i.name}";q=${i.quota};w=${i.window}`).join(', '),
  };
  if (state) headers.RateLimit = items.map((i) => `"${i.name}";a=${i.available};w=${i.reset}`).join(', ');
  return headers;
}

/** What rateLimit() counted for each request it let through, for withLimitHeaders() to report. */
const counted = new WeakMap<Request, readonly LimitItem[]>();

export function recordLimits(req: Request, items: readonly LimitItem[]): void {
  counted.set(req, items);
}

/**
 * The response, with the limit headers for its request added when a limit counted it (route() in lib/http.ts does this
 * for every route). A response a shared cache may keep gets only the policy: its RateLimit would be someone else's
 * count to whoever got the cached copy. Redirects get neither, as the draft asks.
 */
export function withLimitHeaders(req: unknown, res: Response): Response {
  const items = req instanceof Request ? counted.get(req) : undefined;
  if (!items || (res.status >= 300 && res.status < 400)) return res;
  const shared = /\b(?:public|s-maxage)\b/i.test(res.headers.get('cache-control') || '');
  try {
    for (const [name, value] of Object.entries(limitHeaders(items, { state: !shared }))) {
      if (!res.headers.has(name)) res.headers.set(name, value);
    }
  } catch {
    // A response whose headers can't change (one passed through from fetch) goes out as it is.
  }
  return res;
}
