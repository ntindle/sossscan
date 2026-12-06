/** The public site's hardening: security headers, per-address rate limits, input checks and retired pages. */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import config, { CSP, INLINE, RETIRED } from '@/next.config.ts';
import { HttpError } from '@/lib/http.ts';
import { notFoundHtml, PAGES, pageHtml } from '@/lib/pages.ts';
import { clientIp } from '@/lib/limits.ts';
import { parseRepo } from '@/lib/public-scan.ts';
import { Browser, useTestEnv } from './helpers.ts';

vi.mock('@/lib/public-scan.ts', async (original) => ({
  ...(await original<typeof import('@/lib/public-scan.ts')>()),
  scanOr404: async (repo: string) => ({ repo, results: { x: {} }, cached: false }),
}));

useTestEnv();

const PUBLIC = path.join(process.cwd(), 'public');

it('gives every page and file the security headers', async () => {
  const rules = await config.headers!();
  const all = rules.find((r) => r.source === '/:path*')!;
  const h = Object.fromEntries(all.headers.map((x) => [x.key, x.value]));
  expect(h['Content-Security-Policy']).toBe(CSP);
  expect(CSP).toContain("script-src 'self' 'sha256-");
  expect(CSP).toContain("frame-ancestors 'none'");
  expect(CSP).not.toContain('unsafe-eval');
  expect(h['X-Frame-Options']).toBe('DENY');
  expect(h['X-Content-Type-Options']).toBe('nosniff');
});

/** The files in public/ with this extension, as text. */
const publicFiles = (ext: string) =>
  fs
    .readdirSync(PUBLIC, { recursive: true, encoding: 'utf8' })
    .filter((f) => f.endsWith(ext) && !f.startsWith('download'))
    .map((f) => fs.readFileSync(path.join(PUBLIC, f), 'utf8'));
/** One directive's sources in the CSP, such as "script-src". */
const directive = (name: string) => new RegExp(`(?:^|; )${name} ([^;]*)`).exec(CSP)![1];
const sha256 = (text: string) => `'sha256-${createHash('sha256').update(text).digest('base64')}'`;

it('allows every inline script by its hash, and no others', () => {
  // Every <script> without a src, the JSON-LD data block included (a browser never runs that one, so its hash is
  // harmless). Two that are the same need one hash.
  const inline = new Set(publicFiles('.html').flatMap((p) => [...p.matchAll(INLINE.script)].map((m) => m[1])));
  expect(inline.size).toBeGreaterThanOrEqual(2); // the theme script and the home page's JSON-LD
  const scripts = directive('script-src');
  for (const body of inline) expect(scripts).toContain(sha256(body));
  expect(scripts.split("'sha256-").length - 1).toBe(inline.size);
});

it('allows every inline style by its hash, and nothing else inline: no unsafe-inline and no style attributes', () => {
  const styles = directive('style-src');
  expect(styles).not.toContain('unsafe-inline');
  const inline = new Set(publicFiles('.html').flatMap((p) => [...p.matchAll(INLINE.style)].map((m) => m[1])));
  expect(inline.size).toBe(1); // the home page's plain list for browsers without JavaScript
  for (const body of inline) expect(styles).toContain(sha256(body));
  expect(styles.split("'sha256-").length - 1).toBe(inline.size);
  // The policy would block a style attribute, or a <style> a script makes: the pages and their scripts have none.
  const rendered = [...PAGES.map((p) => pageHtml(p.path)), notFoundHtml()];
  for (const text of [...publicFiles('.html'), ...publicFiles('.js'), ...rendered]) {
    expect(text).not.toMatch(/<[a-z][^>]*\sstyle\s*=|setAttribute\(\s*['"]style|createElement\(\s*['"]style/i);
    expect([...text.matchAll(/<style\b/g)].length).toBe([...text.matchAll(INLINE.style)].length);
  }
  // The page's el() helper sets a style it's given through the CSSOM, which the policy allows (the map's stages
  // pass `style: '--i:N'`), never as an attribute.
  const core = fs.readFileSync(path.join(PUBLIC, 'shared', 'core.js'), 'utf8');
  expect(core).toContain('else n.style.cssText = String(v);');
});

it('rate-limits public scans per address', async () => {
  const c = new Browser();
  const codes = [];
  for (let i = 0; i < 7; i++) codes.push((await c.post('/api/scan', { repo: 'octo/demo' }, {})).status);
  expect(codes).toEqual([200, 200, 200, 200, 200, 200, 429]);
  const r = await c.post('/api/scan', { repo: 'octo/demo' }, {});
  expect(r.status).toBe(429);
  expect(Number(r.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
  expect(r.headers.get('cache-control')).toBe('no-store'); // a CDN must never keep a refusal
  expect((await c.get('/api/scan/octo/demo')).status).toBe(429); // the cacheable address counts too
});

it('gives the limits and what is left of them in RateLimit headers, as draft-ietf-httpapi-ratelimit-headers-12 does', async () => {
  const c = new Browser();
  const policy = '"scan-minute";q=6;w=60, "scan-hour";q=40;w=3600';
  const first = await c.post('/api/scan', { repo: 'octo/demo' }, {});
  expect(first.headers.get('cache-control')).toBe('no-store');
  expect(first.headers.get('ratelimit-policy')).toBe(policy);
  expect(first.headers.get('ratelimit')).toBe('"scan-minute";a=5;w=60, "scan-hour";a=39;w=3600');
  for (let i = 0; i < 5; i++) expect((await c.post('/api/scan', { repo: 'octo/demo' }, {})).status).toBe(200);
  const refused = await c.post('/api/scan', { repo: 'octo/demo' }, {});
  expect(refused.status).toBe(429);
  expect(refused.headers.get('ratelimit-policy')).toBe(policy);
  const left = /^"scan-minute";a=0;w=(\d+), "scan-hour";a=34;w=(\d+)$/.exec(refused.headers.get('ratelimit') || '');
  expect(left).not.toBeNull();
  // Retry-After never names a time before the window ends.
  expect(Number(refused.headers.get('retry-after'))).toBeGreaterThanOrEqual(Number(left![1]));
});

it('gives a scan the CDN may keep only the policy, since what is left is one address’s count', async () => {
  const res = await new Browser().get('/api/scan/octo/demo');
  expect(res.headers.get('cache-control')).toContain('s-maxage=');
  expect(res.headers.get('ratelimit-policy')).toBe('"scan-minute";q=6;w=60, "scan-hour";q=40;w=3600');
  expect(res.headers.has('ratelimit')).toBe(false);
});

it('lets a CDN cache GET scans, but not POST ones', async () => {
  const c = new Browser();
  const got = await c.get('/api/scan/octo/demo');
  expect(got.status).toBe(200);
  expect(got.headers.get('cache-control')).toBe('public, max-age=0, s-maxage=21600, stale-while-revalidate=600');
  const posted = await c.post('/api/scan', { repo: 'https://github.com/octo/demo.git', refresh: true }, {});
  expect(posted.headers.get('cache-control')).toBe('no-store');
  expect((await posted.json()).repo).toBe('octo/demo');
  expect((await c.post('/api/scan', { repo: 'not a repo' }, {})).status).toBe(422);
  expect((await c.post('/api/scan', { nope: 1 }, {})).status).toBe(422);
});

it('only trusts proxy headers when told to', () => {
  const headers = new Headers({ 'fly-client-ip': '203.0.113.9', 'x-forwarded-for': '198.51.100.1, 10.0.0.1' });
  expect(clientIp(headers)).toBe('direct'); // anyone can send these, so they don't count
  process.env.TRUST_PROXY_HEADERS = '1';
  expect(clientIp(headers)).toBe('203.0.113.9');
  expect(clientIp(new Headers({ 'x-forwarded-for': '198.51.100.1, 10.0.0.1' }))).toBe('198.51.100.1');
  delete process.env.TRUST_PROXY_HEADERS;
  process.env.VERCEL = '1';
  expect(clientIp(new Headers({ 'x-vercel-forwarded-for': '192.0.2.4', 'x-forwarded-for': '198.51.100.1' }))).toBe(
    '192.0.2.4',
  );
});

describe('parseRepo', () => {
  it.each([
    ['octo/demo', 'octo/demo'],
    [' https://github.com/octo/demo ', 'octo/demo'],
    ['github.com/octo/demo.git', 'octo/demo'],
    ['https://www.github.com/octo/demo/tree/main/src', 'octo/demo'],
    ['octo/demo.js', 'octo/demo.js'],
  ])('accepts %j', (raw, repo) => expect(parseRepo(raw)).toBe(repo));

  it.each([
    'octo',
    'octo/..',
    '-octo/demo',
    'https://evil.example/octo/demo',
    'octo/demo extra',
    `${'a'.repeat(40)}/x`,
  ])('refuses %j', (raw) => expect(() => parseRepo(raw)).toThrow(HttpError));
});

it('sends retired pages to the home page, keeping their query', async () => {
  const redirects = await config.redirects!();
  expect(redirects.map((r) => r.source)).toEqual(RETIRED);
  for (const r of redirects) expect(r).toMatchObject({ destination: '/', statusCode: 302 });
  const rewrites = (await config.rewrites!()) as { beforeFiles: { source: string; destination: string }[] };
  expect(rewrites.beforeFiles).toContainEqual({ source: '/', destination: '/index.html' });
});

it("never bundles a server's own secrets or caches into a deployment", () => {
  // The code reads .cache/ at run time, so without these excludes the build's file tracer copies whatever the building
  // machine has there. The server no longer reads .secrets/, but an old copy may linger (a local `vercel build` once
  // picked up the GitHub App's private key from it).
  const excludes = Object.values(config.outputFileTracingExcludes || {}).flat();
  expect(excludes).toEqual(expect.arrayContaining(['.secrets/**', '.cache/**']));
  expect(Object.keys(config.outputFileTracingExcludes || {})).toContain('**');
});

it('serves the pipeline map as the home page', () => {
  const page = fs.readFileSync(path.join(PUBLIC, 'index.html'), 'utf8');
  expect(page).toContain('<script type="module" src="/pipeline/pipeline.js">');
  expect(page).not.toContain('Report card');
});
