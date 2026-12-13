import { createHash } from 'node:crypto';
import { XMLParser, XMLValidator } from 'fast-xml-parser';

export const SECURITY_RELEASES_FEED_URL =
  'https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208';
export const MAX_SECURITY_FEED_BYTES = 1024 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;
// Bulletin references may point to Ubiquiti's separate UISP release site. Keep the exact host allowlist narrow; do not trust arbitrary ui.com subdomains.
const RELEASE_HOSTS = new Set(['community.ui.com', 'uisp.community.ui.com']);

export interface BulletinCandidate {
  title: string;
  bulletinNumber: string | null;
  sourceUrl: string | null;
  feedPublishedAt: string | null;
  vendorPublishedAt: string | null;
  version: string | null;
  revision: string | null;
  cves: string[];
  coveredCves: string[];
  // Source-reviewed out-of-scope IDs; separate from both current data and unresolved candidates.
  acknowledgedOutOfScopeCves: string[];
  uncoveredCves: string[];
  relatedReleaseNotes: string[];
  contentSha256: string;
  reviewStatus: 'uncovered-cves' | 'classified-cves-only' | 'no-cve-review';
}

export interface FeedFetchResult {
  xml: string | null;
  notModified: boolean;
  etag: string | null;
  lastModified: string | null;
  cacheControl: string | null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function text(value: unknown): string {
  if (typeof value === 'string' || typeof value === 'number') return String(value);
  if (Array.isArray(value)) return value.map(text).join(' ');
  const record = asRecord(value);
  return record ? Object.values(record).map(text).join(' ') : '';
}

function asList(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function isoDate(value: string): string | null {
  const time = Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

function dateOnly(value: string): string | null {
  const match = value.match(/^([A-Za-z]+)\s+(\d{1,2}),\s+(\d{4})$/);
  if (!match) return null;
  const month = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december']
    .indexOf(match[1]!.toLowerCase());
  if (month < 0) return null;
  const year = Number(match[3]);
  const day = Number(match[2]);
  const date = new Date(Date.UTC(year, month, day));
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month || date.getUTCDate() !== day) return null;
  return date.toISOString().slice(0, 10);
}

function visibleHtmlText(html: string): string {
  // Ignore CVE IDs hidden in href attributes; vendor pages may link an old CVE beside the current visible ID.
  return html
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>');
}

function allowedReleaseUrl(value: string, base?: string): string | null {
  try {
    const url = new URL(value, base);
    if (url.protocol !== 'https:' || !RELEASE_HOSTS.has(url.hostname) || !url.pathname.startsWith('/releases/')) {
      return null;
    }
    url.username = '';
    url.password = '';
    return url.toString();
  } catch {
    return null;
  }
}

function extractReleaseLinks(description: string, sourceUrl: string | null): string[] {
  const urls = new Set<string>();
  for (const match of description.matchAll(/\bhref\s*=\s*(['"])(.*?)\1/gi)) {
    const url = allowedReleaseUrl(match[2] ?? '', sourceUrl ?? undefined);
    if (url && url !== sourceUrl) urls.add(url);
  }
  return [...urls].sort();
}

/**
 * Parse the official Security category RSS feed as discovery evidence only.
 * Feed CVEs are leads for review; this function never infers affected models
 * or promotes a CVE to a confirmed finding.
 */
export function parseSecurityBulletinFeed(xml: string, knownCves: Iterable<string> = [], acknowledgedOutOfScopeCves: Iterable<string> = []): BulletinCandidate[] {
  if (new TextEncoder().encode(xml).byteLength > MAX_SECURITY_FEED_BYTES) {
    throw new Error('Ubiquiti security feed exceeds the supported size limit');
  }
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw new Error('Ubiquiti security feed must not contain a DTD or entity declaration');
  }
  const validation = XMLValidator.validate(xml);
  if (validation !== true) {
    throw new Error('Ubiquiti security feed is not valid XML');
  }

  const parsed = new XMLParser({
    ignoreAttributes: true,
    parseTagValue: false,
    trimValues: true,
    processEntities: true,
    htmlEntities: true,
  }).parse(xml) as Record<string, unknown>;
  const channel = asRecord(asRecord(parsed['rss'])?.['channel']);
  if (!channel) throw new Error('Ubiquiti security feed has no RSS channel');
  const rawItems = asList(channel['item']);
  if (rawItems.length === 0) throw new Error('Ubiquiti security feed contains no entries');

  const known = new Set([...knownCves].map(cve => cve.toUpperCase()));
  const acknowledged = new Set([...acknowledgedOutOfScopeCves].map(cve => cve.toUpperCase()));
  return rawItems.map((rawItem) => {
    const item = asRecord(rawItem);
    if (!item) throw new Error('Ubiquiti security feed contains a malformed entry');
    const title = text(item['title']).trim();
    const description = text(item['description']);
    const sourceUrl = allowedReleaseUrl(text(item['link']).trim());
    const cves = [...new Set(
      [...(title + '\n' + visibleHtmlText(description)).matchAll(/\bCVE-\d{4}-\d{4,}\b/gi)]
        .map(match => match[0]!.toUpperCase()),
    )];
    const coveredCves = cves.filter(cve => known.has(cve));
    const acknowledgedCves = cves.filter(cve => acknowledged.has(cve) && !known.has(cve));
    const uncoveredCves = cves.filter(cve => !known.has(cve) && !acknowledged.has(cve));
    const bulletinNumber = title.match(/Security Advisory Bulletin\s+(\d{3})/i)?.[1] ?? null;
    const version = description.match(/\bVersion:\s*([0-9]+(?:\.[0-9]+)+)/i)?.[1] ?? null;
    const revision = description.match(/\bRevision:\s*([0-9]+(?:\.[0-9]+)*)/i)?.[1] ?? null;
    const vendorDate = description.match(/\bPublished:\s*([A-Za-z]+\s+\d{1,2},\s+\d{4})/i)?.[1] ?? '';
    const reviewStatus = uncoveredCves.length > 0
      ? 'uncovered-cves'
      : cves.length > 0
        ? 'classified-cves-only'
        : 'no-cve-review';

    return {
      title,
      bulletinNumber,
      sourceUrl,
      feedPublishedAt: isoDate(text(item['pubDate'])),
      vendorPublishedAt: dateOnly(vendorDate),
      version,
      revision,
      cves,
      coveredCves,
      acknowledgedOutOfScopeCves: acknowledgedCves,
      uncoveredCves,
      relatedReleaseNotes: extractReleaseLinks(description, sourceUrl),
      contentSha256: createHash('sha256').update(description, 'utf8').digest('hex'),
      reviewStatus,
    };
  });
}

async function readBoundedBody(body: ReadableStream<Uint8Array> | null): Promise<string> {
  if (!body) throw new Error('Ubiquiti security feed response has no body');
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_SECURITY_FEED_BYTES) {
        await reader.cancel();
        throw new Error('Ubiquiti security feed exceeds the supported size limit');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

/** Fetch a fixed official source; redirects are blocked to preserve the host boundary. */
export async function fetchOfficialSecurityFeed(options: {
  etag?: string | null;
  lastModified?: string | null;
  fetchImpl?: typeof fetch;
} = {}): Promise<FeedFetchResult> {
  const headers = new Headers({ Accept: 'application/rss+xml, application/xml, text/xml' });
  if (options.etag) headers.set('If-None-Match', options.etag);
  if (options.lastModified) headers.set('If-Modified-Since', options.lastModified);
  const response = await (options.fetchImpl ?? fetch)(SECURITY_RELEASES_FEED_URL, {
    headers,
    redirect: 'error',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const metadata = {
    etag: response.headers.get('etag'),
    lastModified: response.headers.get('last-modified'),
    cacheControl: response.headers.get('cache-control'),
  };
  if (response.status === 304) return { xml: null, notModified: true, ...metadata };
  if (!response.ok) throw new Error(`Ubiquiti security feed fetch failed: HTTP ${response.status}`);
  const contentType = response.headers.get('content-type')?.toLowerCase() ?? '';
  if (!/(?:application\/(?:rss\+)?xml|text\/xml)/.test(contentType)) {
    throw new Error(`Unexpected Ubiquiti security feed content type: ${contentType || 'missing'}`);
  }
  return { xml: await readBoundedBody(response.body), notModified: false, ...metadata };
}
