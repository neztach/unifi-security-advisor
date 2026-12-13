import { createHash } from 'node:crypto';
import type { BulletinCandidate } from './unifiAdvisoryDiscovery.js';

export const MAX_FEED_HISTORY_BYTES = 2 * 1024 * 1024;
const MAX_TRACKED_BULLETINS = 1000; // A 20-item rolling feed makes this many years of history while bounding local state.
const MAX_REVISION_SNAPSHOTS_PER_BULLETIN = 12; // Retain the first observation and the latest revisions; count any older snapshots omitted.

export interface FeedRevisionSnapshot {
  observedAt: string;
  revision: string | null;
  version: string | null;
  contentSha256: string;
  fingerprint: string;
}

export interface FeedHistoryEntry {
  key: string;
  title: string;
  sourceUrl: string | null;
  bulletinNumber: string | null;
  feedPublishedAt: string | null;
  vendorPublishedAt: string | null;
  version: string | null;
  revision: string | null;
  cves: string[];
  contentSha256: string;
  fingerprint: string;
  firstSeenAt: string;
  lastSeenAt: string;
  revisionSnapshots: FeedRevisionSnapshot[];
  omittedRevisionSnapshots: number;
}

export interface FeedHistoryState {
  schemaVersion: 1;
  sourceUrl: string;
  etag: string | null;
  lastModified: string | null;
  checkedAt: string;
  currentKeys: string[];
  entries: Record<string, FeedHistoryEntry>;
}

export interface FeedHistoryChanges {
  baseline: boolean;
  notModified: boolean;
  newKeys: string[];
  revisedKeys: string[];
  unchangedCount: number;
  agedOutKeys: string[];
  currentCount: number;
  trimmedHistoryCount: number;
}

function record(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function isStringOrNull(value: unknown): value is string | null {
  return value === null || typeof value === 'string';
}

function entryKey(candidate: BulletinCandidate): string {
  if (candidate.sourceUrl) return 'url:' + candidate.sourceUrl;
  if (candidate.bulletinNumber) return 'bulletin:' + candidate.bulletinNumber;
  return 'title:' + candidate.title.trim().toLowerCase();
}

function fingerprint(candidate: BulletinCandidate): string {
  const identity = {
    title: candidate.title,
    sourceUrl: candidate.sourceUrl,
    bulletinNumber: candidate.bulletinNumber,
    feedPublishedAt: candidate.feedPublishedAt,
    vendorPublishedAt: candidate.vendorPublishedAt,
    version: candidate.version,
    revision: candidate.revision,
    cves: [...candidate.cves].sort(),
    contentSha256: candidate.contentSha256,
  };
  return createHash('sha256').update(JSON.stringify(identity), 'utf8').digest('hex');
}

function snapshot(candidate: BulletinCandidate, observedAt: string, fingerprintValue: string): FeedRevisionSnapshot {
  return {
    observedAt,
    revision: candidate.revision,
    version: candidate.version,
    contentSha256: candidate.contentSha256,
    fingerprint: fingerprintValue,
  };
}

/** Validate local history before using its cache validators or overwriting it. */
export function parseFeedHistory(json: string, expectedSourceUrl: string): FeedHistoryState {
  if (new TextEncoder().encode(json).byteLength > MAX_FEED_HISTORY_BYTES) {
    throw new Error('Advisory feed history exceeds the supported size limit');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json) as unknown;
  } catch {
    throw new Error('Advisory feed history is not valid JSON');
  }
  const value = record(parsed);
  if (!value || value.schemaVersion !== 1 || value.sourceUrl !== expectedSourceUrl) {
    throw new Error('Advisory feed history has an unsupported schema or source URL');
  }
  if (!isStringOrNull(value.etag) || !isStringOrNull(value.lastModified) || typeof value.checkedAt !== 'string') {
    throw new Error('Advisory feed history metadata is malformed');
  }
  if (!Array.isArray(value.currentKeys) || value.currentKeys.length > MAX_TRACKED_BULLETINS || !value.currentKeys.every(key => typeof key === 'string') || new Set(value.currentKeys).size !== value.currentKeys.length) {
    throw new Error('Advisory feed history current keys are malformed');
  }
  const rawEntries = record(value.entries);
  if (!rawEntries || Object.keys(rawEntries).length > MAX_TRACKED_BULLETINS) {
    throw new Error('Advisory feed history entries are malformed or exceed the supported count');
  }
  if (value.currentKeys.some(key => !Object.prototype.hasOwnProperty.call(rawEntries, key))) throw new Error('Advisory feed history current snapshot references a missing entry');
  const entries: Record<string, FeedHistoryEntry> = {};
  for (const [key, raw] of Object.entries(rawEntries)) {
    const item = record(raw);
    if (!item || item.key !== key || typeof item.title !== 'string' || !isStringOrNull(item.sourceUrl)
      || !isStringOrNull(item.bulletinNumber) || !isStringOrNull(item.feedPublishedAt)
      || !isStringOrNull(item.vendorPublishedAt) || !isStringOrNull(item.version)
      || !isStringOrNull(item.revision) || !Array.isArray(item.cves)
      || !item.cves.every(cve => typeof cve === 'string')
      || typeof item.contentSha256 !== 'string' || typeof item.fingerprint !== 'string'
      || typeof item.firstSeenAt !== 'string' || typeof item.lastSeenAt !== 'string'
      || !Array.isArray(item.revisionSnapshots) || item.revisionSnapshots.length > MAX_REVISION_SNAPSHOTS_PER_BULLETIN || !Number.isInteger(item.omittedRevisionSnapshots) || Number(item.omittedRevisionSnapshots) < 0) {
      throw new Error('Advisory feed history contains a malformed entry');
    }
    const revisionSnapshots: FeedRevisionSnapshot[] = [];
    for (const rawSnapshot of item.revisionSnapshots) {
      const saved = record(rawSnapshot);
      if (!saved || typeof saved.observedAt !== 'string' || !isStringOrNull(saved.revision)
        || !isStringOrNull(saved.version) || typeof saved.contentSha256 !== 'string'
        || typeof saved.fingerprint !== 'string') {
        throw new Error('Advisory feed history contains a malformed revision snapshot');
      }
      revisionSnapshots.push({
        observedAt: saved.observedAt,
        revision: saved.revision,
        version: saved.version,
        contentSha256: saved.contentSha256,
        fingerprint: saved.fingerprint,
      });
    }
    entries[key] = {
      key: item.key,
      title: item.title,
      sourceUrl: item.sourceUrl,
      bulletinNumber: item.bulletinNumber,
      feedPublishedAt: item.feedPublishedAt,
      vendorPublishedAt: item.vendorPublishedAt,
      version: item.version,
      revision: item.revision,
      cves: item.cves,
      contentSha256: item.contentSha256,
      fingerprint: item.fingerprint,
      firstSeenAt: item.firstSeenAt,
      lastSeenAt: item.lastSeenAt,
      revisionSnapshots,
      omittedRevisionSnapshots: item.omittedRevisionSnapshots as number,
    };
  }
  return {
    schemaVersion: 1,
    sourceUrl: expectedSourceUrl,
    etag: value.etag,
    lastModified: value.lastModified,
    checkedAt: value.checkedAt,
    currentKeys: value.currentKeys,
    entries,
  };
}

/**
 * Merge one successful feed body into a bounded local history. Entries leaving
 * the RSS window remain archived; they are reported as aged out, never deleted.
 */
export function updateFeedHistory(options: {
  previous: FeedHistoryState | null;
  candidates: BulletinCandidate[];
  sourceUrl: string;
  etag: string | null;
  lastModified: string | null;
  checkedAt: string;
}): { state: FeedHistoryState; changes: FeedHistoryChanges } {
  const previous = options.previous;
  if (previous && previous.sourceUrl !== options.sourceUrl) throw new Error('Advisory feed history source URL changed');
  if (options.candidates.length > MAX_TRACKED_BULLETINS) throw new Error('Advisory feed exceeds the supported history entry count');

  const entries: Record<string, FeedHistoryEntry> = previous ? { ...previous.entries } : {};
  const currentKeys: string[] = [];
  const newKeys: string[] = [];
  const revisedKeys: string[] = [];
  let unchangedCount = 0;

  for (const candidate of options.candidates) {
    const key = entryKey(candidate);
    if (currentKeys.includes(key)) throw new Error('Advisory feed contains duplicate source identity: ' + key);
    currentKeys.push(key);
    const currentFingerprint = fingerprint(candidate);
    const old = entries[key];
    if (!old) {
      if (previous) newKeys.push(key);
      entries[key] = {
        key,
        title: candidate.title,
        sourceUrl: candidate.sourceUrl,
        bulletinNumber: candidate.bulletinNumber,
        feedPublishedAt: candidate.feedPublishedAt,
        vendorPublishedAt: candidate.vendorPublishedAt,
        version: candidate.version,
        revision: candidate.revision,
        cves: [...candidate.cves],
        contentSha256: candidate.contentSha256,
        fingerprint: currentFingerprint,
        firstSeenAt: options.checkedAt,
        lastSeenAt: options.checkedAt,
        revisionSnapshots: [snapshot(candidate, options.checkedAt, currentFingerprint)],
        omittedRevisionSnapshots: 0,
      };
      continue;
    }
    if (old.fingerprint === currentFingerprint) {
      unchangedCount++;
      entries[key] = { ...old, lastSeenAt: options.checkedAt };
      continue;
    }
    revisedKeys.push(key);
    const snapshots = [...old.revisionSnapshots, snapshot(candidate, options.checkedAt, currentFingerprint)];
    let omittedRevisionSnapshots = old.omittedRevisionSnapshots;
    if (snapshots.length > MAX_REVISION_SNAPSHOTS_PER_BULLETIN) {
      const first = snapshots[0]!;
      const recent = snapshots.slice(-(MAX_REVISION_SNAPSHOTS_PER_BULLETIN - 1));

      const omittedNow = snapshots.length - MAX_REVISION_SNAPSHOTS_PER_BULLETIN;
      omittedRevisionSnapshots = old.omittedRevisionSnapshots + omittedNow;
      entries[key] = {
        ...old,
        title: candidate.title,
        sourceUrl: candidate.sourceUrl,
        bulletinNumber: candidate.bulletinNumber,
        feedPublishedAt: candidate.feedPublishedAt,
        vendorPublishedAt: candidate.vendorPublishedAt,
        version: candidate.version,
        revision: candidate.revision,
        cves: [...candidate.cves],
        contentSha256: candidate.contentSha256,
        fingerprint: currentFingerprint,
        lastSeenAt: options.checkedAt,
        revisionSnapshots: [first, ...recent],
        omittedRevisionSnapshots,
      };
    } else {
      entries[key] = {
        ...old,
        title: candidate.title,
        sourceUrl: candidate.sourceUrl,
        bulletinNumber: candidate.bulletinNumber,
        feedPublishedAt: candidate.feedPublishedAt,
        vendorPublishedAt: candidate.vendorPublishedAt,
        version: candidate.version,
        revision: candidate.revision,
        cves: [...candidate.cves],
        contentSha256: candidate.contentSha256,
        fingerprint: currentFingerprint,
        lastSeenAt: options.checkedAt,
        revisionSnapshots: snapshots,
        omittedRevisionSnapshots,
      };
    }
  }

  const oldCurrent = new Set(previous?.currentKeys ?? []);
  const currentSet = new Set(currentKeys);
  const agedOutKeys = [...oldCurrent].filter(key => !currentSet.has(key));
  let trimmedHistoryCount = 0;
  const keys = Object.keys(entries);
  if (keys.length > MAX_TRACKED_BULLETINS) {
    const currentSetForPrune = new Set(currentKeys);
    const historicalKeys = keys
      .filter(key => !currentSetForPrune.has(key))
      .sort((a, b) => entries[a]!.lastSeenAt.localeCompare(entries[b]!.lastSeenAt));
    const removeCount = keys.length - MAX_TRACKED_BULLETINS;
    for (const key of historicalKeys.slice(0, removeCount)) delete entries[key];
    trimmedHistoryCount = Math.min(removeCount, historicalKeys.length);
    if (Object.keys(entries).length > MAX_TRACKED_BULLETINS) throw new Error('Advisory feed history cannot retain all current entries within its size limit');
  }

  return {
    state: {
      schemaVersion: 1,
      sourceUrl: options.sourceUrl,
      etag: options.etag,
      lastModified: options.lastModified,
      checkedAt: options.checkedAt,
      currentKeys,
      entries,
    },
    changes: {
      baseline: previous === null,
      notModified: false,
      newKeys,
      revisedKeys,
      unchangedCount,
      agedOutKeys,
      currentCount: currentKeys.length,
      trimmedHistoryCount,
    },
  };
}
