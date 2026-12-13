import { randomUUID } from 'node:crypto';
import { dirname } from 'node:path';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { KNOWN_ADVISORIES } from '../src/audit/knownAdvisoriesData.js';
import { ACKNOWLEDGED_CVES } from './check-advisory-drift.js';
import {
  fetchOfficialSecurityFeed,
  parseSecurityBulletinFeed,
  SECURITY_RELEASES_FEED_URL,
  type BulletinCandidate,
} from './unifiAdvisoryDiscovery.js';
import {
  parseFeedHistory,
  updateFeedHistory,
  type FeedHistoryChanges,
  type FeedHistoryState,
  MAX_FEED_HISTORY_BYTES,
} from './unifiAdvisoryHistory.js';

interface CliOptions {
  reportPath?: string;
  statePath?: string;
  help: boolean;
}

function parseArgs(args: string[]): CliOptions {
  let reportPath: string | undefined;
  let statePath: string | undefined;
  let help = false;
  for (let index = 0; index < args.length; index++) {
    const argument = args[index]!;
    if (argument === '--help' || argument === '-h') {
      help = true;
    } else if (argument === '--state-file') {
      statePath = args[++index];
      if (!statePath) throw new Error('--state-file requires a path');
    } else if (argument.startsWith('--')) {
      throw new Error('Unknown option: ' + argument);
    } else if (!reportPath) {
      reportPath = argument;
    } else {
      throw new Error('Only one report output path is supported');
    }
  }
  return { reportPath, statePath, help };
}

function describeEntries(keys: string[], state: FeedHistoryState | null): string {
  if (keys.length === 0) return 'none';
  return keys.map(key => {
    const entry = state?.entries[key];
    return entry?.title ?? key;
  }).join('; ');
}

function renderHistory(changes: FeedHistoryChanges, state: FeedHistoryState | null): string[] {
  const lines = ['## Persistent feed history', ''];
  if (changes.notModified) {
    lines.push('- Result: the server returned HTTP 304; the feed body is unchanged since the last stored snapshot.');
    lines.push('- Cached current-window entries: ' + changes.currentCount);
    lines.push('- No bulletin content was parsed or overwritten.');
  } else if (changes.baseline) {
    lines.push('- Result: captured the initial baseline (' + changes.currentCount + ' current feed entries).');
    lines.push('- Changes and entries aging out of the rolling feed window will be detectable on the next successful body fetch.');
  } else {
    lines.push('- New entries: ' + describeEntries(changes.newKeys, state));
    lines.push('- Revised entries: ' + describeEntries(changes.revisedKeys, state));
    lines.push('- Aged out of the current feed window (retained unless removed at the history limit): ' + describeEntries(changes.agedOutKeys, state));
    lines.push('- Unchanged current entries: ' + changes.unchangedCount);
    if (changes.trimmedHistoryCount > 0) {
      lines.push('- Old archived entries pruned to keep the state bounded: ' + changes.trimmedHistoryCount);
    }
  }

  lines.push('');
  return lines;
}

function renderReport(
  bulletins: BulletinCandidate[],
  checkedAt: string,
  etag: string | null,
  history?: { changes: FeedHistoryChanges; state: FeedHistoryState },
): string {
  const allUncovered = [...new Set(bulletins.flatMap(item => item.uncoveredCves))].sort();
  const allReviewedOutOfScope = [...new Set(bulletins.flatMap(item => item.acknowledgedOutOfScopeCves))].sort();
  const lines = [
    '# Ubiquiti security advisory discovery',
    '',
    'Checked: ' + checkedAt,
    'Source: ' + SECURITY_RELEASES_FEED_URL,
    'Feed ETag: ' + (etag ?? 'not supplied'),
    history?.changes.notModified
      ? 'Entries in this response: no body (HTTP 304; cached snapshot retained)'
      : 'Entries inspected: ' + bulletins.length,
    '',
    '> Discovery leads only. CVEs in a bulletin do not prove that a product in this app is affected. Confirm product, model, version range, and fix against the linked vendor source before editing curated advisory data.',
    '',
    history
      ? 'History tracking: enabled (local metadata only; no feed body or network inventory is persisted)'
      : 'History tracking: disabled; reruns cannot detect bulletin revisions or feed-window aging.',
    '',
    history?.changes.notModified ? 'Unclassified CVE references needing scope review: not recalculated (HTTP 304)' : 'Unclassified CVE references needing scope review: ' + (allUncovered.length ? allUncovered.join(', ') : 'none'),
    '',
  ];

  // Keep reviewed exclusions visible after the feed disclaimer and apart from unresolved references.
  lines.splice(11, 0, history?.changes.notModified ? 'Reviewed out-of-scope CVE references: not recalculated (HTTP 304)' : 'Reviewed out-of-scope CVE references: ' + (allReviewedOutOfScope.length ? allReviewedOutOfScope.join(', ') : 'none'), '');
  if (history) lines.push(...renderHistory(history.changes, history.state));
  for (const item of bulletins) {
    lines.push(
      '## ' + (item.title || 'Untitled security release'),
      '',
      '- Bulletin: ' + (item.bulletinNumber ?? 'not identified'),
      '- Vendor publication: ' + (item.vendorPublishedAt ?? 'not identified'),
      '- Feed publication: ' + (item.feedPublishedAt ?? 'not identified'),
      '- Revision/version: ' + (item.revision ?? '?') + ' / ' + (item.version ?? '?'),
      '- CVEs in source: ' + (item.cves.length ? item.cves.join(', ') : 'none extracted'),
      '- CVEs already in current table: ' + (item.coveredCves.length ? item.coveredCves.join(', ') : 'none'),
      '- Unclassified references needing scope review: ' + (item.uncoveredCves.length ? item.uncoveredCves.join(', ') : 'none'),
      '- Source content SHA-256: ' + item.contentSha256,
      '- Vendor bulletin: ' + (item.sourceUrl ?? 'untrusted or missing URL; inspect feed item'),
    );
    if (item.acknowledgedOutOfScopeCves.length) {
      lines.push('- Reviewed out of scope: ' + item.acknowledgedOutOfScopeCves.join(', '));
    }
    if (item.relatedReleaseNotes.length) {
      lines.push('- Related official release notes:', ...item.relatedReleaseNotes.map(url => '  - ' + url));
    }
    lines.push('');
  }

  lines.push(
    '## Review guidance',
    '',
    '1. Open each bulletin and confirm the exact product/component and affected/fixed versions.',
    '2. Follow linked release notes to verify the shipped fix and version stream.',
    '3. Mark products outside this app’s supported audit scope as reviewed/out of scope; do not silently discard their bulletin.',
    '4. Keep ambiguous mappings as candidates/unknown. This report never edits the curated advisory data.',
    '',
  );
  return lines.join('\n');
}

function writeHistoryAtomically(path: string, state: FeedHistoryState): void {
  const temporaryPath = path + '.' + randomUUID() + '.tmp';
  mkdirSync(dirname(path), { recursive: true });
  const serialized = JSON.stringify(state, null, 2) + '\n';
  if (new TextEncoder().encode(serialized).byteLength > MAX_FEED_HISTORY_BYTES) {
    throw new Error('Advisory feed history exceeds the supported size limit');
  }
  try {
    writeFileSync(temporaryPath, serialized, { encoding: 'utf8', flag: 'wx' });
    renameSync(temporaryPath, path);
  } catch (error) {
    try { rmSync(temporaryPath, { force: true }); } catch { /* Preserve the original write error. */ }
    throw error;
  }
}

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    console.log('Usage: npm run discover-unifi-advisories -- [report-path] [--state-file <local-json-path>]');
    console.log('Pass --state-file to persist ETag validators, source hashes, and bounded bulletin revision history.');
    return;
  }

  let previous: FeedHistoryState | null = null;
  if (options.statePath && existsSync(options.statePath)) {
    if (statSync(options.statePath).size > MAX_FEED_HISTORY_BYTES) throw new Error('Advisory feed history exceeds the supported size limit');
    const historyJson = readFileSync(options.statePath, 'utf8');
    previous = parseFeedHistory(historyJson, SECURITY_RELEASES_FEED_URL);
  }

  const fetched = await fetchOfficialSecurityFeed({
    etag: options.statePath ? previous?.etag : undefined,
    lastModified: options.statePath ? previous?.lastModified : undefined,
  });
  const checkedAt = new Date().toISOString();
  let bulletins: BulletinCandidate[] = [];
  let changes: FeedHistoryChanges | undefined;
  let nextState: FeedHistoryState | undefined;

  if (fetched.notModified || fetched.xml === null) {
    if (!options.statePath || !previous) {
      throw new Error('The feed returned HTTP 304 without a saved snapshot; retry without a validator');
    }
    nextState = {
      ...previous,
      etag: fetched.etag ?? previous.etag,
      lastModified: fetched.lastModified ?? previous.lastModified,
      checkedAt,
    };
    changes = {
      baseline: false,
      notModified: true,
      newKeys: [],
      revisedKeys: [],
      unchangedCount: previous.currentKeys.length,
      agedOutKeys: [],
      currentCount: previous.currentKeys.length,
      trimmedHistoryCount: 0,
    };
  } else {
    const known = KNOWN_ADVISORIES.flatMap(advisory => advisory.cves);
    bulletins = parseSecurityBulletinFeed(fetched.xml, known, Object.keys(ACKNOWLEDGED_CVES));
    if (options.statePath) {
      const update = updateFeedHistory({
        previous,
        candidates: bulletins,
        sourceUrl: SECURITY_RELEASES_FEED_URL,
        etag: fetched.etag,
        lastModified: fetched.lastModified,
        checkedAt,
      });
      nextState = update.state;
      changes = update.changes;
    }
  }

  if (options.statePath && nextState) writeHistoryAtomically(options.statePath, nextState);
  const report = renderReport(
    bulletins,
    checkedAt,
    fetched.etag ?? nextState?.etag ?? null,
    options.statePath && nextState && changes
      ? { changes, state: nextState }
      : undefined,
  );
  if (options.reportPath) {
    writeFileSync(options.reportPath, report, 'utf8');
    console.log('Wrote ' + (fetched.notModified ? 'unchanged-feed summary' : bulletins.length + ' feed entries') + ' to ' + options.reportPath);
  } else {
    console.log(report);
  }
}

main().catch((error: unknown) => {
  console.error('Ubiquiti security feed discovery failed:', error);
  process.exitCode = 1;
});
