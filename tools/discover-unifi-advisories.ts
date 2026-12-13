import { writeFileSync } from 'node:fs';
import { KNOWN_ADVISORIES } from '../src/audit/knownAdvisoriesData.js';
import { ACKNOWLEDGED_CVES } from './check-advisory-drift.js';
import {
  fetchOfficialSecurityFeed,
  parseSecurityBulletinFeed,
  SECURITY_RELEASES_FEED_URL,
  type BulletinCandidate,
} from './unifiAdvisoryDiscovery.js';

function renderReport(bulletins: BulletinCandidate[], checkedAt: string, etag: string | null): string {
  const allUncovered = [...new Set(bulletins.flatMap(item => item.uncoveredCves))].sort();
  const allReviewedOutOfScope = [...new Set(bulletins.flatMap(item => item.acknowledgedOutOfScopeCves))].sort();
  const lines = [
    '# Ubiquiti security advisory discovery',
    '',
    `Checked: ${checkedAt}`,
    `Source: ${SECURITY_RELEASES_FEED_URL}`,
    `Feed ETag: ${etag ?? 'not supplied'}`,
    `Entries inspected: ${bulletins.length}`,
    '',
    '> Discovery leads only. CVEs in a bulletin do not prove that a product in this app is affected. Confirm product, model, version range, and fix against the linked vendor source before editing curated advisory data.',
    '',
    `Unclassified CVE references needing scope review: ${allUncovered.length ? allUncovered.join(', ') : 'none'}`,
    '',
  ];

  // Keep reviewed exclusions visible after the feed disclaimer and apart from unresolved references.
  lines.splice(9, 0, 'Reviewed out-of-scope CVE references: ' + (allReviewedOutOfScope.length ? allReviewedOutOfScope.join(', ') : 'none'), '');
  for (const item of bulletins) {
    lines.push(
      `## ${item.title || 'Untitled security release'}`,
      '',
      `- Bulletin: ${item.bulletinNumber ?? 'not identified'}`,
      `- Vendor publication: ${item.vendorPublishedAt ?? 'not identified'}`,
      `- Feed publication: ${item.feedPublishedAt ?? 'not identified'}`,
      `- Revision/version: ${item.revision ?? '?'} / ${item.version ?? '?'}`,
      `- CVEs in source: ${item.cves.length ? item.cves.join(', ') : 'none extracted'}`,
      `- CVEs already in current table: ${item.coveredCves.length ? item.coveredCves.join(', ') : 'none'}`,
      `- Unclassified references needing scope review: ${item.uncoveredCves.length ? item.uncoveredCves.join(', ') : 'none'}`,
      `- Source content SHA-256: ${item.contentSha256}`,
      `- Vendor bulletin: ${item.sourceUrl ?? 'untrusted or missing URL; inspect feed item'}`,
    );
    if (item.acknowledgedOutOfScopeCves.length) {
      lines.push('- Reviewed out of scope: ' + item.acknowledgedOutOfScopeCves.join(', '));
    }
    if (item.relatedReleaseNotes.length) {
      lines.push('- Related official release notes:', ...item.relatedReleaseNotes.map(url => `  - ${url}`));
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

async function main(): Promise<void> {
  const fetched = await fetchOfficialSecurityFeed();
  if (fetched.notModified || fetched.xml === null) {
    console.log('The official security feed is unchanged; no body was returned.');
    return;
  }
  const known = KNOWN_ADVISORIES.flatMap(advisory => advisory.cves);
  const bulletins = parseSecurityBulletinFeed(fetched.xml, known, Object.keys(ACKNOWLEDGED_CVES));
  const report = renderReport(bulletins, new Date().toISOString(), fetched.etag);
  const outputPath = process.argv[2];
  if (outputPath) {
    writeFileSync(outputPath, report, 'utf8');
    console.log(`Wrote ${bulletins.length} feed entries to ${outputPath}`);
  } else {
    console.log(report);
  }
}

main().catch((error: unknown) => {
  console.error('Ubiquiti security feed discovery failed:', error);
  process.exitCode = 1;
});
