import { describe, expect, it } from 'vitest';
import {
  parseFeedHistory,
  updateFeedHistory,
} from '../../../tools/unifiAdvisoryHistory.js';
import {
  parseSecurityBulletinFeed,
  SECURITY_RELEASES_FEED_URL,
} from '../../../tools/unifiAdvisoryDiscovery.js';

function candidate(bulletinNumber: string, revision: string, cve: string) {
  const xml = [
    '<rss version="2.0"><channel><item>',
    '<title>Security Advisory Bulletin ' + bulletinNumber + '</title>',
    '<link>https://community.ui.com/releases/Security-Advisory-Bulletin-' + bulletinNumber + '/test</link>',
    '<pubDate>Thu, 19 Nov 2026 04:32:04 GMT</pubDate>',
    '<description><![CDATA[<p>Published: November 18, 2026<br>Version: 1.0<br>Revision: ' + revision + '</p>',
    '<p><strong>CVE:</strong> ' + cve + '</p>]]></description>',
    '</item></channel></rss>',
  ].join('');
  return parseSecurityBulletinFeed(xml)[0]!;
}

describe('persistent advisory feed history', () => {
  it('captures a baseline without misreporting current entries as newly published', () => {
    const bulletin = candidate('073', '1.0', 'CVE-2026-132802');
    const result = updateFeedHistory({
      previous: null,
      candidates: [bulletin],
      sourceUrl: SECURITY_RELEASES_FEED_URL,
      etag: 'W/"one"',
      lastModified: 'Thu, 19 Nov 2026 04:32:04 GMT',
      checkedAt: '2026-12-13T12:00:00.000Z',
    });

    expect(result.changes).toMatchObject({
      baseline: true,
      newKeys: [],
      revisedKeys: [],
      currentCount: 1,
    });
    expect(result.state.entries['url:https://community.ui.com/releases/Security-Advisory-Bulletin-073/test']?.revisionSnapshots).toHaveLength(1);
  });

  it('detects revisions, new entries, and feed-window aging while retaining archived entries', () => {
    const first = candidate('073', '1.0', 'CVE-2026-132802');
    const second = candidate('072', '1.0', 'CVE-2026-119249');
    const baseline = updateFeedHistory({
      previous: null,
      candidates: [first, second],
      sourceUrl: SECURITY_RELEASES_FEED_URL,
      etag: 'W/"one"',
      lastModified: null,
      checkedAt: '2026-12-13T12:00:00.000Z',
    }).state;

    const revisedFirst = candidate('073', '1.1', 'CVE-2026-132802');
    const third = candidate('071', '1.0', 'CVE-2026-77532');
    const result = updateFeedHistory({
      previous: baseline,
      candidates: [revisedFirst, third],
      sourceUrl: SECURITY_RELEASES_FEED_URL,
      etag: 'W/"two"',
      lastModified: null,
      checkedAt: '2026-12-14T12:00:00.000Z',
    });

    expect(result.changes).toMatchObject({
      baseline: false,
      newKeys: ['url:https://community.ui.com/releases/Security-Advisory-Bulletin-071/test'],
      revisedKeys: ['url:https://community.ui.com/releases/Security-Advisory-Bulletin-073/test'],
      agedOutKeys: ['url:https://community.ui.com/releases/Security-Advisory-Bulletin-072/test'],
      unchangedCount: 0,
    });
    expect(result.state.entries['url:https://community.ui.com/releases/Security-Advisory-Bulletin-072/test']).toBeDefined();
    expect(result.state.entries['url:https://community.ui.com/releases/Security-Advisory-Bulletin-073/test']?.revisionSnapshots).toHaveLength(2);
    expect(result.state.entries['url:https://community.ui.com/releases/Security-Advisory-Bulletin-073/test']?.revision).toBe('1.1');
  });

  it('round-trips local metadata and rejects malformed or wrong-source state', () => {
    const result = updateFeedHistory({
      previous: null,
      candidates: [candidate('073', '1.0', 'CVE-2026-132802')],
      sourceUrl: SECURITY_RELEASES_FEED_URL,
      etag: null,
      lastModified: null,
      checkedAt: '2026-12-13T12:00:00.000Z',
    });
    const json = JSON.stringify(result.state);

    expect(parseFeedHistory(json, SECURITY_RELEASES_FEED_URL)).toEqual(result.state);
    expect(() => parseFeedHistory(json, 'https://example.invalid/feed')).toThrow(/unsupported schema or source URL/);
    expect(() => parseFeedHistory('{bad json', SECURITY_RELEASES_FEED_URL)).toThrow(/not valid JSON/);
  });
});
