import { describe, expect, it } from 'vitest';
import {
  fetchOfficialSecurityFeed,
  MAX_SECURITY_FEED_BYTES,
  parseSecurityBulletinFeed,
} from '../../../tools/unifiAdvisoryDiscovery.js';

const feed = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Security</title><item>
<title>Security Advisory Bulletin 073</title>
<link>https://community.ui.com/releases/Security-Advisory-Bulletin-073/abc</link>
<pubDate>Thu, 19 Nov 2026 04:32:04 GMT</pubDate>
<description><![CDATA[<p>Published: November 18, 2026<br>Version: 1.0<br>Revision: 1.1</p>
<p><strong>CVE:</strong> CVE-2026-132802</p>
<p><strong>CVE:</strong> CVE-2026-132803</p>
<a href="https://community.ui.com/releases/UniFi-Access-Application-4-3-24/def">fixed release</a>
<a href="https://uisp.community.ui.com/releases/EdgeMAX-EdgeSwitch-1-12-2/def">vendor UISP release</a>
<a href="https://evil.example/releases/fake">bad link</a>
<a href="https://www.cve.org/CVERecord?id=CVE-2021-22957"></a>]]></description>
</item></channel></rss>`;

describe('parseSecurityBulletinFeed', () => {
  it('finds bulletin IDs, revisions, CVEs, and official related release notes', () => {
    const [item] = parseSecurityBulletinFeed(feed, ['CVE-2026-132802']);
    expect(item).toMatchObject({
      title: 'Security Advisory Bulletin 073',
      bulletinNumber: '073',
      version: '1.0',
      revision: '1.1',
      vendorPublishedAt: '2026-11-18',
      feedPublishedAt: '2026-11-19T04:32:04.000Z',
      cves: ['CVE-2026-132802', 'CVE-2026-132803'],
      coveredCves: ['CVE-2026-132802'],
      uncoveredCves: ['CVE-2026-132803'],
      reviewStatus: 'uncovered-cves',
      relatedReleaseNotes: ['https://community.ui.com/releases/UniFi-Access-Application-4-3-24/def', 'https://uisp.community.ui.com/releases/EdgeMAX-EdgeSwitch-1-12-2/def'],
    });
    expect(item?.contentSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(item?.cves).not.toContain('CVE-2021-22957');
  });

  it('separates reviewed out-of-scope CVEs from unresolved candidates', () => {
    const [item] = parseSecurityBulletinFeed(feed, ['CVE-2026-132802'], ['CVE-2026-132802', 'CVE-2026-132803']);
    expect(item).toMatchObject({
      coveredCves: ['CVE-2026-132802'],
      acknowledgedOutOfScopeCves: ['CVE-2026-132803'],
      uncoveredCves: [],
      reviewStatus: 'classified-cves-only',
    });
  });

  it('blocks DTDs and entity declarations before parsing remote XML', () => {
    const withDtd = feed.replace('<rss version="2.0">', '<!DOCTYPE rss [<!ENTITY x "x">]><rss version="2.0">');
    expect(() => parseSecurityBulletinFeed(withDtd)).toThrow(/DTD or entity/);
  });

  it('rejects oversized XML', () => {
    expect(() => parseSecurityBulletinFeed(' '.repeat(MAX_SECURITY_FEED_BYTES + 1))).toThrow(/size limit/);
  });
});

describe('fetchOfficialSecurityFeed', () => {
  it('uses conditional requests and accepts a not-modified response', async () => {
    let observedHeaders: Headers | undefined;
    let observedRedirect: RequestRedirect | undefined;
    const fetchImpl: typeof fetch = async (_input, init) => {
      observedHeaders = new Headers(init?.headers);
      observedRedirect = init?.redirect;
      return new Response(null, { status: 304, headers: { ETag: 'W/"abc"' } });
    };

    const result = await fetchOfficialSecurityFeed({ etag: 'W/"old"', lastModified: 'Wed, 18 Nov 2026 04:32:04 GMT', fetchImpl });
    expect(result).toMatchObject({ xml: null, notModified: true, etag: 'W/"abc"' });
    expect(observedHeaders?.get('if-none-match')).toBe('W/"old"');
    expect(observedHeaders?.get('if-modified-since')).toBe('Wed, 18 Nov 2026 04:32:04 GMT');
    expect(observedRedirect).toBe('error');
  });
});
