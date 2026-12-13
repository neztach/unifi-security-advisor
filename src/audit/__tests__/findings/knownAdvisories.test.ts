import { describe, it, expect } from 'vitest';
import type { NormalizedSite } from '../../types.js';
import type { Advisory } from '../../knownAdvisoriesData.js';
import { findKnownAdvisories } from '../../findings/knownAdvisories.js';

function site(overrides: Partial<NormalizedSite> = {}): NormalizedSite {
  return {
    siteId: 'test', siteName: 'Test', devices: [], clients: [], wlans: [], networks: [],
    portForwards: [], vpnConfigs: [], firewallPolicies: [], firewallZones: [], trafficRoutes: [],
    settings: {}, profile: 'home_office', apiGaps: [], ...overrides,
  };
}

const testAdvisory: Advisory = {
  id: 'TEST-CVE-0001',
  title: 'Test advisory for a made-up UDM-Test vulnerability',
  severity: 'critical',
  cves: ['CVE-0000-00001'],
  cisaKev: true,
  affectedModels: { 'UDM-TEST': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' } },
  recommendation: 'Update immediately.',
  advisoryUrl: 'https://example.com/advisory',
};

describe('findKnownAdvisories', () => {
  it('emits a gap finding when a matched device version is inside the vendor-listed affected range', () => {
    const s = site({ devices: [{ model: 'UDM-Test', name: 'Gateway', version: '5.0.16' }] });
    const findings = findKnownAdvisories(s, 'home_office', [testAdvisory]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ id: 'ADV-TEST-CVE-0001-test', status: 'gap', severity: 'critical' });
    expect(findings[0]!.intentQuestion).not.toBeNull();
  });

  it('emits an unknown finding, at the advisory severity, when the matched device has no readable version', () => {
    const s = site({ devices: [{ model: 'UDM-Test', name: 'Gateway' }] });
    const findings = findKnownAdvisories(s, 'home_office', [testAdvisory]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ status: 'unknown', severity: 'critical' });
  });

  it('does not label the first fixed release vulnerable', () => {
    const s = site({ devices: [{ model: 'UDM-Test', name: 'Gateway', version: '5.1.12' }] });
    const findings = findKnownAdvisories(s, 'home_office', [testAdvisory]);
    expect(findings).toHaveLength(0);
  });

  it('reports a gap as unknown when the vendor affected and fixed ranges leave it unclassified', () => {
    const s = site({ devices: [{ model: 'UDM-Test', name: 'Gateway', version: '5.1.8' }] });
    const [finding] = findKnownAdvisories(s, 'home_office', [testAdvisory]);
    expect(finding?.status).toBe('unknown');
    expect((finding?.evidence['devices'] as Array<{ state: string }>)[0]?.state).toBe('unknown');
  });

  it('emits no finding when no device matches the advisory model', () => {
    const s = site({ devices: [{ model: 'U6-LR', name: 'AP', version: '7.1.66' }] });
    const findings = findKnownAdvisories(s, 'home_office', [testAdvisory]);
    expect(findings).toHaveLength(0);
  });

  it('aggregates multiple affected devices into one finding, listing both in evidence', () => {
    const s = site({ devices: [
      { model: 'UDM-Test', name: 'Gateway1', version: '5.0.10' },
      { model: 'UDM-Test', name: 'Gateway2', version: '5.0.16' },
    ] });
    const findings = findKnownAdvisories(s, 'home_office', [testAdvisory]);
    expect(findings).toHaveLength(1);
    expect((findings[0]!.evidence['devices'] as unknown[])).toHaveLength(2);
  });

  it('limits Express to CVE-2026-34909 and excludes the fixed 4.0.14 release', () => {
    const expressAdvisory = {
      ...testAdvisory,
      cves: ['CVE-2026-34908', 'CVE-2026-34909', 'CVE-2026-34910'],
      affectedModels: {
        EXPRESS: { affectedThrough: '4.0.13', fixedFrom: '4.0.14', cves: ['CVE-2026-34909'] },
      },
    };
    const patched = site({ devices: [{ model: 'EXPRESS', name: 'Home Express', version: '4.0.14' }] });
    expect(findKnownAdvisories(patched, 'home_office', [expressAdvisory])).toHaveLength(0);

    const affected = site({ devices: [{ model: 'EXPRESS', name: 'Home Express', version: '4.0.13' }] });
    const [finding] = findKnownAdvisories(affected, 'home_office', [expressAdvisory]);
    expect(finding?.status).toBe('gap');
    expect(finding?.evidence['cves']).toEqual(['CVE-2026-34909']);
  });

  it('maps the observed UDM Pro label to bundled UDM-PRO advisory records', () => {
    const s = site({ devices: [{ model: 'UDM Pro', name: 'Gateway', version: '5.0.16' }] });
    const findings = findKnownAdvisories(s, 'home_office');
    const finding = findings.find(item => item.id.startsWith('ADV-CVE-2026-34908-9-10'));
    expect(finding).toMatchObject({ severity: 'critical', status: 'gap' });
    expect(finding?.evidence['devices']).toEqual(expect.arrayContaining([
      expect.objectContaining({ model: 'UDM PRO', version: '5.0.16' }),
    ]));
  });

  it('falls back to the real bundled KNOWN_ADVISORIES when no list is passed', () => {
    const s = site({ devices: [{ model: 'UDM-PRO', name: 'Gateway', version: '5.0.10' }] });
    const findings = findKnownAdvisories(s, 'home_office');
    expect(findings.some(f => f.id.startsWith('ADV-CVE-2026-34908-9-10'))).toBe(true);
  });
});
