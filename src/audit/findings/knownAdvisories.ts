import type { Finding, NormalizedSite } from '../types.js';
import { compareVersions } from '../compareVersions.js';
import { KNOWN_ADVISORIES, type Advisory } from '../knownAdvisoriesData.js';

interface AffectedDeviceEvidence {
  name: unknown;
  model: string;
  version: string | null;
  affectedThrough: string;
  fixedFrom: string;
  cves: string[];
  state: 'vulnerable' | 'unknown';
}

const MODEL_ALIASES: Readonly<Record<string, string>> = {
  // A real sanitized controller fixture reports the Cloud Gateway Fiber as
  // "UCG Fiber", while vendor advisories use "UCG-FIBER". Keep this verified
  // alias explicit; broad punctuation folding could conflate product labels.
  'UCG FIBER': 'UCG-FIBER',
  // Observed through a read-only, SPKI-pinned Network Integration API request.
  // Keep this controller label alias explicit; broad punctuation folding
  // could conflate unrelated product labels.
  'UDM PRO': 'UDM-PRO',
};

export function findKnownAdvisories(
  site: NormalizedSite,
  _profile: string,
  advisories: Advisory[] = KNOWN_ADVISORIES,
): Finding[] {
  const findings: Finding[] = [];

  for (const advisory of advisories) {
    const affectedDevices: AffectedDeviceEvidence[] = [];
    let anyConfirmedGap = false;

    for (const d of site.devices) {
      const model = String(d['model'] ?? '').trim().toUpperCase();
      const modelKey = MODEL_ALIASES[model] ?? model;
      const affected = advisory.affectedModels[modelKey];
      if (!affected) continue;
      const modelCves = affected.cves ?? advisory.cves;

      const mac = d['mac'] ?? d['macAddress'];
      const rawVersion = d['version'] ?? d['firmwareVersion'];
      const version = rawVersion === undefined || rawVersion === null ? null : String(rawVersion);

      if (version === null || !version.includes('.')) {
        affectedDevices.push({
          name: d['name'] ?? mac, model, version: null,
          affectedThrough: affected.affectedThrough, fixedFrom: affected.fixedFrom,
          cves: modelCves, state: 'unknown',
        });
      } else if (compareVersions(version, affected.affectedThrough) <= 0) {
        anyConfirmedGap = true;
        affectedDevices.push({
          name: d['name'] ?? mac, model, version,
          affectedThrough: affected.affectedThrough, fixedFrom: affected.fixedFrom,
          cves: modelCves, state: 'vulnerable',
        });
      } else if (compareVersions(version, affected.fixedFrom) < 0) {
        // Vendor affected and fixed boundaries can sit on different release
        // branches; keep the gap unknown instead of inventing a semver answer.
        affectedDevices.push({
          name: d['name'] ?? mac, model, version,
          affectedThrough: affected.affectedThrough, fixedFrom: affected.fixedFrom,
          cves: modelCves, state: 'unknown',
        });
      }
      // version >= fixedFrom: confirmed patched; don't emit a finding for it.
    }

    if (!affectedDevices.length) continue;

    findings.push({
      id: `ADV-${advisory.id}-${site.siteId}`,
      section: 'Known advisories',
      severity: advisory.severity,
      status: anyConfirmedGap ? 'gap' : 'unknown',
      title: advisory.title,
      currentState: anyConfirmedGap
        ? `${affectedDevices.filter(device => device.state === 'vulnerable').length} device(s) appear to be on an affected version; ${affectedDevices.filter(device => device.state === 'unknown').length} cannot be classified from the vendor's version boundaries.`
        : `${affectedDevices.length} device(s) match the affected models, but their version is missing or falls between the published affected and fixed releases.`,
      recommendation: advisory.recommendation,
      intentQuestion: `Please confirm your UniFi OS version (Settings → System → About) against ${advisory.advisoryUrl}. Have you applied this update?`,
      // Include per-model boundaries so the user can inspect the exact vendor
      // claim instead of seeing only a CVE title and the observed version.
      evidence: {
        devices: affectedDevices,
        cves: [...new Set(affectedDevices.flatMap(device => device.cves))],
        cisaKev: advisory.cisaKev,
        advisoryUrl: advisory.advisoryUrl,
      },
      mapsTo: { cis_v8: '7.5', nist_csf: 'ID.RA-1' },
      effort: 'quick',
      impact: 'high',
    });
  }

  return findings;
}