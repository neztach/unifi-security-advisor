import type { Finding, NormalizedSite } from '../types.js';
import { parseApplicationVersion } from '../apiVersion.js';
import { compareVersions } from '../compareVersions.js';
import { NETWORK_APPLICATION_ADVISORIES, type NetworkApplicationAdvisory, type NetworkApplicationTrack } from '../networkApplicationAdvisoriesData.js';

type MatchState = 'vulnerable' | 'unknown';

interface DeviceVersionEvidence {
  model: string;
  version: string | null;
}

interface TrackMatch {
  track: NetworkApplicationTrack;
  state: MatchState;
  version: string | null;
  deviceEvidence?: DeviceVersionEvidence[];
}

function hasRequiredModel(track: NetworkApplicationTrack, models: Set<string>): boolean {
  // Product-specific app ranges require the controller inventory to prove the
  // model, rather than guessing from a version number that may be shared.
  return track.requiredModel === undefined || models.has(track.requiredModel);
}

function assessApplicationTrack(version: string, track: NetworkApplicationTrack): MatchState | null {
  if (track.versionSource === 'deviceFirmware') return null;
  if (track.minimumVersion && compareVersions(version, track.minimumVersion) < 0) return null;
  if (track.branch !== undefined) {
    const versionBranch = /^(\d+\.\d+)\./.exec(version)?.[1];
    // Release tracks are not one semver line: Express 9.0.118 is not
    // vulnerable merely because it sorts below Official 10.1.89.
    if (versionBranch !== track.branch) return null;
  }
  if (track.affectedThrough !== undefined && compareVersions(version, track.affectedThrough) <= 0) {
    return 'vulnerable';
  }
  if (compareVersions(version, track.fixedFrom) < 0) return 'unknown';
  return null; // At or beyond the vendor's inclusive fixed release.
}

function assessFirmwareTrack(
  track: NetworkApplicationTrack,
  sites: NormalizedSite[],
): TrackMatch | null {
  if (track.versionSource !== 'deviceFirmware' || track.requiredModel === undefined) return null;
  const matches = sites.flatMap(site => site.devices)
    .filter(device => String(device['model'] ?? '').toUpperCase() === track.requiredModel)
    .map(device => {
      const rawVersion = device['version'] ?? device['firmwareVersion'];
      const version = typeof rawVersion === 'string' && rawVersion.includes('.')
        ? rawVersion
        : null;
      return { model: track.requiredModel!, version };
    });
  if (!matches.length) return null;

  const unresolved = matches.filter(item =>
    item.version === null || compareVersions(item.version, track.fixedFrom) < 0,
  );
  if (!unresolved.length) return null; // Every observed product is on the cited fixed release or later.
  return { track, state: 'unknown', version: null, deviceEvidence: unresolved };
}

function findingFor(
  advisory: NetworkApplicationAdvisory,
  version: string | null,
  match: TrackMatch,
): Finding {
  const confirmed = match.state === 'vulnerable';
  const firmwareGuard = match.track.versionSource === 'deviceFirmware';
  const currentState = firmwareGuard
    ? `Original UniFi Express firmware is below the Bulletin 067 fixed release ${match.track.fixedFrom}, or its firmware version is missing. The bulletin does not publish an Express affected-firmware ceiling, so this remains unconfirmed.`
    : confirmed
      ? `UniFi Network Application ${version} is at or below the affected-through boundary ${match.track.affectedThrough} for the ${match.track.label} track.`
      : `UniFi Network Application ${version} falls between the vendor's affected-through ${match.track.affectedThrough} and first-fixed ${match.track.fixedFrom} boundaries for the ${match.track.label} track; applicability is unconfirmed.`;

  return {
    id: `ADV-${advisory.id}-${match.track.label.replace(/[^A-Za-z0-9]+/g, '-')}`,
    section: 'Known advisories',
    severity: advisory.severity,
    status: confirmed ? 'gap' : 'unknown',
    title: advisory.title,
    currentState,
    recommendation: advisory.recommendation,
    intentQuestion: `Please confirm the installed Network Application release and update it according to ${advisory.advisoryUrl}.`,
    evidence: {
      component: 'UniFi Network Application',
      ...(version !== null ? { applicationVersion: version } : {}),
      versionSource: match.track.versionSource ?? 'application',
      track: match.track.label,
      ...(match.track.affectedThrough !== undefined ? { affectedThrough: match.track.affectedThrough } : {}),
      fixedFrom: match.track.fixedFrom,
      ...(match.deviceEvidence ? { devices: match.deviceEvidence } : {}),
      cves: advisory.cves,
      advisoryUrl: advisory.advisoryUrl,
      releaseUrl: match.track.releaseUrl,
      basis: 'vendor bulletin and linked release note',
    },
    mapsTo: { cis_v8: '7.5', nist_csf: 'ID.RA-1' },
    effort: 'quick',
    impact: 'high',
  };
}

/**
 * /v1/info.applicationVersion is controller-wide and unavailable in backup or
 * cloud collection. Those modes emit no app-version result rather than a false
 * clean status. A separate firmware guard may still use model/version evidence
 * from a backup to recognize a known fixed release without guessing exposure.
 */
export function findNetworkApplicationAdvisories(
  clean: Record<string, unknown>,
  sites: NormalizedSite[],
  advisories: NetworkApplicationAdvisory[] = NETWORK_APPLICATION_ADVISORIES,
): Finding[] {
  const version = parseApplicationVersion(clean['info']);
  const models = new Set(sites.flatMap(site => site.devices)
    .map(device => String(device['model'] ?? '').toUpperCase()));
  const findings: Finding[] = [];

  for (const advisory of advisories) {
    for (const track of advisory.tracks) {
      if (track.versionSource === 'deviceFirmware') {
        if (!hasRequiredModel(track, models)) continue;
        const firmwareMatch = assessFirmwareTrack(track, sites);
        if (firmwareMatch) findings.push(findingFor(advisory, version, firmwareMatch));
        continue;
      }
      if (version === null || !hasRequiredModel(track, models)) continue;
      const state = assessApplicationTrack(version, track);
      if (state) findings.push(findingFor(advisory, version, { track, state, version }));
    }
  }

  return findings;
}
