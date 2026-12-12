import type { Severity } from './types.js';

export interface NetworkApplicationTrack {
  label: string;
  /** Optional branch guard for advisories with independent release channels. */
  branch?: string;
  /** Optional lower bound when the vendor only publishes a newer app track. */
  minimumVersion?: string;
  /** Choose the field whose version this boundary describes. */
  versionSource?: 'application' | 'deviceFirmware';
  /** Highest version the vendor explicitly lists as affected (inclusive). */
  affectedThrough?: string;
  /** First fixed release on this track (inclusive). */
  fixedFrom: string;
  /** The first-party release note for this track's fixed release. */
  releaseUrl: string;
  /** Require an observed device model when the advisory is product-specific. */
  requiredModel?: string;
}

export interface NetworkApplicationAdvisory {
  id: string;
  title: string;
  cves: string[];
  severity: Severity;
  tracks: NetworkApplicationTrack[];
  advisoryUrl: string;
  recommendation: string;
}

/**
 * These records use the Network Application version returned by /v1/info,
 * except where a vendor release fixes the bundled app without changing the
 * reported app version; the Express OS track is explicit about that exception.
 * UniFi OS and standalone gateway firmware remain separate version domains.
 */
export const NETWORK_APPLICATION_ADVISORIES: NetworkApplicationAdvisory[] = [
  {
    id: 'BUL-067-NETWORK-APP',
    title: 'UniFi Network Application security findings (Bulletin 067)',
    cves: ['CVE-2026-77535', 'CVE-2026-77541'],
    severity: 'critical',
    tracks: [
      {
        label: 'UniFi Network Application 10.x',
        minimumVersion: '10.0.0',
        affectedThrough: '10.4.57',
        fixedFrom: '10.5.67',
        releaseUrl: 'https://community.ui.com/releases/UniFi-Network-Application-10-5-67/375288b9-a4b4-46f1-a19d-5c787d342c2b',
      },
      {
        // Express 4.0.17 still reports Network 9.0.118, but its release notes
        // explicitly say it fixes Bulletin 067. Use the firmware version here;
        // Network applicationVersion alone would falsely keep flagging it.
        label: 'UniFi Express OS-bundled Network Application',
        versionSource: 'deviceFirmware',
        fixedFrom: '4.0.17',
        releaseUrl: 'https://community.ui.com/releases/UniFi-OS-Express-4-0-17/89813804-9deb-4cd9-a5dc-f36f6c7514b4',
        requiredModel: 'EXPRESS',
      },
    ],
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-067/fc4a3488-7c43-4628-8bab-f715e96dbfc9',
    recommendation: 'Update UniFi Network Application to 10.5.67 or later. For original UniFi Express, update UniFi OS to 4.0.17 or later; its bundled Network version stays 9.0.118 while the release notes mark Bulletin 067 fixed. If a version falls between the bulletin boundaries, confirm the exact release against the vendor advisory.',
  },
  {
    id: 'BUL-062-CVE-2026-22557',
    title: 'UniFi Network Application remote-code-execution vulnerability (Bulletin 062)',
    cves: ['CVE-2026-22557'],
    severity: 'critical',
    tracks: [
      {
        label: 'Official Release', branch: '10.1', affectedThrough: '10.1.85', fixedFrom: '10.1.89',
        releaseUrl: 'https://community.ui.com/releases/UniFi-Network-Application-10-1-89/625f366f-7ea5-4266-bd9f-500180494035',
      },
      {
        label: 'Release Candidate', branch: '10.2', affectedThrough: '10.2.93', fixedFrom: '10.2.97',
        releaseUrl: 'https://community.ui.com/releases/UniFi-Network-Application-10-2-97/7c599511-d03a-4dce-8832-93b90cbaa41d',
      },
      {
        label: 'UniFi Express Network Application', branch: '9.0', affectedThrough: '9.0.114', fixedFrom: '9.0.118',
        releaseUrl: 'https://community.ui.com/releases/UniFi-Network-Application-9-0-118/72fa9862-3c4f-4e9b-a028-4fc7a0b2ba28',
        requiredModel: 'EXPRESS',
      },
    ],
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-062-062/c29719c0-405e-4d4a-8f26-e343e99f931b',
    recommendation: 'Update UniFi Network Application to the fixed release for its release track: Official 10.1.89+, Release Candidate 10.2.97+, or UniFi Express 9.0.118+. Verify the track and model against Bulletin 062.',
  },
  {
    id: 'BUL-062-CVE-2026-22558',
    title: 'UniFi Network Application vulnerability (Bulletin 062)',
    cves: ['CVE-2026-22558'],
    severity: 'high',
    tracks: [
      {
        label: 'Official Release', branch: '10.1', affectedThrough: '10.1.85', fixedFrom: '10.1.89',
        releaseUrl: 'https://community.ui.com/releases/UniFi-Network-Application-10-1-89/625f366f-7ea5-4266-bd9f-500180494035',
      },
      {
        label: 'Release Candidate', branch: '10.2', affectedThrough: '10.2.93', fixedFrom: '10.2.97',
        releaseUrl: 'https://community.ui.com/releases/UniFi-Network-Application-10-2-97/7c599511-d03a-4dce-8832-93b90cbaa41d',
      },
      {
        label: 'UniFi Express Network Application', branch: '9.0', affectedThrough: '9.0.114', fixedFrom: '9.0.118',
        releaseUrl: 'https://community.ui.com/releases/UniFi-Network-Application-9-0-118/72fa9862-3c4f-4e9b-a028-4fc7a0b2ba28',
        requiredModel: 'EXPRESS',
      },
    ],
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-062-062/c29719c0-405e-4d4a-8f26-e343e99f931b',
    recommendation: 'Update UniFi Network Application to the fixed release for its release track: Official 10.1.89+, Release Candidate 10.2.97+, or UniFi Express 9.0.118+. Verify the track and model against Bulletin 062.',
  },
  {
    id: 'BUL-066-NETWORK-APP',
    title: 'UniFi Network Application vulnerabilities (Bulletin 066)',
    cves: [
      'CVE-2026-54405',
      'CVE-2026-54406',
      'CVE-2026-55114',
      'CVE-2026-55118',
      'CVE-2026-56842',
    ],
    severity: 'high',
    tracks: [
      {
        // Bulletin 066 names Network 10.3.58 and earlier. Guard to 10.x so
        // an Express controller's bundled 9.x app is not cross-compared.
        label: 'UniFi Network Application 10.x',
        minimumVersion: '10.0.0',
        affectedThrough: '10.3.58',
        fixedFrom: '10.4.57',
        releaseUrl: 'https://community.ui.com/releases/UniFi-Network-Application-10-4-57/92694b29-fd78-4d52-906a-3211136610e2',
      },
    ],
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-066-066/984eceb3-49c8-4227-942d-671c289b3afc',
    recommendation: 'Update UniFi Network Application to 10.4.57 or later. Versions between the vendor-stated affected ceiling and first fixed release remain unclassified.',
  },
];
