import type { Severity } from './types.js';

export interface AffectedModel {
  /** Highest version explicitly listed as affected by the vendor (inclusive). */
  affectedThrough: string;
  /** First fixed release listed for this product/model family (inclusive). */
  fixedFrom: string;
  /**
   * Some bulletins cover only a subset of the advisory's CVEs for a model.
   * Omit this to apply every CVE in the parent advisory to the model.
   */
  cves?: string[];
}

export interface Advisory {
  id: string;
  title: string;
  severity: Severity;
  cves: string[];
  cisaKev: boolean;
  affectedModels: Record<string, AffectedModel>;
  recommendation: string;
  advisoryUrl: string;
}

/**
 * Source of truth for each model's affected version ceiling, first fixed
 * release, and applicable CVEs is the linked vendor bulletin, with NVD/KEV
 * used as corroborating feeds. Keep both vendor boundaries: when a bulletin
 * says "affected through 5.0.16" but the fix ships at 5.1.12, versions in
 * between are not safe to label either vulnerable or patched by semver alone.
 *
 * The advisory-level CVE list is the union used for summaries. A model may
 * narrow that list when the vendor says only some CVEs apply (as Express does
 * in Bulletin 064). This keeps the compact grouped finding from implying that
 * every model is affected by every CVE in the group.
 *
 * Only physical gateway/console/NVR/NAS models that appear in UniFi Network's
 * own device list are included. UniFi OS Server remains out of this matcher
 * until its reporting convention is confirmed. Standalone UXG product-family
 * aliases are provisional until literal device.model values are checked
 * against a sanitized Network API fixture.
 */

/**
 * Latest review/update date for the curated records below, not a claim that
 * every Ubiquiti bulletin or product family has been inventoried. See the
 * scope inventory for unresolved coverage. The KEV drift check is a separate
 * narrower signal; it does not discover all vendor advisories.
 */
export const ADVISORIES_LAST_REVIEWED = '2026-12-11';

// These shared lists encode only the product families and boundaries that Bulletin 066 states verbatim.
// Reusing them keeps grouped CVE records aligned while preserving narrower CVE-specific subsets below.
const BUL_066_MAIN_OS_MODELS = [
  'UDM', 'UDM-PRO', 'UDM-SE', 'UDM-PRO-MAX', 'UDM-BEAST', 'EFG', 'UDW',
  'UDR', 'UDR7', 'UDR-5G', 'EXPRESS 7', 'UCK', 'UCKP', 'UCK-ENTERPRISE',
  'UNVR', 'UNVR-PRO', 'UNVR-INSTANT', 'ENVR', 'ENVR-CORE', 'UNVR-G2',
  'UNVR-G2-PRO', 'UCG-ULTRA', 'UCG-MAX', 'UCG-INDUSTRIAL', 'UCG-FIBER',
] as const;
const BUL_066_UNAS_MODELS = [
  'UNAS-2', 'UNAS-4', 'UNAS-PRO', 'UNAS-PRO-4', 'UNAS-PRO-8',
] as const;

function bulletin066Models(
  models: readonly string[],
  affectedThrough: string,
): Record<string, AffectedModel> {
  return Object.fromEntries(models.map((model) => [model, { affectedThrough, fixedFrom: '5.1.19' }]));
}

const BUL_066_BROAD_OS_MODELS: Record<string, AffectedModel> = {
  ...bulletin066Models(BUL_066_MAIN_OS_MODELS, '5.1.15'),
  ...bulletin066Models(BUL_066_UNAS_MODELS, '5.1.16'),
  'EF-CORE': { affectedThrough: '5.1.18', fixedFrom: '5.1.19' },
};

// Bulletin 067 uses the same main physical model family, but NAS and original
// Express have distinct fixed releases. Keep those branches explicit.
function bulletin067Models(
  models: readonly string[],
  affectedThrough: string,
  fixedFrom: string,
): Record<string, AffectedModel> {
  return Object.fromEntries(models.map((model) => [model, { affectedThrough, fixedFrom }]));
}

const BUL_067_BROAD_OS_MODELS: Record<string, AffectedModel> = {
  ...bulletin067Models(BUL_066_MAIN_OS_MODELS, '5.1.26', '5.1.31'),
  'EF-CORE': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
  ...bulletin067Models(BUL_066_UNAS_MODELS, '5.1.26', '5.1.32'),
};

export const KNOWN_ADVISORIES: Advisory[] = [
  {
    id: 'CVE-2026-34908-9-10',
    title: 'UniFi OS vulnerabilities in Security Advisory Bulletin 064',
    severity: 'critical',
    cves: ['CVE-2026-34908', 'CVE-2026-34909', 'CVE-2026-34910'],
    cisaKev: true,
    affectedModels: {
      'UDM': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UDM-PRO': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UDM-SE': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UDM-PRO-MAX': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UDM-BEAST': { affectedThrough: '5.1.8', fixedFrom: '5.1.11' },
      'EFG': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UDW': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UDR': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UDR7': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UDR-5G': { affectedThrough: '5.0.17', fixedFrom: '5.1.12' },
      // Bulletin 064 revision 1.1 adds original Express for CVE-2026-34909
      // only; 4.0.13 is affected and 4.0.14 is the published fix.
      'EXPRESS': { affectedThrough: '4.0.13', fixedFrom: '4.0.14', cves: ['CVE-2026-34909'] },
      'EXPRESS 7': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UNVR': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UNVR-PRO': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UNVR-INSTANT': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UNVR-G2': { affectedThrough: '5.1.11', fixedFrom: '5.1.12' },
      'UNVR-G2-PRO': { affectedThrough: '5.1.11', fixedFrom: '5.1.12' },
      'ENVR': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'ENVR-CORE': { affectedThrough: '5.0.17', fixedFrom: '5.1.12' },
      'UNAS-2': { affectedThrough: '5.1.8', fixedFrom: '5.1.10' },
      'UNAS-4': { affectedThrough: '5.1.8', fixedFrom: '5.1.10' },
      'UNAS-PRO': { affectedThrough: '5.1.8', fixedFrom: '5.1.10' },
      'UNAS-PRO-4': { affectedThrough: '5.1.8', fixedFrom: '5.1.10' },
      'UNAS-PRO-8': { affectedThrough: '5.1.8', fixedFrom: '5.1.10' },
      'UCKP': { affectedThrough: '5.0.17', fixedFrom: '5.1.12' },
      'UCK': { affectedThrough: '5.0.17', fixedFrom: '5.1.12' },
      'UCK-ENTERPRISE': { affectedThrough: '5.0.17', fixedFrom: '5.1.12' },
      'UCG-ULTRA': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UCG-MAX': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UCG-FIBER': { affectedThrough: '5.0.16', fixedFrom: '5.1.12' },
      'UCG-INDUSTRIAL': { affectedThrough: '5.0.13', fixedFrom: '5.1.12' },
    },
    recommendation: 'Update UniFi OS immediately. This chain is on CISA\'s Known Exploited Vulnerabilities catalog (added 2026-06-23) and was under a federal emergency patching directive due 2026-06-26. If you cannot confirm your UniFi OS build number is past the affected range, treat this as urgent.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-064-064/84811c09-4cf4-42ab-bd61-cc994445963b',
  },
  {
    id: 'BUL-069-GATEWAY-OS',
    title: 'UniFi gateway availability vulnerabilities (Security Advisory Bulletin 069)',
    severity: 'high',
    cves: [
      'CVE-2026-77544',
      'CVE-2026-77555',
      'CVE-2026-77556',
      'CVE-2026-77558',
      'CVE-2026-95861',
      'CVE-2026-95862',
    ],
    cisaKev: false,
    affectedModels: {
      // Bulletin 069 gives these product families one shared 5.1.x boundary.
      'UDM': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UDM-PRO': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UDM-SE': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UDM-PRO-MAX': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UDM-BEAST': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'EFG': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'EF-CORE': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UDR': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UDR7': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UDR-5G': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UCG-ULTRA': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UCG-MAX': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UCG-FIBER': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UCG-INDUSTRIAL': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'UDW': { affectedThrough: '5.1.26', fixedFrom: '5.1.31' },
      'EXPRESS': { affectedThrough: '4.0.20', fixedFrom: '4.0.21' },
      'EXPRESS 7': { affectedThrough: '5.1.19', fixedFrom: '5.1.31' },
      // This bulletin's "UniFi Gateways" is the standalone UXG release stream,
      // not Cloud Gateways; preserve its distinct 5.0.x -> 5.1.26 boundary.
      'UXG-LITE': { affectedThrough: '5.0.16', fixedFrom: '5.1.26' },
      'UXG-PRO': { affectedThrough: '5.0.16', fixedFrom: '5.1.26' },
      'UXG-MAX': { affectedThrough: '5.0.16', fixedFrom: '5.1.26' },
      'UXG-FIBER': { affectedThrough: '5.0.16', fixedFrom: '5.1.26' },
      'UXG-ENTERPRISE': { affectedThrough: '5.0.16', fixedFrom: '5.1.26' },
    },
    recommendation: 'Update each affected gateway to its product-family fix: UniFi OS 5.1.31 or later for Dream Machines, Enterprise Firewalls, Dream Routers, Cloud Gateways, Dream Wall, and Express 7; Express 4.0.21 or later; or standalone UniFi Gateways 5.1.26 or later. The bulletin notes that reachability depends on the network path, not the device firewall.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-069-069/07e367a7-edec-4d85-a058-f97e5ce9ac9c',
  },
  {
    id: 'BUL-065-CVE-2026-47368',
    title: 'UniFi OS path traversal vulnerability (Security Advisory Bulletin 065)',
    severity: 'high',
    cves: ['CVE-2026-47368'],
    cisaKev: false,
    affectedModels: {
      'UDM': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-PRO': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-SE': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-PRO-MAX': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-BEAST': { affectedThrough: '5.1.11', fixedFrom: '5.1.15' },
      'EFG': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDW': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR7': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR-5G': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'EXPRESS 7': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCK': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCKP': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCK-ENTERPRISE': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR-PRO': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR-INSTANT': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'ENVR': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'ENVR-CORE': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR-G2': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR-G2-PRO': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-ULTRA': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-MAX': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-INDUSTRIAL': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-FIBER': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNAS-2': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'UNAS-4': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'UNAS-PRO': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'UNAS-PRO-4': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'UNAS-PRO-8': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'EXPRESS': { affectedThrough: '4.0.14', fixedFrom: '4.0.15' },
    },
    recommendation: 'Update the listed UniFi OS devices to the first fixed release for their family: 5.1.15 for the main device group and UDM-Beast, 5.1.16 for UNAS, or 4.0.15 for original Express. UniFi OS Server is listed by the bulletin but remains outside this device matcher.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-065-065/aa46a22b-fc43-4eae-9382-6fc8feda967a',
  },
  {
    id: 'BUL-065-CVE-2026-47369-47370',
    title: 'UniFi OS privilege-escalation and command-injection vulnerabilities (Security Advisory Bulletin 065)',
    severity: 'critical',
    cves: ['CVE-2026-47369', 'CVE-2026-47370'],
    cisaKev: false,
    affectedModels: {
      'UDM': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-PRO': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-SE': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-PRO-MAX': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-BEAST': { affectedThrough: '5.1.11', fixedFrom: '5.1.15' },
      'EFG': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDW': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR7': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR-5G': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'EXPRESS 7': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCK': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCKP': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCK-ENTERPRISE': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR-PRO': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR-INSTANT': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'ENVR': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'ENVR-CORE': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR-G2': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNVR-G2-PRO': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-ULTRA': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-MAX': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-INDUSTRIAL': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-FIBER': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UNAS-2': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'UNAS-4': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'UNAS-PRO': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'UNAS-PRO-4': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'UNAS-PRO-8': { affectedThrough: '5.1.10', fixedFrom: '5.1.16' },
      'EXPRESS': { affectedThrough: '4.0.14', fixedFrom: '4.0.15' },
    },
    recommendation: 'Update the listed UniFi OS devices to the first fixed release for their family: 5.1.15 for the main device group and UDM-Beast, 5.1.16 for UNAS, or 4.0.15 for original Express. UniFi OS Server is listed by the bulletin but remains outside this device matcher.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-065-065/aa46a22b-fc43-4eae-9382-6fc8feda967a',
  },
  {
    id: 'BUL-065-CVE-2026-48610',
    title: 'UniFi OS access-control vulnerability (Security Advisory Bulletin 065)',
    severity: 'high',
    cves: ['CVE-2026-48610'],
    cisaKev: false,
    affectedModels: {
      // This CVE has a narrower gateway list than the neighboring Bulletin 065 issues.
      'UDM': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-PRO': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-SE': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDM-PRO-MAX': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'EFG': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDW': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR7': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UDR-5G': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'EXPRESS 7': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-ULTRA': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-MAX': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-INDUSTRIAL': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
      'UCG-FIBER': { affectedThrough: '5.1.12', fixedFrom: '5.1.15' },
    },
    recommendation: 'Update only the gateway models listed in this CVE-specific scope to UniFi OS 5.1.15 or later. This issue has a narrower model set than the other Bulletin 065 findings.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-065-065/aa46a22b-fc43-4eae-9382-6fc8feda967a',
  },
  {
    id: 'BUL-066-CVE-2026-54400',
    title: 'UniFi OS server-side request forgery (Security Advisory Bulletin 066)',
    severity: 'high',
    cves: ['CVE-2026-54400'],
    cisaKev: false,
    affectedModels: { ...BUL_066_BROAD_OS_MODELS },
    recommendation: 'Update affected UniFi OS devices to 5.1.19 or later. The bulletin lists UniFi OS Server separately; this device matcher does not assess that product.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-066-066/984eceb3-49c8-4227-942d-671c289b3afc',
  },
  {
    id: 'BUL-066-CVE-2026-54401',
    title: 'UniFi OS command-injection vulnerability (Security Advisory Bulletin 066)',
    severity: 'critical',
    cves: ['CVE-2026-54401'],
    cisaKev: false,
    affectedModels: { ...BUL_066_BROAD_OS_MODELS },
    recommendation: 'Update affected UniFi OS devices to 5.1.19 or later. The bulletin lists UniFi OS Server separately; this device matcher does not assess that product.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-066-066/984eceb3-49c8-4227-942d-671c289b3afc',
  },
  {
    id: 'BUL-066-CVE-2026-54402-54404',
    title: 'UniFi OS authentication and privilege-escalation vulnerabilities (Security Advisory Bulletin 066)',
    severity: 'high',
    cves: ['CVE-2026-54402', 'CVE-2026-54403', 'CVE-2026-54404'],
    cisaKev: false,
    affectedModels: { ...BUL_066_BROAD_OS_MODELS },
    recommendation: 'Update affected UniFi OS devices to 5.1.19 or later. CVE-2026-54403 can be chained with other vulnerabilities to remove the low-privilege requirement. The bulletin lists UniFi OS Server separately; this device matcher does not assess that product.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-066-066/984eceb3-49c8-4227-942d-671c289b3afc',
  },
  {
    id: 'BUL-066-CVE-2026-55110',
    title: 'UniFi OS cross-origin request vulnerability (Security Advisory Bulletin 066)',
    severity: 'high',
    cves: ['CVE-2026-55110'],
    cisaKev: false,
    affectedModels: { ...BUL_066_BROAD_OS_MODELS },
    recommendation: 'Update affected UniFi OS devices to 5.1.19 or later. The bulletin lists UniFi OS Server separately; this device matcher does not assess that product.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-066-066/984eceb3-49c8-4227-942d-671c289b3afc',
  },
  {
    id: 'BUL-066-CVE-2026-55112',
    title: 'UniFi OS and Protect privilege-escalation vulnerability (Security Advisory Bulletin 066)',
    severity: 'high',
    cves: ['CVE-2026-55112'],
    cisaKev: false,
    affectedModels: {
      'UDM-PRO': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDM-SE': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDM-PRO-MAX': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDM-BEAST': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDW': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDR': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDR7': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDR-5G': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UCKP': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UNVR': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UNVR-PRO': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UNVR-INSTANT': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'ENVR': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'ENVR-CORE': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UNVR-G2': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UNVR-G2-PRO': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UCG-MAX': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UCG-INDUSTRIAL': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UCG-FIBER': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
    },
    recommendation: 'Update only the listed models to UniFi OS 5.1.19 or later. This Protect-dependent issue has a narrower model set than the other Bulletin 066 findings.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-066-066/984eceb3-49c8-4227-942d-671c289b3afc',
  },
  {
    id: 'BUL-066-CVE-2026-55116',
    title: 'UniFi OS unauthorized-change vulnerability (Security Advisory Bulletin 066)',
    severity: 'critical',
    cves: ['CVE-2026-55116'],
    cisaKev: false,
    affectedModels: {
      'UDM': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDM-BEAST': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDM-PRO': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDM-SE': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDM-PRO-MAX': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'EFG': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'EF-CORE': { affectedThrough: '5.1.18', fixedFrom: '5.1.19' },
      'UDW': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDR': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDR7': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UDR-5G': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'EXPRESS 7': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UCG-ULTRA': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UCG-MAX': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UCG-INDUSTRIAL': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
      'UCG-FIBER': { affectedThrough: '5.1.15', fixedFrom: '5.1.19' },
    },
    recommendation: 'Update only the listed gateway models and EF-Core to 5.1.19 or later. Other Bulletin 066 device families are not listed for this CVE.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-066-066/984eceb3-49c8-4227-942d-671c289b3afc',
  },
  {
    id: 'BUL-067-CVE-2026-77534-77536-77545',
    title: 'UniFi OS privilege-escalation and debug-code vulnerabilities (Security Advisory Bulletin 067)',
    severity: 'critical',
    cves: ['CVE-2026-77534', 'CVE-2026-77536', 'CVE-2026-77545'],
    cisaKev: false,
    affectedModels: { ...BUL_067_BROAD_OS_MODELS },
    recommendation: 'Update listed gateways, consoles, Cloud Keys, recorders, and EF-Core to UniFi OS 5.1.31 or later; update UNAS models to 5.1.32 or later. UniFi OS Server has a separate 5.1.37 fix and is not assessed by this device matcher.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-067/fc4a3488-7c43-4628-8bab-f715e96dbfc9',
  },
  {
    id: 'BUL-067-CVE-2026-77549-77550',
    title: 'UniFi OS authentication vulnerabilities (Security Advisory Bulletin 067)',
    severity: 'critical',
    cves: ['CVE-2026-77549', 'CVE-2026-77550'],
    cisaKev: false,
    affectedModels: {
      ...BUL_067_BROAD_OS_MODELS,
      'EXPRESS': { affectedThrough: '4.0.16', fixedFrom: '4.0.17' },
    },
    recommendation: 'Update listed gateways, consoles, Cloud Keys, recorders, and EF-Core to UniFi OS 5.1.31 or later; update UNAS models to 5.1.32 or later and original Express to 4.0.17 or later. UniFi OS Server has a separate 5.1.37 fix and is not assessed by this device matcher.',
    advisoryUrl: 'https://community.ui.com/releases/Security-Advisory-Bulletin-067/fc4a3488-7c43-4628-8bab-f715e96dbfc9',
  },
];
