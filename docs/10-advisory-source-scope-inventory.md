# Preliminary Ubiquiti Advisory Scope Inventory

- **Snapshot date:** 2026-12-11
- **Source:** Ubiquiti Security RSS feed, 20 entries (Bulletins 054–073)
- **Purpose:** Triage discovery leads against the application's actual advisory matcher scope.
**Status:** Link-based triage plus initial body-level source verification. This is not yet a complete CVE mapping.

## Scope boundary found in the code

The current CVE matcher in `src/audit/knownAdvisoriesData.ts` is explicitly limited to physical gateway/console/NVR/NAS models that appear in UniFi Network's device list. It excludes UniFi OS Server until its reporting convention is confirmed. The wider audit also analyzes network configuration and device inventory, but that does not mean every software component's version is currently available for CVE matching.

Consequences:

- A bulletin for UniFi OS gateway/console releases is a strong in-scope lead, but each CVE still needs its own model and version mapping.
- A Network Application CVE is a separate software-version axis from the console OS/device-firmware matcher. In local live mode the app already reads applicationVersion from /v1/info; backup and cloud modes do not provide that version in the current collection path, so any matcher must remain mode-aware.
- Protect, Access, Talk, airMAX, EdgeMAX, WiFiman, and other product families need explicit inventory/version evidence before they can be called in-scope or safely dismissed.
- A release note linked from a bulletin is a remediation lead, not proof that every CVE in the bulletin applies to every product whose release note is linked.

## Feed-entry triage

“CVE refs” is the number of distinct identifiers parsed from that feed entry, not the count affecting products this app can assess. A raw identifier can also appear as context or a dependency reference rather than as one of the bulletin's numbered CVE summaries.

| Bulletin | CVE refs | Linked release families in the feed | Initial scope disposition |
|---|---:|---|---|
| 073 | 7 | UniFi Access Application | Body verified: Access Application 4.3.22 and earlier, fixed at 4.3.24+. Outside the current matcher unless Access version support is added. |
| 072 | 3 | WiFiman Desktop | Outside the current device matcher; retain the product-level bulletin record. |
| 071 | 4 | airMAX M | Outside the current UniFi Network device matcher; keep out of gateway CVE rows. |
| 070 | 6 | UniFi Protect AI Key | Body verified: 2.2.6 and earlier, fixed at 2.2.8+. Potentially relevant to the user's AI Key, but the current app does not collect this product version. |
| 069 | 6 | UniFi Gateways; UniFi OS Cloud Gateways, Dream Machines, Dream Routers, Dream Wall, Enterprise Firewall/Fortress Gateway, Express | Strongly in-scope gateway/console OS lead; body verified below. |
| 068 | 1 | EdgeMAX EdgeSwitch (official UISP community release) | Outside the current UniFi device matcher; the initial extractor missed its release URL because it only allowed `community.ui.com`. Host allowlist now includes the exact vendor UISP host. |
| 067 | 22 | UniFi Network Application; broad UniFi OS console families; Access, Protect, Talk, Connect, AI Key and related products | Mixed scope. Initial body verification confirms several physical OS and Network Application CVEs; map each CVE separately. |
| 066 | 25 visible CVE IDs; 25 numbered summaries | UniFi Network Application; UniFi OS gateway/console families; Protect, Talk, Connect and related products | Mixed scope. Initial body verification below. |
| 065 | 5 | UniFi OS Cloud/Dream/Express/Enterprise/NVR/NAS families | Strongly in-scope OS lead; body verified below. |
| 064 | 5 | UniFi OS gateway/console families, including original Express and Express 7; UniFi OS Server release also linked | Partially verified. Original Express is affected by CVE-2026-34909 only through 4.0.13; 4.0.14 is fixed. Other models/CVEs retain their separate mappings. UniFi OS Server remains outside the matcher pending version-field confirmation. |
| 063 | 5 | UniFi Play Audio Port and PowerAmp | Outside the current gateway/console/NVR/NAS CVE matcher. |
| 062 | 3 | UniFi Network Application; UniFi Express; UniFi Network Server | Body verified: CVE-2026-22557/22558 have separate Official, Release Candidate, and Express app-version tracks; 22559 is for Network Server. Match product and branch explicitly. |
| 061 | 1 | airFiber/airMAX product families | Outside the current UniFi Network device matcher. |
| 060 | 1 | UniFi Building Bridge and related device bridge products | Not represented in the current physical gateway/console/NVR/NAS matcher. Check whether the wider inventory recognizes these models before final out-of-scope disposition. |
| 059 | 1 | UniFi Connect EV Station Lite | Outside the current CVE matcher unless Connect device inventory/version support is demonstrated. |
| 058 | 2 | UniFi Protect Application | Body verified: 6.1.79 and earlier, fixed at 6.2.72+. The current Network API collection does not compare Protect Application version. |
| 057 | 1 | UCRM Argentina AFIP invoices Plugin | Body verified: plugin 1.2.0 and earlier, fixed at 1.3.0+; disabled by default. UCRM plugin, outside the UniFi Network product matcher. |
| 056 | 1 | UniFi Access Application | Outside the current matcher unless Access inventory/version support is added. |
| 055 | 1 | UniFi Talk G3 phones and Touch devices | Outside the current CVE matcher. |
| 054 | 1 | EdgeMAX EdgeSwitch | Outside the current UniFi device matcher; do not confuse it with UniFi Switch products. |

## Initial body-level source verification

The initial triage facts below were read from descriptions embedded in Ubiquiti's live Security RSS entries. Dated sections later in this file record source-body verification and advisory records added after that first pass; the feed inventory itself remains a triage aid.

### Bulletin 069 — gateway OS findings

The six IDs in this bulletin are CVE-2026-77544, CVE-2026-77555, CVE-2026-77556, CVE-2026-77558, CVE-2026-95861, and CVE-2026-95862. The bulletin gives the same affected/fixed ranges for each:

| Product family | Affected through | Vendor mitigation |
|---|---:|---:|
| Dream Machines, Enterprise Firewalls, Dream Routers, Cloud Gateways, Dream Wall | 5.1.26 | 5.1.31+ |
| Express (original) | 4.0.20 | 4.0.21+ |
| Express 7 | 5.1.19 | 5.1.31+ |
| UniFi Gateways | 5.0.16 | 5.1.26+ |

The gap between the vendor's affected-through and fixed-from versions must remain unknown unless the source clarifies it. This is a good fit for the current two-boundary data model once model aliases and CVE grouping are reviewed.

Source: [Security Advisory Bulletin 069](https://community.ui.com/releases/Security-Advisory-Bulletin-069-069/07e367a7-edec-4d85-a058-f97e5ce9ac9c).

### Bulletin 068 — EdgeMAX EdgeSwitch, not UniFi gateway scope

CVE-2026-77532 affects EdgeMAX EdgeSwitch 1.12.1 and earlier; the bulletin directs users to 1.12.2 or later. It is a UISP/EdgeMAX product and is outside the current UniFi gateway CVE matcher. The bulletin links to `https://uisp.community.ui.com/releases/EdgeMAX-EdgeSwitch-1-12-2/...`; that first-party link was omitted by the prototype's original single-host allowlist. The adapter now permits the exact host `uisp.community.ui.com`, not arbitrary `*.ui.com` hosts, and a fixture covers it.

Source: [Security Advisory Bulletin 068](https://community.ui.com/releases/Security-Advisory-Bulletin-068-068/b95ea5e8-1a80-4ffc-ad42-625eae300cc9).

### Bulletin 065 — several separate model/CVE groups

- CVE-2026-47367 concerns UID Enterprise Agent, outside the current device matcher.
- CVE-2026-47368 and CVE-2026-47369 share these vendor ranges: common listed UniFi OS models through 5.1.12, UDM-Beast through 5.1.11, UNAS models through 5.1.10, and original Express through 4.0.14. Vendor fixes are 5.1.15, 5.1.16 for UNAS, and 4.0.15 for original Express, respectively. UniFi OS Server is listed separately (through 5.0.8; mitigation 5.1.15) and remains outside this matcher.
- CVE-2026-47370 has the same broad model/version groups and fixes as CVE-2026-47368/47369 (common UniFi OS models through 5.1.12, UDM-Beast through 5.1.11, UNAS through 5.1.10, and original Express through 4.0.14); it is a separate CVE with its own severity.
- CVE-2026-48610 is the narrower gateway subset through 5.1.12 (UDM-Beast through 5.1.11), fixed at 5.1.15; original Express and recorder/storage families are not listed for this CVE.

The subsequent data entry preserves those per-CVE differences and uses only model keys the current matcher can observe. The severity distinction between CVE-2026-47368 and CVE-2026-47369/-47370 is also retained in separate records.

Source: [Security Advisory Bulletin 065](https://community.ui.com/releases/Security-Advisory-Bulletin-065-065/aa46a22b-fc43-4eae-9382-6fc8feda967a).

### Bulletins 067 and 066 — mixed component findings

Bulletin 067 includes both physical UniFi OS products and software-only items:

- CVE-2026-77534, CVE-2026-77536, and CVE-2026-77545 cover physical console/recorder/storage families, with distinct Server and NAS version/fix streams.
- CVE-2026-77549 and CVE-2026-77550 add original Express through 4.0.16, fixed at 4.0.17, within the listed affected set.
- CVE-2026-77535 and CVE-2026-77541 affect UniFi Network Application 10.4.57 and earlier, fixed at 10.5.67 or later. This is not the same version field as gateway OS.
- CVE-2026-77539 and CVE-2026-77540 list UniFi OS Server only; do not match these to physical gateway models.
- CVE-2026-77557 affects Protect AI Key 2.1.3 and earlier, fixed at 2.2.6 or later. The user's AI Key is relevant, but this app does not yet collect or match that product version.
- Other entries in this bulletin cover Protect, Access, Talk, Connect, and other products and need their own component-scope dispositions.

Bulletin 066 has overlapping but different groups:

- CVE-2026-54400 through CVE-2026-54404 and CVE-2026-55110 list physical UniFi OS devices, with separate through versions for the main model group (5.1.15), UNAS (5.1.16), and EF-Core (5.1.18); the mitigation is 5.1.19 or later. Severity varies by CVE: 54400/54402/54403/54404/55110 are High, while 54401 is Critical.
- CVE-2026-55112 is a narrower physical-device subset through 5.1.15, fixed at 5.1.19. CVE-2026-55116 is a different gateway subset through 5.1.15 plus EF-Core through 5.1.18, fixed at 5.1.19.
- CVE-2026-54405, CVE-2026-54406, CVE-2026-55114, CVE-2026-55118, and CVE-2026-56842 list UniFi Network Application 10.3.58 and earlier, fixed at 10.4.57 or later.
- An initial raw-HTML scan falsely counted CVE-2021-22957 from an empty link URL. The parser now extracts identifiers from visible bulletin text only; the live Bulletin 066 entry yields 25 visible CVE IDs for 25 numbered summaries.

Bulletin 066's eight physical UniFi OS CVEs are represented in curated records, including the narrower model subsets for 55112 and 55116; the broad groups retain main 5.1.15→5.1.19, UNAS 5.1.16→5.1.19, and EF-Core 5.1.18→5.1.19 boundaries. Bulletin 067's five physical OS CVEs are curated in two records: 77534/77536/77545 use the listed physical models through 5.1.26, with 5.1.31 first fixed for the main family and 5.1.32 for UNAS; 77549/77550 also include original Express through 4.0.16, fixed at 4.0.17. All five have Critical severity (CVSS 9.9, 9.9, 9.0, 9.0, and 10.0). Both bulletins list UniFi OS Server, which remains excluded pending product/version observability. The five Bulletin 066 Network Application CVEs (54405, 54406, 55114, 55118, and 56842) are now represented as a separate 10.x track: 10.3.58 and earlier are affected, with 10.4.57 first fixed. A 10.0.0 minimum prevents cross-branch comparison against bundled Express 9.x. This check runs only when `/v1/info.applicationVersion` is available; backup/cloud modes emit no app-version result rather than a clean claim. Other software-only products remain outside the matcher. Bulletin 067 CVE-2026-77557 affects Protect AI Key 2.1.3 and earlier, fixed at 2.2.6; the app cannot assess this product yet.

Sources: [Security Advisory Bulletin 067](https://community.ui.com/releases/Security-Advisory-Bulletin-067/fc4a3488-7c43-4628-8bab-f715e96dbfc9) and [Security Advisory Bulletin 066](https://community.ui.com/releases/Security-Advisory-Bulletin-066-066/984eceb3-49c8-4227-942d-671c289b3afc).

## Additional body-verified product streams

### Bulletin 073 — Access Application

Seven CVEs (CVE-2026-132802 through CVE-2026-132808) affect UniFi Access Application 4.3.22 and earlier; the stated fix is 4.3.24 or later. The CVEs have different severities but share the same product/version boundary. Access Application version is not currently part of the app's Network device matcher.

Source: [Security Advisory Bulletin 073](https://community.ui.com/releases/Security-Advisory-Bulletin-073/677d5551-5ad9-4c85-86e9-4cdd9636a1e2).

### Bulletin 072 — WiFiman Desktop

- CVE-2026-119249 affects WiFiman Desktop 1.1.3 and earlier.
- CVE-2026-119250 affects WiFiman Desktop 1.2.8 and earlier.
- CVE-2026-119251 affects WiFiman Desktop for macOS 1.2.8 and earlier.
- All three list WiFiman Desktop 1.3.0 or later as the mitigation.

This is endpoint software, outside this network controller audit.

Source: [Security Advisory Bulletin 072](https://community.ui.com/releases/Security-Advisory-Bulletin-072/351a6d54-3ef7-49b4-ac99-b3a5388a9808).

### Bulletin 070 — Protect AI Key

CVE-2026-110454 through CVE-2026-110459 affect UniFi Protect AI Key 2.2.6 and earlier; the stated fix is 2.2.8 or later. The user reports running a Docker simulation of an AI Key, not physical AI Key hardware. The project may assess supported integration against that simulation, but it cannot provide evidence about physical device identity or installed firmware. The current collector uses the Network Integration API and does not establish the AI Key firmware version. Ubiquiti's official Protect v7.4.114 OpenAPI spec was inspected on 2026-12-13: aiProcessor and aiPort appear in documented WebSocket update streams, but there is no documented REST inventory operation for them; the aiProcessor schema exposes id, modelKey, state, name, type, guid, and mac, with no firmware or software-version field. GET /v1/meta/info exposes only Protect applicationVersion, a separate version domain. The documented Protect Integration API therefore cannot establish the AI Key firmware today. Keep these CVEs unresolved until a supported version source is available; do not substitute Protect applicationVersion or undocumented endpoints.

Source: [Security Advisory Bulletin 070](https://community.ui.com/releases/Security-Advisory-Bulletin-070-070/e7ffc9fa-9129-4a90-b5e3-d597c5ee7a73). Protect API references: [Getting Started](https://developer.ui.com/protect/v7.4.114/gettingstarted) and [device update subscription](https://developer.ui.com/protect/v7.4.114/get-v1subscribeupdates).

### Bulletin 062 — Network Application, Express, and Network Server

CVE-2026-22557 and CVE-2026-22558 use three explicitly distinct UniFi Network application tracks:

| Track | Affected through | Vendor fix |
|---|---:|---:|
| Official Release | 10.1.85 | 10.1.89+ |
| Release Candidate | 10.2.93 | 10.2.97+ |
| UniFi Express (UX) Network Application | 9.0.114 | 9.0.118+, delivered by UniFi Express firmware 4.0.13+ |

CVE-2026-22559 is listed separately for UniFi Network Server 10.1.85 and earlier, fixed in 10.1.89 or later. Do not assume that a Network Server version and an Express-hosted Network Application share the same product identity or update mechanism. The app reads applicationVersion from /v1/info in local live mode, but the exact product/channel must be known before matching these tracks automatically.

Source: [Security Advisory Bulletin 062](https://community.ui.com/releases/Security-Advisory-Bulletin-062-062/c29719c0-405e-4d4a-8f26-e343e99f931b).

### Bulletin 058 — Protect Application

CVE-2026-21633 (CVSS 8.8 High) and CVE-2026-21634 (CVSS 6.5 Medium) affect UniFi Protect Application 6.1.79 and earlier; the stated fix is 6.2.72 or later. The current Network API collection does not establish the Protect Application version, so this needs a separate supported source.

Source: [Security Advisory Bulletin 058](https://community.ui.com/releases/Security-Advisory-Bulletin-058-058/6922ff20-8cd7-4724-8d8c-676458a2d0f9).

### Bulletin 057 — UCRM plugin

CVE-2025-59467 affects the UCRM Argentina AFIP invoices Plugin 1.2.0 and earlier; the stated fix is 1.3.0 or later, and the bulletin says the plugin is disabled by default. This is a UISP/UCRM plugin, not the UniFi Network controller/device scope. Reviewed against the official bulletin on 2026-12-13 and classified as reviewed out of scope. The discovery report now lists it separately from unresolved CVE references rather than repeatedly treating it as a new unknown.

Source: [Security Advisory Bulletin 057](https://community.ui.com/releases/Security-Advisory-Bulletin-057-057/6d3f2a51-22b8-47a1-9296-1e9dcd64e073).
## Required verification before curating findings

1. Open each bulletin and record its explicit affected components, model families, affected-through versions, fixed versions, and revision.
2. Separate console OS, Network Application, Protect/Access/Talk applications, and device firmware into distinct version domains.
3. Confirm which component/version fields can be observed from live Network API data and supported backup schemas.
4. Mark out-of-scope product lines with dated evidence and rationale, not merely because no current rule matches them.
5. Keep any mixed/ambiguous bulletin as a candidate until each CVE's applicability is mapped independently.
6. Preserve raw bulletin/release URLs and hashes so later revisions can be compared with this review.

## Model-token fixture verification — 2026-12-12

The real sanitized Network Integration API sample (samples/fixture-local-api.json; provenance documented in samples/README.md) preserves the controller-reported model string UCG Fiber and firmware 5.0.16. Advisory data uses the canonical model key UCG-FIBER, so the prior exact string lookup silently missed the device even though 5.0.16 is at Bulletin 064's affected-through boundary. The matcher now supports this one verified alias explicitly and preserves the observed separator in finding evidence. A regression test analyzes the full fixture and confirms the critical finding. On 2026-12-13, a read-only Network Integration API request over a connection matching the saved SPKI pin reported the console label UDM Pro; advisory data uses UDM-PRO. A focused synthetic regression test now covers that explicit alias. Live inventory and firmware values are intentionally excluded from the repository.

The same live read surfaced AP and switch labels, which remain outside the current UniFi OS gateway/console advisory matcher by design. It did not include a standalone UXG model, so this does not validate standalone UXG aliases. The UXG Lite example in the synthetic fixture-home.json is not hardware-derived evidence; do not treat it as confirmation of literal controller model tokens. Keep UXG alias validation open until an appropriate sanitized hardware/API capture is available.

## Next milestone

Confirm the configured model tokens for the newly curated Bulletin 066/067 OS records using a sanitized live fixture; confirm the OS model aliases and version fields observable in live, backup, and cloud modes; and track whether a future official Protect API revision adds a documented AI Key inventory/version field; evaluate other supported vendor sources meanwhile. Bulletin 057 is now classified as reviewed out of scope. The Bulletin 066 Network Application boundary is correlated with the official 10.4.57 release note; its matcher remains live-mode-only because that is where the app currently observes applicationVersion. Assess the six Bulletin 070 AI Key CVEs (2.2.6 and earlier; fixed from 2.2.8) as supported-source candidates. The user's Docker simulation is not physical-device evidence; do not infer actual device exposure or add a finding until a supported source establishes product/version applicability. The current Network Integration API collector does not cover Protect devices. Obtain a sanitized hardware/API fixture to confirm literal UXG model aliases and version-source behavior; do not use the synthetic UXG Lite example as evidence. Then expand persistence and product-specific release-note adapters so future feed changes can be correlated with dated source snapshots and current app coverage.

This inventory combines a live-feed link scan with partial body-level verification. It is a triage aid, not a complete CVE applicability determination.


## Network Application matcher addition — 2026-12-11

A separate global matcher now reads only the controller's `applicationVersion` from `/v1/info`; it never compares that value against UniFi OS or device-firmware data. The curated records cover body-verified Network Application items in Bulletins 067, 066, and 062:

- Bulletin 067: CVE-2026-77535 and CVE-2026-77541, affected through 10.4.57 and fixed at 10.5.67; severity is Critical (CVSS 9.1 in the bulletin).
- Bulletin 066: CVE-2026-54405, -54406, -55114, -55118, and -56842 are High severity on the 10.x Network Application track, affected through 10.3.58 and fixed from 10.4.57. A 10.0.0 minimum prevents cross-branch comparison with bundled Express 9.x. This result is available only when live /v1/info.applicationVersion is observed.
- Bulletin 062: CVE-2026-22557 (Critical, CVSS 10.0) and CVE-2026-22558 (High, CVSS 7.7), with separate Official 10.1.x, Release Candidate 10.2.x, and Express 9.0.x boundaries. The Express track requires an observed `EXPRESS` model in the Network device inventory.
- Versions between each vendor stated affected-through and fixed-from release remain `unknown`; versions at/after the fixed release produce no finding. The matcher emits nothing if `/v1/info` is unavailable, so backup/cloud mode is not misreported as a clean application-version check.
- CVE-2026-22559 (UniFi Network Server) is still excluded because the app does not establish that product/version identity. Bulletin 066 Network Application CVEs have a separate High-severity 10.x record (10.3.58 affected through; 10.4.57 fixed from), corroborated by the official Network 10.4.57 release note. The matcher runs only when the live API supplies /v1/info.applicationVersion; backup/cloud mode makes no clean-status claim.

This is an initial set of manually curated records, not yet the runtime source-discovery/correlation pipeline. Source: the linked Ubiquiti bulletins and release notes above.


### Bulletin 069 — gateway OS CVEs curated locally (2026-12-11)

The official bulletin lists six CVEs, each CVSS 7.5 High, with the same four family-specific affected/fixed boundaries:

| Vendor product family | Matcher model keys | Affected through | Fixed from |
|---|---|---:|---:|
| Dream Machines, Enterprise Firewalls, Dream Routers, Cloud Gateways, Dream Wall | UDM family, EFG/EF-Core, UDR family, UCG family, UDW | 5.1.26 | 5.1.31 |
| Express (original) | EXPRESS | 4.0.20 | 4.0.21 |
| Express 7 | EXPRESS 7 | 5.1.19 | 5.1.31 |
| Standalone UniFi Gateways (UXG release stream) | UXG-LITE/PRO/MAX/FIBER/ENTERPRISE | 5.0.16 | 5.1.26 |

The six CVEs are CVE-2026-77544, -77555, -77556, -77558, -95861, and -95862. A single grouped record is justified because the bulletin gives every CVE the same product groups, version limits, and CVSS severity. The new record preserves separate model-family boundaries and source links; the finding evidence now carries the exact affected-through and fixed-from values per device.

**Alias limitation:** the bulletin and official release notes establish UXG as a distinct product stream, but the repo has no sanitized live API fixture proving every literal device.model token listed above. The UXG aliases therefore need fixture confirmation before coverage can be called complete; an unmatched token would currently miss the rule. UniFi OS Server is still outside the device matcher.

Sources: [Bulletin 069](https://community.ui.com/releases/Security-Advisory-Bulletin-069-069/07e367a7-edec-4d85-a058-f97e5ce9ac9c), [UniFi Gateways 5.1.26](https://community.ui.com/releases/UniFi-Gateways-5-1-26/d0483619-94ae-4f3c-b338-18afbfc906ed), [Cloud Gateways 5.1.31](https://community.ui.com/releases/UniFi-OS-Cloud-Gateways-5-1-31/c922a942-a986-4151-9c39-45fa687be497).


### Express version-domain check for Bulletin 067

The bulletin's two UniFi Network Application CVEs (CVE-2026-77535 and CVE-2026-77541) state an affected ceiling of Network 10.4.57 and a fix at 10.5.67. Original Express is a special case: its 4.0.17 OS release bundles Network 9.0.118 and explicitly says it fixes Bulletin 067, while earlier Express releases can report the same Network application version. Therefore applicationVersion alone cannot determine whether the Express security fix is installed. The matcher does not compare Express 9.0.x numerically to the general 10.x ceiling; it uses Express firmware 4.0.17+ as the confirmed fixed signal and labels older/missing firmware unknown because the bulletin does not give a separate Express affected-firmware ceiling for these two CVEs.

Sources: [Bulletin 067](https://community.ui.com/releases/Security-Advisory-Bulletin-067/fc4a3488-7c43-4628-8bab-f715e96dbfc9), [UniFi OS Express 4.0.17](https://community.ui.com/releases/UniFi-OS-Express-4-0-17/89813804-9deb-4cd9-a5dc-f36f6c7514b4).


### Bulletin 065 — UniFi OS CVEs curated locally (2026-12-11)

Three records now reflect the vendor's CVE-specific groups and severities:

- CVE-2026-47368 is High (8.6); CVE-2026-47369 and CVE-2026-47370 are Critical (9.9). These three share the broad product set, with separate affected-through limits for the standard 5.1.x family (5.1.12), UDM-Beast (5.1.11), UNAS (5.1.10), and original Express (4.0.14). First fixed releases are 5.1.15, 5.1.16 for UNAS, and 4.0.15 for Express.
- CVE-2026-48610 is High (8.1) and applies to a narrower gateway subset: UDM, UDM-Pro, UDM-SE, UDM-Pro-Max, EFG, UDW, UDR, UDR7, UDR-5G, Express 7, and UCG-Ultra/Max/Industrial/Fiber. The vendor-listed affected ceiling is 5.1.12 and the fix is 5.1.15. It is not copied onto UDM-Beast, Express, storage, recorder, or Cloud Key models.
- UniFi OS Server is listed in Bulletin 065 but remains out of this device matcher because the audit does not yet establish its server version through the device inventory.

The three advisory records keep model-specific CVE membership explicit and preserve the fixed-version boundary. Source: [Bulletin 065](https://community.ui.com/releases/Security-Advisory-Bulletin-065-065/aa46a22b-fc43-4eae-9382-6fc8feda967a); corroborating product list: [Canadian Centre for Cyber Security advisory AV26-589](https://www.cyber.gc.ca/en/alerts-advisories/ubiquiti-security-advisory-av26-589).


## Protect Integration API schema verification — 2026-12-13

The official [Protect v7.4.114 OpenAPI specification](https://developer.ui.com/protect/v7.4.114/openapi.json) was downloaded from Ubiquiti's developer site and inspected. Its REST path list includes /v1/meta/info and /v1/nvrs, but no AI processor or AI port inventory path. The documented aiProcessor and aiPort model types appear in WebSocket subscription/update schemas. The aiProcessor schema contains id, modelKey, state, name, type, guid, and mac; it contains no firmware/software version. /v1/meta/info returns only the Protect application version. Therefore this documented API surface cannot connect the AI Key to its firmware version for CVE-2026-110454 through CVE-2026-110459 (or the earlier Bulletin 067 AI Key finding).

The user clarifies that their AI Key is a Docker simulation, not physical hardware; it cannot validate physical device identity or installed firmware. This conclusion is also limited to the published Protect Integration API specification version reviewed. It does not claim that no other supported Ubiquiti product API or UI exposes the version. Do not infer a device firmware version from Protect's application version, or rely on undocumented endpoints. Revisit when Ubiquiti publishes a documented device/version field or another supported source is verified. Until then, keep AI Key applicability unresolved in automated audits.
