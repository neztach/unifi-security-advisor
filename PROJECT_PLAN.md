# UniFi Security Advisor Project

## Purpose

Make the audit accurate, explainable, maintainable, and current as Ubiquiti publishes security advisories and firmware releases. A core product goal is for the app to seek out new CVEs, correlate them to the UniFi products/models and version tracks it can observe, and apply validated advisory intelligence to subsequent audits at runtime. This means updating the app's local CVE intelligence, never changing UniFi device firmware or configuration. Treat the full repository as the project: audit logic, desktop security, backup parsing, source discovery, tests, documentation, and contributor workflow.

## Work tracks

1. **Correctness and evidence.** Fix verified findings, model/version boundary mistakes, and misleading report language. Keep source URLs and reasoning next to non-obvious decisions.
2. **Advisory discovery and application.** Detect new Ubiquiti bulletins and security-related release notes, correlate them with CVE records and observable products/models/version tracks, then apply high-confidence, source-backed updates to the app's local advisory data so future audits use them. Keep ambiguous matches as review candidates and show evidence/freshness.
3. **Application and parser security.** Review the Tauri/Rust boundary, local credential handling, network transport, database, and untrusted backup parsing.
4. **Code quality.** Reduce duplicated work and stale instructions; improve comments where they explain why a choice exists, not just what it does.
5. **Contribution readiness.** Keep changes on a review branch, preserve provenance, run the documented checks, and prepare focused changes suitable for upstream review.
6. **Settings quality (after stability/reliability).** Once the application is stable and its failure/recovery behavior is understood, audit user-facing settings for incorrect behavior, misleading defaults, needless or duplicate controls, contradictions, stale options, and avoidable interaction complexity. Verify each concern against code and real use cases; simplify only when capability, saved-setting compatibility, and user intent remain intact.

## Confirmed first-cycle findings

- The original Express row incorrectly grouped all three KEV CVEs and marked fixed UniFi OS 4.0.14 vulnerable. It now applies CVE-2026-34909 only, with 4.0.13 affected and 4.0.14 fixed; model matching preserves ambiguous cross-branch versions as unknown.
- The scheduled “no drift” result only means every Ubiquiti CVE currently in the CISA KEV catalog is covered by the advisory table. It misses vendor bulletins outside KEV. Bulletins 065 and 069 now have curated UniFi OS records; Bulletin 066/067 now have curated OS and Network Application records for the observed product/version domains. Bulletin 066's Network Application check is limited to live mode where `/v1/info.applicationVersion` is available; other software-only products remain outside the matcher. Bulletin 067/070 Protect AI Key CVEs remain an observability gap; the user's AI Key is a Docker simulation, not physical hardware, and cannot validate physical-device identity or installed firmware. The real sanitized local-API fixture exposed and now tests a UCG Fiber display-name alias. A pinned read-only live API check also exposed and now tests the UDM Pro display-name alias; AP/switch labels are outside the current OS advisory matcher, and standalone UXG model-token matching still needs hardware-fixture confirmation.
- The original local TLS first-use flow sent the API key before recording a certificate pin. It now performs a keyless certificate probe, presents the SHA-256 fingerprint in a native trust prompt, stores the pin only after confirmation, and refuses local key requests without a pin. Users should compare the shown fingerprint against the controller when possible; explicit trust alone cannot authenticate a first-use certificate against an active interceptor.
- Backup parsing had unbounded input/decompression reads, unchecked TAR offsets, and signed BSON lengths converted before bounds checks. The parser now caps input and expanded data, enforces an aggregate BSON budget, checks offsets and document bounds, and has malformed-input/size-limit regression coverage.
- Windows Credential Manager enumeration could pass a null pointer to `from_raw_parts` for an empty result set. The zero-result and inconsistent-pointer cases are now handled before creating a Rust slice.

## Advisory discovery design

The current weekly drift check watches only Ubiquiti entries in CISA's KEV feed. That feed is useful for exploited vulnerabilities, but a clean result does not mean the vendor has published no newer security fixes. Bulletin 067 (August 2026) includes UniFi OS and Network Application findings, and Bulletin 069 (September 2026) covers gateway firmware. Network Application CVEs and physical UniFi OS groups from Bulletins 066/067 and gateway findings from Bulletin 069 now have curated records; model-token confirmation, out-of-scope components, and wider source coverage remain open. UniFi OS Server product/version identity is still outside the device matcher. This is a discovery gap, not evidence that all findings are exploitable or apply to every model.

The planned pipeline should combine:

- **Ubiquiti Security Advisory Bulletins** as the primary authority for affected products, versions, fixes, revisions, and references.
- **Ubiquiti product release notes** to discover fixes that refer back to a bulletin and to identify when a particular model family received the fix.
- **CISA KEV** to mark known exploitation and urgency, not as the complete advisory inventory.
- **NVD/CVE records** to corroborate identifiers and structured affected-product/version data; use these as supporting evidence where vendor wording is more specific.

Each discovered item becomes a normalized candidate containing the CVE IDs, bulletin/revision, product family, exact affected range, first fixed release per family, source timestamps, links, and confidence. Keep CVE applicability at the model/product level; a grouped bulletin must not imply that every CVE affects every listed model. Prefer explicit model aliases and source-backed mappings over fuzzy name matching. If a release note says only “fixed security issues in Bulletin N,” link it to that bulletin instead of guessing its CVE scope.

### Runtime and privacy rules

- Fetch public advisory metadata through the Rust backend; keep the webview's external-network policy intact. Correlate it locally with device inventory. Do not upload device models, firmware versions, site names, API keys, or backup contents.
- Restrict outbound requests to documented source hosts and bound response sizes/timeouts. Treat remote pages as untrusted data; never execute scripts or change device configuration/firmware. In this project, “apply” means update the app's local advisory intelligence and audit results.
- Show source, revision/date, last successful refresh, and whether a match is confirmed, unknown, or only a candidate.
- Cache the last successful dataset for offline use. A failed refresh must not erase known data or be reported as “no advisories.”
- Apply newly discovered, high-confidence facts to the local dataset consumed by the audit engine so the next run can find them without waiting for an app release. Keep a human review path for ambiguous product names, revisions, version branches, and conflicting sources; never silently promote a guess to a confirmed vulnerability.

## Staged delivery

1. **Baseline and verified fixes:** inventory languages and runtime boundaries; establish clean checks; correct confirmed model/CVE/version errors.
2. **Stability and reliability gate:** verify failure handling, offline behavior, data integrity, recovery paths, and reproducible build/check steps before broad usability changes.
3. **Settings quality audit:** inspect every user-facing setting's default, label, implementation, dependencies, interactions, supported-version scope, and actual usefulness. Correct erroneous or misleading behavior; remove/combine controls only when evidence shows they are unnecessary and capability and saved-setting compatibility are preserved. Document complexity that remains for a real use case.
4. **Coverage inventory:** compare current data with all relevant Ubiquiti bulletins and releases; document product/model aliases and what the Network API exposes.
5. **Source adapters:** build bounded, testable fetchers and parsers; preserve raw source links and publication/revision metadata; detect edits to existing advisories as well as new IDs.
6. **Correlation and confidence:** join vendor products, model aliases, CVEs, affected ranges, and fixed releases; surface unresolved candidates without raising confirmed findings.
7. **In-app refresh, correlation, and application:** add an opt-in or clearly disclosed public-metadata refresh; correlate data locally; automatically apply only validated high-confidence CVE records to the advisory dataset used by subsequent audits; show candidate/confirmed/unknown status, freshness, and provenance; preserve cache, stale/offline, and rollback behavior.
8. **Hardening and upstream review:** complete the parser/security audit, document limitations, run the maintainer checks, and submit focused changes for review.

## Definition of done

- A fixed release is never labeled vulnerable solely because it equals an exclusive first-fixed version.
- Findings show only CVEs applicable to the matched model and version.
- New bulletins and revisions are discoverable even when they are not in CISA KEV, and high-confidence CVE intelligence can update the app's local matching data at runtime so subsequent audits use it without requiring a full application release. Ambiguous scope stays a candidate for review.
- Users can see why a match was made, which source supports it, and how current the data is.
- Offline behavior remains explicit and does not turn a failed network request into a clean security result.
- Changes have focused regression coverage and comments explain unusual decisions and constraints.
- After the stability/reliability gate, every user-facing setting has been checked against its implementation and use case; erroneous or unnecessary complexity is corrected, or its retained value is documented.
## Current implementation status — 2026-12-12

The first source-discovery proof of concept is implemented on the local review branch:

- A bounded parser reads Ubiquiti’s official Security category RSS feed, extracts bulletin numbers, CVE identifiers, revision/version labels, vendor/feed dates, official related release-note URLs, and a SHA-256 hash of each bulletin description.
- The fetcher is pinned to the documented Ubiquiti feed URL, rejects redirects, enforces a 10-second timeout and 1 MiB body limit, validates XML, rejects DTD/entity declarations, and supports ETag-based conditional requests.
- `npm run discover-unifi-advisories -- <output-path>` writes a Markdown candidate report. It does not mutate curated advisory data or declare affected devices.
- A live run inspected the feed’s current 20 entries. Its uncovered-CVE list is intentionally broad: most references may be for products outside this app’s present audit scope and still need classification. Bulletin 073 was parsed with seven CVEs and a linked UniFi Access Application fix release; Bulletin 064 retained the previously verified model/CVE boundaries.

A 2026-12-13 live feed run confirmed the latest 20-entry window includes Bulletins 070-073. Bulletin 070 names six Protect AI Key CVEs (2.2.6 and earlier; fixed from 2.2.8); the Network collector cannot observe that product version. The official Protect v7.4.114 OpenAPI spec was inspected on 2026-12-13: aiProcessor/aiPort appear in documented WebSocket update streams, but there is no documented REST inventory operation for them, and the aiProcessor schema has no firmware or software-version field. GET /v1/meta/info exposes only Protect applicationVersion, a separate version domain. The documented Protect Integration API therefore cannot establish AI Key firmware for these CVEs today. The user clarifies their AI Key is a Docker simulation, not physical hardware; it cannot validate physical-device identity or installed firmware. Keep these CVEs unresolved until a supported source exposes the device version, and recheck the official schema before adding a Protect collector. Bulletin 057 CVE-2025-59467 is now dated as reviewed out of scope, and the feed report distinguishes it from unresolved candidates instead of repeatedly flagging it as new.

This remains a developer-run discovery tool, not the intended runtime feature. The product goal is for the app to seek, correlate, and apply validated CVE intelligence to later audits at runtime. The RSS feed is a rolling 20-entry window. Optional --state-file mode persists local metadata and hashes (not raw feed bodies or network inventory), reuses ETag/Last-Modified validators when available, and compares new, revised, unchanged, and aged-out entries across runs. It retains archived entries up to 1,000 bulletins and 12 revision snapshots per bulletin, with a 2 MiB state-file cap; older archived entries may be pruned at the bound. It cannot recover revisions before the first baseline or intermediate revisions never observed between checks. A two-run live exercise captured a baseline of 20 entries; the second response was still a full body with a different ETag, and all 20 entries were unchanged, so a real HTTP 304 was not demonstrated. Linked release-note URLs are harvested but their contents are not fetched or interpreted. The CLI compares CVE identifiers with the current table, but does not yet resolve product aliases, affected model/version ranges, fixed releases, app scope, or confidence. Bounded release-note fetching and product/version correlation remain next steps before findings can be automated.

The live report is saved at `C:\down\unifi-security-source-sweep.md` on the Alienware. Treat publication dates and all uncovered references as leads; inspect the vendor text and product scope before changing curated records.

## Added product requirements

### Professional PDF export

- Include a polished, print-ready PDF export for audit findings and suggestions. Treat this as a first-class deliverable alongside the in-app view and existing data exports.
- Include an executive summary, prioritized findings and recommendations, affected model/version and confidence where known, concise rationale, source links and advisory-data freshness, plus report date and page numbering.
- Make uncertainty, unknown applicability, and out-of-scope review explicit. Do not make the PDF look more certain than the evidence.
- Keep layout readable on screen and on paper, with consistent typography, spacing, tables, headers/footers, and an appropriate cover/summary page for longer reports.
- Keep generated reports local by default. Review sensitive fields and any redaction controls before export.
- Validate long reports, page breaks, link usability, text selection/search, and deterministic output as part of report testing.

### Late-stage portable-app feasibility decision

Near project completion, evaluate whether a Windows portable distribution (for example, an unpacked folder or single executable that runs without a conventional installer) is feasible and supportable. This is an evaluation gate, not a commitment to ship one.

Assess Tauri packaging constraints, WebView2/runtime assumptions, native dependencies, keychain and data-storage behavior, update/signature model, Windows SmartScreen/code-signing implications, upgrades and rollback, and how a portable build avoids leaking credentials or user data when moved or deleted. Compare support cost and security trade-offs with the installed app. Record a recommendation and evidence before deciding whether to build a portable release.

### Phase 1 progress — preliminary scope inventory

A first link-based pass over the live 20-entry feed is recorded in `docs/10-advisory-source-scope-inventory.md`. It separates likely gateway/console OS leads (notably Bulletins 065–069) from mixed component bulletins and product lines the current matcher cannot assess. This inventory remains a triage map, while later dated sections record deeper verification and curated updates. Remaining work includes validating model tokens for the new 066/067 OS rules, evaluating AI Key version observability, closing out Bulletin 057 as outside scope, and confirming which software-version fields the live API and backup formats expose. Bulletin 066 Network Application scope is now curated and its 10.4.57 fixed boundary is correlated with the official release note. The report counts CVE identifiers, not applicable vulnerabilities.

### Phase 1 progress — source-body verification

- The real sanitized local-API fixture reports the Cloud Gateway Fiber as UCG Fiber, while the advisory table uses UCG-FIBER. Exact matching missed the affected 5.0.16 device. The matcher now uses this explicit verified alias, preserves the observed separator in evidence, and has a full-fixture regression test. A pinned read-only live API check also observed UDM Pro, while advisory records use UDM-PRO; a focused synthetic regression test covers that alias without retaining live inventory details. AP/switch labels remain outside the current UniFi OS gateway/console matcher. The synthetic UXG Lite fixture does not establish actual standalone UXG tokens, so that alias gap remains open.
- Body review confirmed Bulletin 069's six CVEs and four distinct gateway version tracks, Bulletin 065's separate CVE/model groups, Bulletin 066's physical UniFi OS groups, and Network Application scope in Bulletins 062, 066, and 067. Curated records now cover Bulletin 065/066/067 OS groups, Bulletin 069 gateway OS findings, and Bulletin 062/066/067 Network Application findings. Remaining review includes model-token validation for the new OS rules, other software-only components, and whether Protect AI Key version collection belongs in the supported scope.
- Bulletin 068 is an EdgeMAX EdgeSwitch issue (1.12.1 and earlier; fix 1.12.2+), not a UniFi gateway CVE. The initial parser omitted its official UISP release link; the exact `uisp.community.ui.com` host is now allowlisted and covered by a regression fixture. The live report now contains that link.
- An initial raw-HTML scan falsely counted CVE-2021-22957 from an empty hyperlink URL in Bulletin 066. The parser now scans visible text only; the live entry yields 25 IDs for 25 numbered summaries.
- The app already reads UniFi Network Application `applicationVersion` from `/v1/info` in local live mode; backup/cloud collection does not provide it in the current path. Keep this version domain separate from UniFi OS and device firmware.
- Targeted discovery tests and typecheck pass after the host allowlist change. The full TypeScript suite passed in the prior milestone; rerun it after the next data/model changes.


### Phase 1 implementation — Network Application version domain

A separate global matcher now consumes `/v1/info.applicationVersion` and applies body-verified Bulletin 062, 066, and 067 Network Application records, including Bulletin 066's five High-severity CVEs through 10.3.58 and fixed from 10.4.57. The matcher keeps Official, Release Candidate, and Express ranges independent; Express-specific 9.0.x CVEs require the observed `EXPRESS` model. Published affected/fixed gaps remain unknown. No finding is emitted when the version field is unavailable. Network Server CVE-2026-22559 remains pending because its product/version identity is not observable here. Bulletin 066's five Network Application CVEs now have a separate 10.x track (10.3.58 affected-through; 10.4.57 fixed-from) that emits only when `/v1/info.applicationVersion` is available.


### Phase 1 implementation — Bulletin 069 gateway OS coverage

Added a grouped record for the bulletin's six CVEs, retaining separate fixed versions for the 5.1.x gateway/console family, original Express, Express 7, and standalone UXG family. The CISA KEV check found no uncovered Ubiquiti KEV CVEs; this remains independent of the broader vendor-bulletin coverage. Literal UXG device.model aliases still need fixture confirmation, and UniFi OS Server is excluded pending a reliable observed version field. The known-advisory finding now includes per-device affected-through/fixed-from values in evidence. Typecheck and diff whitespace checks pass; tests were not run in this step.


### Phase 1 implementation — Bulletin 066 physical UniFi OS coverage

Added eight OS CVEs from Bulletin 066 for the physical model families the current matcher can observe: 54400–54404 and 55110/55112/55116. Records preserve each CVE's severity class and product scope, including the narrower model subsets for 55112 and 55116. The broad group keeps the vendor's separate affected-through boundaries (5.1.15 main family, 5.1.16 UNAS, 5.1.18 EF-Core) and shared 5.1.19 fix. UniFi OS Server remains excluded because its identity/version is not established by the device inventory. Reused boundary maps reduce copy/paste drift while keeping the narrower lists explicit. Typecheck and diff whitespace checks pass; tests were not run in this step.

### Phase 1 implementation — Bulletin 067 physical UniFi OS coverage

Added two records covering five physical UniFi OS CVEs. CVE-2026-77534/-77536/-77545 apply to the listed main model family through 5.1.26 (fixed at 5.1.31) and UNAS through 5.1.26 (fixed at 5.1.32). CVE-2026-77549/-77550 share those ranges and also apply to original Express through 4.0.16, fixed at 4.0.17. All five are Critical; their published CVSS scores differ, so the data preserves CVE membership while the current schema records severity class only. UniFi OS Server remains excluded, and Protect AI Key CVE-2026-77557 is documented as a scope gap because its version is not collected. Typecheck and diff whitespace checks pass; tests were not run in this step.

### Phase 1 source-correlation correction — Express app version versus OS fix

Bulletin 067's Express 4.0.17 release bundles the same Network 9.0.118 version and explicitly marks Bulletin 067 fixed. A direct numeric comparison of 9.0.118 against the general 10.4.57 ceiling could therefore mislabel a patched Express. The matcher now uses the Express firmware release as a fixed signal; older/missing firmware stays unknown because the bulletin does not state a separate Express affected ceiling for the two Network Application CVEs.
