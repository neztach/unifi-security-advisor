# Context for Claude Code

This is a UniFi Security Advisor desktop application. Read this file as current repo guidance; older phase-1 design notes describe the project's Python prototype and may no longer match the shipped application. Check the source before relying on a design note.

## Current application

- **UI and audit engine:** TypeScript, SvelteKit, Vitest (`src/`, `src/audit/`).
- **Desktop shell and privileged operations:** Rust + Tauri (`src-tauri/`): API transport, certificate pinning, OS keychain, SQLite, native file dialogs, and offline backup parsing.
- **Python:** retained prototype/legacy audit and parsing modules (`src/*.py`); do not assume they are the active desktop path.
- **Project status and next work:** `PROJECT_PLAN.md`.
- **User-facing behavior and architecture:** `README.md`, `CONTRIBUTING.md`, and the relevant numbered docs.

The app audits a UniFi deployment through the official Network Integration API or a user-selected offline backup. It generates evidence-backed findings and questions about intent that cannot be inferred from configuration.

## Constraints

1. **Read-only with respect to UniFi.** Do not add configuration writes, exploit checks, or active probing without a separately approved design.
2. **Keep secrets in Rust.** API keys are entered/saved through the intended flow, loaded from the OS keychain by Rust, and never exposed to page JavaScript, logs, URLs, or generated reports. Local API keys go to the selected local controller; Site Manager credentials go only to Ubiquiti's official API endpoint.
3. **Backup parsing stays offline.** Parse only the file selected through the native dialog. Do not send backup content or inventory to a remote service.
4. **Sanitize reports.** PSKs, shared secrets, and other secrets must not appear raw in logs, findings, or exported reports.
5. **Respect the Tauri trust boundary.** The page must not gain arbitrary filesystem, SQL, shell, network, or secret-reading permissions. Privileged work belongs in narrow Rust commands with validation.
6. **Preserve evidence and uncertainty.** CVE matches must use the vendor's product/model scope and version bounds. A first-fixed release is patched. If source ranges leave a gap, report it as unknown rather than guessing from version order. Grouped bulletins may have different CVE sets per model.
7. **Advisory freshness is an open project track.** The current scheduled check covers CISA KEV only. It is not a complete Ubiquiti advisory/release-note monitor. Any future public-source fetch should be bounded, allowlisted, documented, and correlated locally without uploading device inventory.
8. **Keep comments useful.** Add comments where they preserve the reason for an unusual decision, security boundary, compatibility workaround, or deliberate tradeoff. Avoid comments that merely restate the code.

## Development checks

Run from the repository root:

- `npm ci --ignore-scripts` to install JS dependencies without lifecycle scripts.
- `npm run typecheck`
- `npm test`
- `npm audit`
- `cargo test --lib --manifest-path src-tauri/Cargo.toml` (requires the Rust MSVC toolchain and Visual C++ Build Tools on Windows; Linux CI installs Tauri system packages before testing).

For a source change, run the smallest relevant checks and report anything not run. Do not hide failing checks behind a successful partial run. Do not commit, push, publish, or contact the upstream maintainer unless the user asks.

## Advisory data practices

- Prefer Ubiquiti's Security Advisory Bulletin for affected models, affected versions, fixed releases, and revisions.
- Use product release notes to find fixes that refer back to bulletins; use CISA KEV for exploitation status/urgency and NVD as corroborating structured data.
- Preserve source links and model-specific CVE scope in the evidence. Do not equate “CVE appears in the same bulletin” with “every product in the bulletin is affected by every CVE.”
- Treat downloaded source pages as untrusted data. Never execute their contents or automatically change a device.

## Historical material

The Python-first design, dataclass finding schema, phase-1 scope, and early API/backup tradeoffs in older docs are useful history. When they conflict with this file or active source, follow the current code and explicitly update the stale documentation that caused the mismatch.