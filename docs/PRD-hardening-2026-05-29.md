# PRD: Trident Hardening + Reliability Pass

Date: 2026-05-29
Owner: TBD
Status: Draft

## Summary

Stabilize and harden the Trident VS Code extension's vulnerability scanning and Goose AI insight pipeline by fixing reliability regressions, closing webview injection risks, aligning tests with implementation, and clarifying/implementing the multi-provider architecture direction.

This PRD is based on a repo review and targets concrete issues found in the current codebase.

## Goals

1. Make "enriched context" (used files + code snippet + environment) reliable across machines.
2. Eliminate AI-to-webview injection paths and tighten CSP to match intended threat model.
3. Stop leaking large/sensitive context via process argv; make Goose invocation robust to size limits.
4. Make `npm test` reflect reality (no expectation drift between `tests/` and `src/`/`out/`).
5. Align workspace-write behavior with "opt-in" claims and user consent.
6. Reduce drift risk by consolidating duplicated Goose execution paths and splitting the `src/extension.ts` monolith.

## Non-Goals

- New visualization features or a UI redesign beyond what is required for escaping/CSP and error states.
- Phase B "richer VulnContext migration" beyond what is needed to make current enrichment stable.
- Adding providers beyond making the existing provider architecture real and testable (unless separately requested).

## Current Observations (From Review)

### Reliability

- `src/goose/fileAnalysis.ts` uses `promisify(fs.exists)`, which is not a valid promisification target and can reject or misbehave, causing false "file missing" results and breaking enrichment.
- `src/goose/fileAnalysis.ts` shells out to `rg` and assumes it is on PATH; many users will not have `rg` available.
- Goose cache TTL/config sequencing is inconsistent: cache is constructed with a 1-day TTL, then persistent cache is loaded before config is applied, which can drop entries earlier than expected.

### Security

- Webview HTML is built via string concatenation in `src/extension.ts`. Certain fields are escaped, but model-provided accessibility strings (e.g. `accessibility.ariaLabel`) are concatenated into HTML attributes without escaping, which is an AI-to-DOM injection path.
- CSP currently allows `script-src` from `https:` in addition to `nonce-*`, increasing the blast radius if injection occurs.
- Goose execution passes the full JSON vulnerability context via CLI args (`--params vuln_context=...`), which can leak sensitive content via process listings and can fail on command length limits. There is a temp-file helper (`createSecureTempFile`) that is not used in this path.

### Tests/Tooling

- `tests/secure-goose-exec.test.cjs` expects Goose invocation to use `--params-file`, but the current implementation does not. This creates a high-likelihood `npm test` failure once `out/` is rebuilt from source.

### Architecture/Maintainability

- `src/extension.ts` is ~3200 LOC and mixes activation, audit execution, Goose orchestration, caching, and a large inline webview app.
- `src/models/providers/*` and `src/models/types.ts` are empty stubs, while `docs/PRD-multi-provider-ai.md` describes a provider interface/factory that is not implemented.
- There are multiple Goose execution implementations (`src/goose/runGoose.ts` and the extension path), increasing drift risk.

## In Scope (Requirements)

### R1: Fix enrichment file existence checks

- Replace `promisify(fs.exists)` usage with an API that has correct async behavior (e.g. `fs.promises.access` / `fs.promises.stat`) or a small wrapper.
- Ensure enrichment paths fail closed (return empty) without throwing, and are observable via logs/telemetry hooks if present.

### R2: Remove hard dependency on `rg` on PATH

Implement one of:

- Use VS Code-bundled ripgrep if available via the extension host environment (preferred if feasible), or
- Provide a pure Node fallback that scans a bounded set of files (with hard caps) without hanging the extension host.

### R3: Tighten cache config sequencing

- Ensure cache TTL and max entries are configured before loading persistent entries, so load behavior matches configured retention.

### S1: Escape all untrusted strings before injecting into webview HTML

- Treat all AI output as untrusted.
- Escape any strings used in HTML text or attributes, including accessibility metadata fields.
- Verify no direct concatenation of unescaped AI strings into `innerHTML` or attribute values remains.

### S2: CSP tightening

- Remove `https:` from `script-src` unless there is an explicit and unavoidable requirement.
- Ensure any required scripts are local webview URIs and covered by nonce CSP.
- Verify the webview still functions with the tightened CSP.

### S3: Goose invocation must not put JSON context on argv

- Use `--params-file` (or Goose equivalent) + secure temp file lifecycle.
- Ensure temp files have restrictive permissions and are cleaned up best-effort.
- Ensure large contexts do not break due to command length limits.

### T1: Tests reflect implementation

- Update tests to assert the real hardening behavior (or update implementation to satisfy current test expectations).
- Ensure `npm test` passes from a clean build.

### A1: Provider architecture decision and cleanup

Choose one and complete it:

- Implement the minimal provider interface and factory described in `docs/PRD-multi-provider-ai.md` (Goose provider first), or
- Remove/disable empty stubs and docs references if provider work is not intended in the near term.

### M1: Reduce drift by consolidating Goose execution paths

- Establish a single supported Goose execution implementation and route all usage through it.
- Remove dead code paths or make them clearly legacy with tests ensuring they remain unused.

### M2: Split `src/extension.ts` into modules

At minimum:

- `audit/` runner module
- `webview/` content and message handling module
- `goose/` orchestration module (consent, config, caching, execution)
- `util/` common helpers (escaping, parsing, guards)

## User Experience Requirements

- If enrichment cannot run, the scan and visualization must still work, and the UI must degrade cleanly (no hangs, clear status).
- Shared cache should not write into the workspace unless it is truly opt-in and clearly communicated.

## Security/Privacy Requirements

- No raw vulnerability context (snippets/paths) in process argv.
- Webview treats AI output as untrusted: escaping + CSP must prevent script execution from injected content.
- Avoid logging secrets (API keys, tokens, long code snippets) to output channels or disk logs.

## Acceptance Criteria

1. Enrichment works on a machine without `rg` installed on PATH, or cleanly falls back with bounded performance.
2. Webview functions with a tightened CSP that does not allow arbitrary remote scripts.
3. Goose execution does not include `vuln_context=` JSON on argv; temp-file/params-file approach is used.
4. `npm test` passes after a clean build, and tests assert the intended security posture.
5. Shared cache behavior matches config wording: either default is truly opt-in, or wording and consent flow are updated to match behavior.
6. Provider architecture is either implemented minimally (and tested) or stubs/docs are removed to avoid confusion.
7. Duplicated Goose execution code paths are consolidated or explicitly deprecated, with tests preventing regression.

## Milestones

1. Reliability fixes (file existence checks; `rg` strategy; cache config sequencing)
2. Webview hardening (escaping audit; CSP tightening; regression coverage)
3. Goose invocation hardening (`--params-file` + temp file; argv hygiene; tests)
4. Provider layer decision + implementation cleanup
5. `src/extension.ts` modularization + regression tests

## Risks

- Tightening CSP may break existing remote-loaded assets unless those are migrated to local/bundled URIs.
- Changing Goose invocation method may require updates based on the exact Goose CLI semantics/version.
- Refactors to split `extension.ts` risk regressions without adequate smoke tests.

## Open Questions

1. Should `.trident/` shared cache default be `false` (true opt-in), or should docs/config description change and user consent be explicit?
2. Is remote script loading ever allowed, or must all scripts be local webview URIs?
3. Is multi-provider AI (Claude/OpenAI/Copilot) a near-term goal, or should the repo remove stubs until ready?

