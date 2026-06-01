# Trident Multi-Provider AI Integration — PRD

## Overview

Add Claude, OpenAI, and GitHub Copilot as AI providers alongside the existing
Goose CLI integration. All four providers share a common interface and output
type. A factory layer routes requests, enforces concurrency limits, and fires
a universal deprecation toast when any provider's model is no longer available.

The work is split into phases to avoid breaking existing functionality:

- **Phase A** — Add providers. VulnContext shape unchanged. All providers output
  the new `ModelInsight` type. The Goose provider wraps the existing execution
  path and adapts its output.
- **Phase B** — Migrate VulnContext to richer field set. Happens after Phase A
  is stable.
- **Phase C** — Modernize the AI UI so prompts and status text are provider-
  agnostic, then remove the old Goose-only flow once the new provider path is
  stable.

No provider is selected by default. The user must explicitly configure one
before analysis runs.

---

## Non-Goals

- XSS fixes in the webview (`innerHTML` at extension.ts:2450, advisory fields
  at 2523-2559) — teammate's domain, not in scope.
- Phase B VulnContext migration (tracked at end of this doc).
- Adding providers beyond the four listed here.

---

## Type Definitions — Source of Truth

All agents must use exactly these types. Do not invent new field names.

### `src/models/providers/types.ts` — shared types for all providers

```typescript
import * as vscode from 'vscode';
import { VulnContext, CodeFix } from '../../goose/types';

export type ProviderType = 'claude' | 'openai' | 'copilot' | 'goose';

export interface ModelInsight {
  priority: 'high' | 'medium' | 'low';
  explanation: string;
  recommendedActions: string[];
  codeFix?: CodeFix;
}

export interface AIProvider {
  readonly type: ProviderType;
  /** Throws if provider is not usable (missing key, CLI not found, etc.) */
  validateConfig(): Promise<void>;
  /** Main analysis call. Must respect the AbortSignal. */
  analyze(context: VulnContext, signal: AbortSignal): Promise<ModelInsight>;
}

export interface ProviderError {
  kind: 'model_deprecated' | 'auth' | 'network' | 'unknown';
  /** VS Code setting key to open on "Update Model Setting" click. Omit for Copilot. */
  settingKey?: string;
  original: unknown;
}
```

### `src/models/providers/defaults.ts` — all model IDs live here

```typescript
export const DEFAULT_MODELS = {
  claude: 'claude-opus-4-8',
  openai: 'gpt-4o',
} as const;
```

**Do not hardcode model IDs anywhere else.** All providers read model from VS
Code settings at runtime and fall back to this file's constants only when the
setting is blank.

### `VulnContext` — existing shape (Phase A, do not change)

Defined in `src/goose/types.ts`. Phase A providers reference these fields in
prompts:

| Field | Type |
|---|---|
| `context.packageName` | `string` |
| `context.version` | `string` |
| `context.npmSeverity` | `"low" \| "moderate" \| "high" \| "critical"` |
| `context.cvss?.score` | `number \| null` |
| `context.cvss?.vectorString` | `string \| null` |
| `context.cwe?.ids` | `string[]` |
| `context.cwe?.names` | `string[]` |
| `context.githubAdvisory` | `{ id?, summary?, url? }` |
| `context.paths` | `string[][]` |
| `context.usedInFiles` | `string[]` |
| `context.fixAvailable` | `{ type, name?, version?, isSemVerMajor?, resolvesCount? }` |
| `context.codeSnippet` | `CodeSnippet \| undefined` |

---

## Task Dependency Graph

```
[A0] types.ts + defaults.ts  <-- BLOCKS EVERYTHING
      |
      +-- [A1] claude.ts      ]
      +-- [A2] openai.ts      ]  parallel after A0
      +-- [A3] copilot.ts     ]
      +-- [A4] goose.ts       ]
      |
      +-- [A5] factory.ts + error classifier  <-- after A1-A4
      +-- [A6] ModelInsight validator         <-- after A0
      +-- [A7] Provider config UI             <-- after A0
      |
[A8] extension.ts integration  <-- after A5, A6, A7
[A9] package.json settings          <-- parallel with A0+
[A10] phase C UI modernization + Goose decommission <-- LAST STEP, after A8/A9 are stable
```

A0 must merge before any other task begins. A1–A4, A6, A7, A9 can all be done
in parallel once A0 is in. A8 is last.

---

## Phase A Task Specifications

---

## Phase A Implementation Status (This Repo)

- [x] A0 — Foundation
- [x] A1 — Claude Provider
- [x] A2 — OpenAI Provider
- [x] A3 — GitHub Copilot Provider
- [x] A4 — Goose Provider
- [x] A5 — Factory and Error Classifier
- [x] A6 — ModelInsight Validator
- [x] A7 — Provider Configuration UI
- [x] A8 — extension.ts Integration
- [x] A9 — package.json Settings

### Prerequisite Bug Fixes

- [x] Bug 1 — Cache wiped on every scan (extension.ts:452)
- [x] Bug 2 — Escape detection always fails (extension.ts:697)
- [x] Bug 3 — Broken import in models/types.ts (implemented per A0 in this repo)

Notes:
- The optional "Startup / Onboarding Note" (one-time info message on activation) is not implemented; current behavior prompts on first attempted AI analysis.

---

### A0 — Foundation

**Files to create / fix:**

1. `src/models/providers/types.ts` — write from the type definitions section above.
2. `src/models/providers/defaults.ts` — write from the type definitions section above.
3. `src/models/types.ts` — ensure it compiles and references the correct VulnContext import path:
   - Correct: `import { VulnContext } from "../goose/types"`
   - Also ensure `ModelInsight` includes `codeFix?: CodeFix` (do not invent new fields).

**Acceptance:** TypeScript compiles with no errors after these three files are
correct and consistent.

---

## Compatibility Requirements (Fetch + VS Code LM API)

This PRD intentionally targets desktop/remote extension hosts (Node.js-based). Some APIs differ in web extension hosts.

1. **Network calls (`fetch`)**
   - Providers A1/A2 use `fetch` (no SDK). Implementation must be robust if `globalThis.fetch` is unavailable in a given extension-host Node runtime.
   - Requirement: implement a small internal HTTP helper that uses `globalThis.fetch` when available, and falls back to a minimal `https` request implementation otherwise. Do not add heavy dependencies.
   - Acceptance: Claude/OpenAI providers work in the minimum supported VS Code runtime for this extension (per `engines.vscode`) without requiring users to install Node separately.

2. **Copilot provider (`vscode.lm`)**
   - `vscode.lm.selectChatModels` availability depends on VS Code version and Copilot installation/sign-in state.
   - Requirement: the Copilot provider must feature-detect `vscode.lm` (and `selectChatModels`) and throw a clear error if not available, even if `engines.vscode` permits installation.
   - Acceptance: On a VS Code instance without Copilot (or without the LM API available), selecting Copilot fails fast with the specified message (A3), and other providers continue to work.

---

### A1 — Claude Provider

**File:** `src/models/providers/claude.ts`

**How it works:**
- Reads model from `vscode.workspace.getConfiguration('trident').get<string>('claude.model')`, falls back to `DEFAULT_MODELS.claude`.
- Reads API key from `context.secrets.get('trident.claude.apiKey')`.
- Makes a POST to `https://api.anthropic.com/v1/messages` using `fetch` (no SDK — avoid adding a heavy dependency).
- Sets headers: `x-api-key`, `anthropic-version: 2023-06-01`, `content-type: application/json`.
- Passes `signal` to `fetch`.
- Asks the model for a JSON object matching `ModelInsight`. Use `json_object` or structured output if the API supports it; otherwise parse from text.
- Throws a plain `Error` with the HTTP response body on non-2xx. The factory classifies it.

**Prompt template** (build from VulnContext fields listed above):

```
You are a security advisor analyzing a Node.js dependency vulnerability.

Package: {packageName}@{version}
Severity: {npmSeverity}
CVSS Score: {cvss.score ?? "unknown"} ({cvss.vectorString ?? "no vector"})
CWE: {cwe?.ids.join(", ") ?? "unknown"}
Advisory: {githubAdvisory?.summary ?? "none"}
Fix available: {fixAvailable.type} ({fixAvailable.name}@{fixAvailable.version})
Used in files: {usedInFiles.join(", ")}
{codeSnippet ? "Code snippet:\n" + codeSnippet.before : ""}

Respond with a JSON object only — no markdown, no surrounding text:
{
  "priority": "high" | "medium" | "low",
  "explanation": "2-3 plain-language sentences about this specific vulnerability",
  "recommendedActions": ["step 1", "step 2", ...],
  "codeFix": { "filePath": "...", "before": "...", "after": "...", "description": "...", "warnings": [] }
}
codeFix is optional. Include it only if codeSnippet was provided and you can produce a concrete fix.
```

**validateConfig():** Confirm API key exists in SecretStorage. If not, throw
`Error('Claude API key not configured')`.

---

### A2 — OpenAI Provider

**File:** `src/models/providers/openai.ts`

**How it works:**
- Reads model from `vscode.workspace.getConfiguration('trident').get<string>('openai.model')`, falls back to `DEFAULT_MODELS.openai`.
- Reads API key from `context.secrets.get('trident.openai.apiKey')`.
- POSTs to `https://api.openai.com/v1/chat/completions` using `fetch`.
- Sets `Authorization: Bearer {key}`, `Content-Type: application/json`.
- Uses `response_format: { type: "json_object" }` in the request body for reliable JSON output.
- Passes `signal` to `fetch`.
- Uses the same prompt template as Claude with minor wording adjustments as needed.
- Throws plain `Error` with HTTP body on non-2xx.

**validateConfig():** Same pattern as Claude — check SecretStorage for key.

---

### A3 — GitHub Copilot Provider

**File:** `src/models/providers/copilot.ts`

**How it works:**
- Uses `vscode.lm.selectChatModels({ vendor: 'copilot' })`.
- Takes `models[0]`. No model ID setting — VS Code/GitHub controls which model is served.
- Converts `AbortSignal` to VS Code `CancellationToken`:

```typescript
function abortSignalToCancellationToken(signal: AbortSignal): vscode.CancellationToken {
  const source = new vscode.CancellationTokenSource();
  if (signal.aborted) source.cancel();
  signal.addEventListener('abort', () => source.cancel(), { once: true });
  return source.token;
}
```

- Calls `model.sendRequest(messages, {}, cancellationToken)`.
- Accumulates the streamed text fragments: `for await (const chunk of response.text) { ... }`.
- Parses the accumulated string as JSON → `ModelInsight`.
- If `selectChatModels` returns an empty array, throws `Error('GitHub Copilot not available. Install the GitHub Copilot extension and sign in.')`.

**No API key. No model setting. No API key step in the config UI.**

**validateConfig():**
```typescript
const models = await vscode.lm.selectChatModels({ vendor: 'copilot' });
if (models.length === 0) {
  throw new Error('GitHub Copilot not available. Install the GitHub Copilot extension and sign in.');
}
```

---

### A4 — Goose Provider

**File:** `src/models/providers/goose.ts`

**How it works:**
- Imports `secureGooseExecution` from `../../goose/security` (this is where Goose
  execution lives — do not route through legacy helpers like `src/goose/runGoose.ts`).
- Imports `JsonSchemaValidator` from `../../goose/validator` to validate the response.
- Calls `secureGooseExecution` with the real signature:
  `secureGooseExecution(vulnContext, workingDir, recipePath, signal, timeoutMs, envOverrides)`.
- Parses Goose stdout to JSON using a tolerant strategy:
  1. Strip ANSI codes.
  2. Prefer last non-empty line if it looks like a JSON object.
  3. Otherwise, scan for the last top-level `{ ... }` span and `JSON.parse` that slice.
- Validates output in an "ages gracefully" way:
  - If parsed object contains an `analysis` object, validate `obj.analysis` as `GooseVulnInsight`.
  - Else, validate the parsed object itself as `GooseVulnInsight`.
  This supports both "flat" Goose output and the existing enterprise-wrapped recipe format.
- Adapts `GooseVulnInsight` → `ModelInsight` using this mapping:

```typescript
function adaptGooseInsight(insight: GooseVulnInsight): ModelInsight {
  const priority =
    insight.priorityScore >= 4 ? 'high' :
    insight.priorityScore >= 2 ? 'medium' : 'low';
  return {
    priority,
    explanation: insight.humanExplanation,
    recommendedActions: insight.recommendedActions,
    codeFix: insight.codeFix,
  };
}
```

- The `signal` parameter is plumbed to Goose's execution timeout/abort if
  possible; otherwise ignored gracefully.

**validateConfig():**
- Check that `trident.goose.enabled` is `true`.
- Check that `trident.goose.recipePath` points to an accessible file.
- Check Goose CLI is available on PATH (`goose --version`).

**API key:** Goose itself may require provider credentials (e.g. OpenRouter) via environment variables.
The GooseProvider must not introduce a new key flow; it should reuse existing Trident Goose settings/secrets:
- Read `trident.goose.provider` and `trident.goose.model` and set `GOOSE_PROVIDER` / `GOOSE_MODEL` env overrides.
- If `trident.goose.provider` requires an API key and Trident already stores it (e.g. `trident.openrouter.apiKey`),
  the provider may read it from SecretStorage and set the corresponding env var for Goose execution.

---

### A5 — Factory and Error Classifier

**File:** `src/models/providers/factory.ts`

**Exports:**

```typescript
export function createProvider(
  type: ProviderType,
  extensionContext: vscode.ExtensionContext
): AIProvider;

export function classifyProviderError(
  error: unknown,
  type: ProviderType
): ProviderError;

export async function analyzeWithProvider(
  provider: AIProvider,
  context: VulnContext,
  signal: AbortSignal
): Promise<ModelInsight>;
```

**`createProvider`** — returns the correct provider instance based on `type`.

**`classifyProviderError`** — inspects the error message/body for known patterns:

| Pattern to match (case-insensitive) | `kind` | `settingKey` |
|---|---|---|
| `model_not_found`, `does not exist`, `no longer supported`, `deprecated` | `model_deprecated` | `trident.{type}.model` |
| `invalid_api_key`, `unauthorized`, `authentication`, `401` | `auth` | — |
| `ECONNREFUSED`, `ENOTFOUND`, `timeout`, `network` | `network` | — |
| anything else | `unknown` | — |

**`analyzeWithProvider`** — wraps `provider.analyze()` with:
1. `ConcurrencyLimiter` from `src/goose/concurrency.ts` (import and reuse, do not create a new semaphore).
2. Error classification and deprecation toast:

```typescript
} catch (error) {
  const classified = classifyProviderError(error, provider.type);
  if (classified.kind === 'model_deprecated') {
    const providerLabel = { claude: 'Claude', openai: 'OpenAI', copilot: 'Copilot', goose: 'Goose' }[provider.type];
    vscode.window.showWarningMessage(
      `The configured ${providerLabel} model is no longer available.`,
      'Update Model Setting'
    ).then(choice => {
      if (choice === 'Update Model Setting' && classified.settingKey) {
        vscode.commands.executeCommand('workbench.action.openSettings', classified.settingKey);
      }
    });
  }
  throw error;
}
```

This toast fires for **all four providers** without each provider needing to
handle it. Future providers added to `ProviderType` get it automatically.

---

### A6 — ModelInsight Validator

**File:** `src/models/validator.ts` (new file alongside `src/goose/validator.ts`)

Write a `ModelInsightValidator` class with a `validate(data: unknown): ModelInsight`
method. Do **not** modify `JsonSchemaValidator` in `src/goose/validator.ts`.

**Validation rules:**

| Field | Type | Constraints |
|---|---|---|
| `priority` | string | Must be exactly `"high"`, `"medium"`, or `"low"` |
| `explanation` | string | Length 1–2000 |
| `recommendedActions` | string[] | 1–15 items, each 1–300 chars |
| `codeFix` | object or undefined | Optional; validate with `CodeFix` rules below |

**`CodeFix` validation (same rules as in `JsonSchemaValidator`):**
- `filePath`: string, 1–260 chars, no `..`, no leading `/`
- `before` / `after`: string, 0–5000 chars
- `description`: string, 1–500 chars
- `warnings`: string[], 0–10 items, each ≤200 chars

Also implement `filterSuspiciousContent(insight: ModelInsight): ModelInsight`
that strips `<script>`, `javascript:`, command substitution patterns from all
string fields — copy the filter logic from `JsonSchemaValidator.filterText()`.

Export `createModelInsightValidator(): ModelInsightValidator`.

---

### A7 — Provider Configuration UI

**File:** `src/models/configureProvider.ts`

Registered as `vscode.commands.registerCommand('trident.configureAIProvider', ...)`.
Also called from `trident.openApiKeySettings` if the new system is active.

**Flow:**

**Step 1 — Select provider**

```
Quick Pick:
  Claude
  OpenAI
  GitHub Copilot
  Goose CLI
              Requires Goose CLI installed on PATH
```

- Text only. No emoji (can be added later after team alignment).
- No second-column description for Claude/OpenAI/Copilot.
- Goose shows a `detail` line: `"Requires Goose CLI installed on PATH"`.
- No provider is pre-selected. User must pick.

**Step 2 — Select model** *(skip for Copilot and Goose)*

For Claude, show:
```
  claude-opus-4-8
  claude-sonnet-4-6
  claude-haiku-4-5
  Enter custom model ID...
```

For OpenAI, show:
```
  gpt-4o
  gpt-4o-mini
  o1
  Enter custom model ID...
```

If "Enter custom model ID..." is chosen, open a `vscode.window.showInputBox`
for free text. Save result to `trident.{provider}.model` in workspace settings.

**Step 3 — API key** *(skip for Copilot; Goose goes through `validateConfig`)*

For Claude and OpenAI:
- `vscode.window.showInputBox({ password: true, prompt: 'Enter your {provider} API key', ... })`
- Save to `context.secrets.store('trident.{provider}.apiKey', key)`.

For Copilot:
- Call `provider.validateConfig()`. On failure, show error message. On success,
  show information message: `"GitHub Copilot is available and ready."`.

For Goose:
- Call `provider.validateConfig()`. Show success or error accordingly.

**Accessible from:**
- The `trident.configureAIProvider` command in the Command Palette.
- The Trident Explorer sidebar action button.

---

### A8 — extension.ts Integration

**What to change in `src/extension.ts`:**

1. **Remove lines 452–453** (`gooseCache.clearAll()` and the `savePersistentGooseCache()` call that follows). `pruneCacheByAuditResults()` at line 489 already handles targeted eviction. Removing `clearAll()` stops valid cached insights from being wiped on every scan.

2. **Register the new command** near the other command registrations:
   ```typescript
   context.subscriptions.push(
     vscode.commands.registerCommand('trident.configureAIProvider', () => configureProvider(context))
   );
   ```
   Import `configureProvider` from `./models/configureProvider`.

3. **Route analysis through the factory** instead of calling the Goose path directly. Before running analysis on a vulnerability, check which provider is active (`vscode.workspace.getConfiguration('trident').get<string>('ai.provider')`). If none is set, show:
   ```typescript
   vscode.window.showInformationMessage(
     'No AI provider configured. Configure one to enable AI insights.',
     'Configure'
   ).then(choice => {
     if (choice === 'Configure') {
       vscode.commands.executeCommand('trident.configureAIProvider');
     }
   });
   ```
   Otherwise, call `analyzeWithProvider(provider, context, abortController.signal)` from the factory.

4. **Fix line 697** — change `ch === '\\\\'` to `ch === '\\'`. The current code uses a two-character string literal; a single character can never match it, breaking escape tracking entirely in `findLastJsonObjectSpan`.

5. Do **not** remove or refactor any other Goose code. The GooseProvider in A4 wraps the existing functions — the original call sites in extension.ts are replaced only where the new provider routing hooks in.

---

### A9 — package.json Settings

Add these settings to the `"contributes"."configuration"."properties"` object:

```json
"trident.ai.provider": {
  "type": "string",
  "enum": ["claude", "openai", "copilot", "goose"],
  "description": "Active AI provider for vulnerability analysis. Must be configured before analysis runs.",
  "scope": "window"
},
"trident.claude.model": {
  "type": "string",
  "default": "claude-opus-4-8",
  "description": "Claude model ID. Update here when your configured model is deprecated.",
  "scope": "window"
},
"trident.openai.model": {
  "type": "string",
  "default": "gpt-4o",
  "description": "OpenAI model ID. Update here when your configured model is deprecated.",
  "scope": "window"
}
```

Add this command:

```json
{
  "command": "trident.configureAIProvider",
  "title": "Trident: Configure AI Provider"
}
```

No `engines.vscode` bump needed — already at `^1.109.0`, well above the 1.90
minimum required for `vscode.lm`.

---

### Phase C — AI UI Modernization and Legacy Goose Decommission

This is the final phase and should happen only after Claude, OpenAI, and
Copilot are stable in the new provider flow.

**Goal:** keep the useful AI prompts and status UX, but make them provider-
agnostic and remove the old Goose-specific user-facing path.

**Phase C work:**

1. Replace Goose-specific prompts and labels in the webview with generic AI
   prompts that reflect the currently selected provider.
2. Keep setup/error/status prompts, but render provider-specific copy for
   Claude, OpenAI, and Copilot.
3. Retain the provider factory and `ModelInsight` UI path as the single source
   of truth for AI responses.
4. Remove or gate the old Goose-only onboarding, install, feedback, cancel,
   and status flows once the generic AI UI covers those cases.
5. Leave dormant Goose implementation files in place until the team is ready
   to delete them completely.
6. Keep temporary internal handler names only if needed for compatibility, but
   do not expose Goose-branded setup or install copy in the user-facing UI.

**Acceptance:** the UI still provides AI prompts and analysis feedback, but the
copy is provider-aware and the old Goose-only user flow is gone. User-facing
copy must say AI, Claude, OpenAI, or Copilot, not Goose. Only Claude, OpenAI,
and Copilot remain available to users.

---

## Prerequisite Bug Fixes

Do these before Phase A begins. They are small and unblock clean integration.

### Bug 1 — Cache wiped on every scan (extension.ts:452)

**Location:** `src/extension.ts`, lines 452–453  
**Fix:** Delete both lines. The `clearAll()` call destroys all valid cached AI
insights at the start of every scan. `pruneCacheByAuditResults()` at line 489
already performs correct targeted eviction.

### Bug 2 — Escape detection always fails (extension.ts:697)

**Location:** `src/extension.ts`, line 697  
**Current code:** `if (ch === '\\\\')` — `'\\\\'` is the two-character string
`\\`, a single-character `ch` can never equal it.  
**Fix:** `if (ch === '\\')`  
**Impact:** Escape tracking in `findLastJsonObjectSpan` is completely broken.
`JSON.parse` catches most cases, but multi-line Goose output can be given the
wrong span.

### Bug 3 — Broken import in models/types.ts

**Location:** `src/models/types.ts`  
**Fix:** See A0 above. This file will be replaced by A0.

---

## Phase B — VulnContext Migration (future)

Phase B is out of scope for this PRD but is tracked here for continuity.

**Goal:** Add richer fields to `VulnContext` so AI providers can produce more
targeted analysis.

**Planned new fields**:
- `isDirectDependency?: boolean` - derived from the dependency path set and used to distinguish direct from transitive packages.
- `dependencyDepth?: number | null` - shortest dependency chain depth, or `null` when no path is available.
- `publicExploitSignal?: { hasPublicPoC: boolean; evidence: string[] }` - heuristic signal based on advisory text/URLs that mentions a public proof of concept or exploit.
- `securityBoundary?: { kind: "dev-only" | "prod-exposed" | "unknown"; evidence?: string }` - heuristic context describing whether the dependency is still behind a dev-only or production boundary.

**Steps:**
1. Update `src/goose/buildVulnContext.ts` to populate new fields.
2. Update `src/goose/types.ts` with the new `VulnContext` shape.
3. Update all four provider prompts to reference new fields.
4. Update `JsonSchemaValidator` if Goose's expected output changes.
5. Migration is additive — all new fields should be optional to avoid breaking existing data.

**Acceptance:**
- The builder populates the new fields when enough data exists.
- Missing signals remain optional and do not break existing scans.
- Claude, OpenAI, and Copilot prompts include the new fields in a consistent order.
- Cache behavior remains correct when Phase B fields change.
- Tests cover the builder, provider cache key separation, and backward-compatible fallback behavior.

---

## File Inventory

| File | Status | Task |
|---|---|---|
| `src/models/providers/types.ts` | Done | A0 |
| `src/models/providers/defaults.ts` | Done | A0 |
| `src/models/types.ts` | Done | A0 |
| `src/models/providers/claude.ts` | Done | A1 |
| `src/models/providers/openai.ts` | Done | A2 |
| `src/models/providers/copilot.ts` | Done | A3 |
| `src/models/providers/goose.ts` | Done | A4 |
| `src/models/providers/factory.ts` | Done | A5 |
| `src/models/validator.ts` | Done | A6 |
| `src/models/configureProvider.ts` | Done | A7 |
| `src/extension.ts` | Done | A8, Bug 1 & 2 |
| `package.json` | Done | A9 |

**Do not modify:**
- `src/goose/security.ts` — Goose provider wraps it, does not change it
- `src/goose/validator.ts` — Goose provider uses it as-is
- `src/goose/concurrency.ts` — factory imports it as-is
- `src/goose/cache.ts` — unchanged
- `src/goose/types.ts` — VulnContext stays as-is in Phase A
- `src/goose/buildVulnContext.ts` — Phase B

---

## Startup / Onboarding Note

On first activation (or when `trident.ai.provider` is not set), show a
one-time information message:

> "Trident requires an AI provider to generate vulnerability insights. Configure one to get started."

With a "Configure" button that opens `trident.configureAIProvider`. This
ensures users are never silently stuck with no analysis.

The model deprecation toast (fired by the factory on `model_deprecated` errors)
should include a note in the message: `"Update the model setting and try again."`
This is the same experience for all four providers — no provider-specific toast
logic needed.
