"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.ClaudeProvider = void 0;
exports.createClaudeProvider = createClaudeProvider;
const vscode = __importStar(require("vscode"));
const http_1 = require("../http");
const defaults_1 = require("./defaults");
const validator_1 = require("../validator");
const CLAUDE_API_URL = 'https://api.anthropic.com/v1/messages';
const CLAUDE_API_KEY_SECRET = 'trident.claude.apiKey';
function getClaudeModelFromSettings() {
    const configured = vscode.workspace.getConfiguration('trident').get('claude.model');
    const model = (configured || '').trim();
    return model || defaults_1.DEFAULT_MODELS.claude;
}
function buildPrompt(context) {
    const cvssScore = context.cvss?.score ?? null;
    const cvssVector = context.cvss?.vectorString ?? null;
    const cweIds = context.cwe?.ids ?? [];
    const advisorySummary = context.githubAdvisory?.summary ?? 'none';
    const fixName = context.fixAvailable?.name ?? 'unknown';
    const fixVersion = context.fixAvailable?.version ?? 'unknown';
    const fixText = `${context.fixAvailable?.type ?? 'none'} (${fixName}@${fixVersion})`;
    const usedInFiles = context.usedInFiles?.length ? context.usedInFiles.join(', ') : 'none';
    const dependencyDepth = context.dependencyDepth ?? 'unknown';
    const directDependency = context.isDirectDependency === true ? 'yes' : context.isDirectDependency === false ? 'no' : 'unknown';
    const exploitSignal = context.publicExploitSignal?.hasPublicPoC
        ? `detected (${context.publicExploitSignal.evidence.join('; ')})`
        : 'not detected';
    const securityBoundary = context.securityBoundary
        ? `${context.securityBoundary.kind}${context.securityBoundary.evidence ? ` (${context.securityBoundary.evidence})` : ''}`
        : 'unknown';
    const codeSnippetText = context.codeSnippet?.before
        ? `Code snippet:\n${context.codeSnippet.before}`
        : '';
    return [
        'You are a security advisor analyzing a Node.js dependency vulnerability.',
        '',
        `Package: ${context.packageName}@${context.version}`,
        `Severity: ${context.npmSeverity}`,
        `CVSS Score: ${cvssScore ?? 'unknown'} (${cvssVector ?? 'no vector'})`,
        `CWE: ${cweIds.length ? cweIds.join(', ') : 'unknown'}`,
        `Advisory: ${advisorySummary}`,
        `Fix available: ${fixText}`,
        `Used in files: ${usedInFiles}`,
        `Dependency depth: ${dependencyDepth}`,
        `Direct dependency: ${directDependency}`,
        `Public exploit / PoC signal: ${exploitSignal}`,
        `Security boundary: ${securityBoundary}`,
        codeSnippetText ? codeSnippetText : '',
        '',
        'Respond with a JSON object only - no markdown, no surrounding text:',
        '{',
        '  "priority": "high" | "medium" | "low",',
        '  "explanation": "2-3 plain-language sentences about this specific vulnerability",',
        '  "impactOnProject": "1-2 sentence paragraph describing how this vulnerability concretely affects the project, considering all vulnerabilities in the package, their combined risk, and how the code uses it",',
        '  "severityRationale": "1-2 sentence paragraph explaining why this package is rated at the given priority level, referencing exploitability, exposure, and fix availability",',
        '  "recommendedActions": ["step 1", "step 2", "..."],',
        '  "codeFix": { "filePath": "...", "before": "...", "after": "...", "description": "...", "warnings": [] }',
        '}',
        'codeFix is optional. Include it only if codeSnippet was provided and you can produce a concrete fix.',
    ]
        .filter((line) => line !== '')
        .join('\n');
}
function stripCodeFences(text) {
    const t = text.trim();
    if (!t.startsWith('```'))
        return t;
    const lines = t.split(/\r?\n/);
    if (lines.length <= 2)
        return t;
    if (!lines[0].startsWith('```'))
        return t;
    const last = lines[lines.length - 1].trim();
    const bodyLines = last === '```' ? lines.slice(1, -1) : lines.slice(1);
    return bodyLines.join('\n').trim();
}
function extractJsonObject(text) {
    const t = stripCodeFences(text);
    const first = t.indexOf('{');
    const last = t.lastIndexOf('}');
    if (first === -1 || last === -1 || last <= first) {
        return t.trim();
    }
    return t.slice(first, last + 1).trim();
}
function extractAnthropicText(body) {
    if (!body || typeof body !== 'object')
        return '';
    const content = body.content;
    if (typeof content === 'string')
        return content;
    if (!Array.isArray(content))
        return '';
    const parts = [];
    for (const block of content) {
        if (block && typeof block === 'object') {
            const b = block;
            if (b.type === 'text' && typeof b.text === 'string') {
                parts.push(b.text);
            }
        }
    }
    return parts.join('');
}
function extractProbeText(body) {
    const text = extractAnthropicText(body);
    if (text.trim())
        return text;
    if (!body || typeof body !== 'object')
        return '';
    const obj = body;
    if (typeof obj.output_text === 'string')
        return obj.output_text;
    if (typeof obj.text === 'string')
        return obj.text;
    return '';
}
class ClaudeProvider {
    secrets;
    type = 'claude';
    constructor(secrets) {
        this.secrets = secrets;
    }
    async validateConfig() {
        const key = await this.secrets.get(CLAUDE_API_KEY_SECRET);
        if (!key || !key.trim()) {
            throw new Error('Claude API key not configured');
        }
    }
    async probeConnection() {
        const apiKey = await this.secrets.get(CLAUDE_API_KEY_SECRET);
        if (!apiKey || !apiKey.trim()) {
            throw new Error('Claude API key not configured');
        }
        const model = getClaudeModelFromSettings();
        const res = await (0, http_1.httpPostJson)({
            url: CLAUDE_API_URL,
            headers: {
                'x-api-key': apiKey,
                'anthropic-version': '2023-06-01',
                'content-type': 'application/json',
            },
            body: {
                model,
                max_tokens: 32,
                temperature: 0,
                messages: [
                    { role: 'user', content: 'Reply with exactly the word OK.' },
                ],
            },
        });
        if (!res.ok) {
            throw new Error(res.bodyText);
        }
        const bodyJson = JSON.parse(res.bodyText);
        const text = extractProbeText(bodyJson);
        if (!text || !/ok/i.test(text)) {
            throw new Error('Claude probe did not return an expected response');
        }
    }
    async analyze(context, signal) {
        if (signal.aborted)
            throw new Error('Aborted');
        const apiKey = await this.secrets.get(CLAUDE_API_KEY_SECRET);
        if (!apiKey || !apiKey.trim()) {
            throw new Error('Claude API key not configured');
        }
        const model = getClaudeModelFromSettings();
        const prompt = buildPrompt(context);
        const res = await (0, http_1.httpPostJson)({
            url: CLAUDE_API_URL,
            headers: {
                'x-api-key': apiKey,
                'anthropic-version': '2023-06-01',
                'content-type': 'application/json',
            },
            body: {
                model,
                max_tokens: 1600,
                temperature: 0.2,
                messages: [{ role: 'user', content: prompt }],
            },
            signal,
        });
        if (!res.ok) {
            throw new Error(res.bodyText);
        }
        let bodyJson;
        try {
            bodyJson = JSON.parse(res.bodyText);
        }
        catch {
            throw new Error(res.bodyText);
        }
        const assistantText = extractAnthropicText(bodyJson);
        const jsonText = extractJsonObject(assistantText || res.bodyText);
        let parsed;
        try {
            parsed = JSON.parse(jsonText);
        }
        catch {
            // Last resort: try parsing the entire body (some proxies return the model JSON directly).
            parsed = JSON.parse(res.bodyText);
        }
        const validator = (0, validator_1.createModelInsightValidator)();
        return validator.validate(parsed);
    }
    getCacheKey() {
        return getClaudeModelFromSettings();
    }
}
exports.ClaudeProvider = ClaudeProvider;
function createClaudeProvider(extensionContext) {
    return new ClaudeProvider(extensionContext.secrets);
}
//# sourceMappingURL=claude.js.map