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
exports.CopilotProvider = void 0;
exports.abortSignalToCancellationToken = abortSignalToCancellationToken;
const vscode = __importStar(require("vscode"));
const validator_1 = require("../validator");
const COPILOT_NOT_AVAILABLE_ERROR = 'GitHub Copilot not available. Install the GitHub Copilot extension and sign in.';
function abortSignalToCancellationToken(signal) {
    const source = new vscode.CancellationTokenSource();
    if (signal.aborted)
        source.cancel();
    signal.addEventListener('abort', () => source.cancel(), { once: true });
    return source.token;
}
function assertCopilotLmApiAvailable() {
    const maybeLm = vscode.lm;
    if (!maybeLm || typeof maybeLm.selectChatModels !== 'function') {
        throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
    }
}
function getPreferredFamily() {
    return (vscode.workspace.getConfiguration('trident').get('copilot.modelFamily')?.trim() ||
        'gpt-4o-mini');
}
async function selectPreferredModel() {
    const family = getPreferredFamily();
    // Try the user-configured or default family first
    const preferred = await vscode.lm.selectChatModels({ vendor: 'copilot', family });
    if (preferred?.length)
        return preferred[0];
    // Fall back to any available Copilot model
    const fallback = await vscode.lm.selectChatModels({ vendor: 'copilot' });
    return fallback?.length ? fallback[0] : null;
}
function buildPrompt(context) {
    const cweIds = context.cwe?.ids?.length ? context.cwe.ids.join(', ') : 'unknown';
    const advisorySummary = context.githubAdvisory?.summary ?? 'none';
    const fixName = context.fixAvailable.name && context.fixAvailable.version
        ? `${context.fixAvailable.name}@${context.fixAvailable.version}`
        : context.fixAvailable.name ?? 'unknown';
    const fixLine = `${context.fixAvailable.type} (${fixName})`;
    const usedIn = context.usedInFiles.length ? context.usedInFiles.join(', ') : 'none';
    const dependencyDepth = context.dependencyDepth ?? 'unknown';
    const directDependency = context.isDirectDependency === true ? 'yes' : context.isDirectDependency === false ? 'no' : 'unknown';
    const exploitSignal = context.publicExploitSignal?.hasPublicPoC
        ? `detected (${context.publicExploitSignal.evidence.join('; ')})`
        : 'not detected';
    const securityBoundary = context.securityBoundary
        ? `${context.securityBoundary.kind}${context.securityBoundary.evidence ? ` (${context.securityBoundary.evidence})` : ''}`
        : 'unknown';
    const cvssScore = context.cvss.score;
    const cvssVector = context.cvss.vectorString;
    const lines = [
        'You are a security advisor analyzing a Node.js dependency vulnerability.',
        '',
        `Package: ${context.packageName}@${context.version}`,
        `Severity: ${context.npmSeverity}`,
        `CVSS Score: ${cvssScore ?? 'unknown'} (${cvssVector ?? 'no vector'})`,
        `CWE: ${cweIds}`,
        `Advisory: ${advisorySummary}`,
        `Fix available: ${fixLine}`,
        `Used in files: ${usedIn}`,
        `Dependency depth: ${dependencyDepth}`,
        `Direct dependency: ${directDependency}`,
        `Public exploit / PoC signal: ${exploitSignal}`,
        `Security boundary: ${securityBoundary}`,
    ];
    if (context.codeSnippet) {
        lines.push('', 'Code snippet:', context.codeSnippet.before);
    }
    lines.push('', 'Respond with a JSON object only — no markdown, no surrounding text:', '{', '  "priority": "high" | "medium" | "low",', '  "explanation": "2-3 plain-language sentences about this specific vulnerability",', '  "impactOnProject": "1-2 sentence paragraph describing how this vulnerability concretely affects the project, considering all vulnerabilities in the package, their combined risk, and how the code uses it",', '  "severityRationale": "1-2 sentence paragraph explaining why this package is rated at the given priority level, referencing exploitability, exposure, and fix availability",', '  "recommendedActions": ["step 1", "step 2", ...],', '  "codeFix": { "filePath": "...", "before": "...", "after": "...", "description": "...", "warnings": [] }', '}', 'codeFix is optional. Include it only if codeSnippet was provided and you can produce a concrete fix.');
    return lines.join('\n');
}
function parseJsonObject(text) {
    const trimmed = text.trim();
    try {
        return JSON.parse(trimmed);
    }
    catch {
        const start = trimmed.indexOf('{');
        const end = trimmed.lastIndexOf('}');
        if (start >= 0 && end > start) {
            const slice = trimmed.slice(start, end + 1);
            return JSON.parse(slice);
        }
        throw new Error('Copilot response was not valid JSON');
    }
}
class CopilotProvider {
    type = 'copilot';
    async validateConfig() {
        assertCopilotLmApiAvailable();
        const model = await selectPreferredModel();
        if (!model) {
            throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
        }
    }
    async probeConnection() {
        assertCopilotLmApiAvailable();
        const model = await selectPreferredModel();
        if (!model) {
            throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
        }
        const source = new vscode.CancellationTokenSource();
        try {
            const messages = [
                vscode.LanguageModelChatMessage.User('Reply with exactly the word OK. No other text.'),
            ];
            const response = await model.sendRequest(messages, {}, source.token);
            let raw = '';
            for await (const fragment of response.text) {
                raw += fragment;
                if (raw.length > 200)
                    break;
            }
            if (!raw.trim()) {
                throw new Error('Copilot probe returned empty response');
            }
        }
        finally {
            source.dispose();
        }
    }
    async analyze(context, signal) {
        assertCopilotLmApiAvailable();
        const model = await selectPreferredModel();
        if (!model) {
            throw new Error(COPILOT_NOT_AVAILABLE_ERROR);
        }
        const token = abortSignalToCancellationToken(signal);
        const messages = [
            vscode.LanguageModelChatMessage.User(buildPrompt(context)),
        ];
        const response = await model.sendRequest(messages, {}, token);
        let raw = '';
        for await (const fragment of response.text) {
            raw += fragment;
        }
        const validator = (0, validator_1.createModelInsightValidator)();
        const parsed = parseJsonObject(raw);
        return validator.validate(parsed);
    }
    getCacheKey() {
        return `copilot:${getPreferredFamily()}`;
    }
}
exports.CopilotProvider = CopilotProvider;
//# sourceMappingURL=copilot.js.map