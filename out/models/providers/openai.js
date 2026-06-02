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
exports.OpenAIProvider = void 0;
const vscode = __importStar(require("vscode"));
const http_1 = require("../http");
const defaults_1 = require("./defaults");
const validator_1 = require("../validator");
const OPENAI_API_URL = 'https://api.openai.com/v1/responses';
const OPENAI_API_KEY_SECRET = 'trident.openai.apiKey';
function extractResponseText(body) {
    if (!body || typeof body !== 'object')
        return '';
    const obj = body;
    if (typeof obj.output_text === 'string') {
        return obj.output_text;
    }
    if (typeof obj.text === 'string') {
        return obj.text;
    }
    if (Array.isArray(obj.output)) {
        const parts = [];
        for (const item of obj.output) {
            if (!item || typeof item !== 'object')
                continue;
            const outputItem = item;
            if (typeof outputItem.text === 'string') {
                parts.push(outputItem.text);
                continue;
            }
            if (Array.isArray(outputItem.content)) {
                for (const contentItem of outputItem.content) {
                    if (contentItem && typeof contentItem === 'object') {
                        const block = contentItem;
                        if (typeof block.text === 'string') {
                            parts.push(block.text);
                        }
                    }
                }
            }
        }
        if (parts.length > 0) {
            return parts.join('');
        }
    }
    if (obj.response && typeof obj.response === 'object') {
        const responseObj = obj.response;
        if (typeof responseObj.output_text === 'string') {
            return responseObj.output_text;
        }
    }
    return '';
}
function buildPrompt(context) {
    const cvssScore = context.cvss?.score ?? 'unknown';
    const cvssVector = context.cvss?.vectorString ?? 'no vector';
    const cwe = context.cwe?.ids?.length ? context.cwe.ids.join(', ') : 'unknown';
    const advisory = context.githubAdvisory?.summary ?? 'none';
    const fixName = context.fixAvailable?.name ?? 'unknown';
    const fixVersion = context.fixAvailable?.version ?? 'unknown';
    const usedInFiles = Array.isArray(context.usedInFiles) && context.usedInFiles.length ? context.usedInFiles.join(', ') : 'none';
    const dependencyDepth = context.dependencyDepth ?? 'unknown';
    const directDependency = context.isDirectDependency === true ? 'yes' : context.isDirectDependency === false ? 'no' : 'unknown';
    const exploitSignal = context.publicExploitSignal?.hasPublicPoC
        ? `detected (${context.publicExploitSignal.evidence.join('; ')})`
        : 'not detected';
    const securityBoundary = context.securityBoundary
        ? `${context.securityBoundary.kind}${context.securityBoundary.evidence ? ` (${context.securityBoundary.evidence})` : ''}`
        : 'unknown';
    const codeSnippetText = context.codeSnippet?.before ? `\nCode snippet:\n${context.codeSnippet.before}` : '';
    return (`You are a security advisor analyzing a Node.js dependency vulnerability.\n\n` +
        `Package: ${context.packageName}@${context.version}\n` +
        `Severity: ${context.npmSeverity}\n` +
        `CVSS Score: ${cvssScore} (${cvssVector})\n` +
        `CWE: ${cwe}\n` +
        `Advisory: ${advisory}\n` +
        `Fix available: ${context.fixAvailable.type} (${fixName}@${fixVersion})\n` +
        `Used in files: ${usedInFiles}\n` +
        `Dependency depth: ${dependencyDepth}\n` +
        `Direct dependency: ${directDependency}\n` +
        `Public exploit / PoC signal: ${exploitSignal}\n` +
        `Security boundary: ${securityBoundary}\n` +
        `${codeSnippetText}\n\n` +
        `Respond with a JSON object only - no markdown, no surrounding text:\n` +
        `{\n` +
        `  "priority": "high" | "medium" | "low",\n` +
        `  "explanation": "2-3 plain-language sentences about this specific vulnerability",\n` +
        `  "impactOnProject": "1-2 sentence paragraph describing how this vulnerability concretely affects the project, considering all vulnerabilities in the package, their combined risk, and how the code uses it",\n` +
        `  "severityRationale": "1-2 sentence paragraph explaining why this package is rated at the given priority level, referencing exploitability, exposure, and fix availability",\n` +
        `  "recommendedActions": ["step 1", "step 2", ...],\n` +
        `  "codeFix": { "filePath": "...", "before": "...", "after": "...", "description": "...", "warnings": [] }\n` +
        `}\n` +
        `codeFix is optional. Include it only if codeSnippet was provided and you can produce a concrete fix.\n`);
}
function parseJsonObjectFromText(text) {
    const trimmed = text.trim();
    try {
        return JSON.parse(trimmed);
    }
    catch {
        // Fall through
    }
    const start = trimmed.indexOf('{');
    const end = trimmed.lastIndexOf('}');
    if (start >= 0 && end > start) {
        const slice = trimmed.slice(start, end + 1);
        try {
            return JSON.parse(slice);
        }
        catch {
            // fall through
        }
    }
    throw new Error('OpenAI response was not valid JSON');
}
function extractJsonFromResponses(bodyText) {
    const parsed = JSON.parse(bodyText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('OpenAI response was not an object');
    }
    const obj = parsed;
    const responseText = extractResponseText(obj);
    if (responseText) {
        return parseJsonObjectFromText(responseText);
    }
    if (typeof obj.output_text === 'string') {
        return parseJsonObjectFromText(obj.output_text);
    }
    if (Array.isArray(obj.output)) {
        const fallbackText = [];
        for (const item of obj.output) {
            if (!item || typeof item !== 'object')
                continue;
            const outputItem = item;
            if (typeof outputItem.text === 'string') {
                fallbackText.push(outputItem.text);
            }
            if (Array.isArray(outputItem.content)) {
                for (const contentItem of outputItem.content) {
                    if (contentItem && typeof contentItem === 'object') {
                        const block = contentItem;
                        if (typeof block.text === 'string') {
                            fallbackText.push(block.text);
                        }
                    }
                }
            }
        }
        if (fallbackText.length > 0) {
            return parseJsonObjectFromText(fallbackText.join(''));
        }
    }
    throw new Error('OpenAI responses payload did not include model text');
}
class OpenAIProvider {
    extensionContext;
    type = 'openai';
    constructor(extensionContext) {
        this.extensionContext = extensionContext;
    }
    async validateConfig() {
        const key = (await this.extensionContext.secrets.get(OPENAI_API_KEY_SECRET))?.trim();
        if (!key) {
            throw new Error('OpenAI API key not configured');
        }
    }
    async probeConnection() {
        const apiKey = (await this.extensionContext.secrets.get(OPENAI_API_KEY_SECRET))?.trim();
        if (!apiKey) {
            throw new Error('OpenAI API key not configured');
        }
        const model = vscode.workspace.getConfiguration('trident').get('openai.model')?.trim() ||
            defaults_1.DEFAULT_MODELS.openai;
        const res = await (0, http_1.httpPostJson)({
            url: OPENAI_API_URL,
            headers: {
                authorization: `Bearer ${apiKey}`,
            },
            body: {
                model,
                input: [
                    {
                        role: 'user',
                        content: [
                            {
                                type: 'input_text',
                                text: 'Reply with exactly the word OK.',
                            },
                        ],
                    },
                ],
                max_output_tokens: 16,
                store: false,
            },
        });
        if (!res.ok) {
            throw new Error(res.bodyText);
        }
        const parsed = JSON.parse(res.bodyText);
        const text = extractResponseText(parsed) || (typeof parsed.output_text === 'string' ? parsed.output_text : '');
        if (!text || !/ok/i.test(text)) {
            throw new Error('OpenAI probe did not return an expected response');
        }
    }
    async analyze(context, signal) {
        const apiKey = (await this.extensionContext.secrets.get(OPENAI_API_KEY_SECRET))?.trim();
        if (!apiKey) {
            throw new Error('OpenAI API key not configured');
        }
        const model = vscode.workspace.getConfiguration('trident').get('openai.model')?.trim() ||
            defaults_1.DEFAULT_MODELS.openai;
        const prompt = buildPrompt(context);
        const res = await (0, http_1.httpPostJson)({
            url: OPENAI_API_URL,
            headers: {
                authorization: `Bearer ${apiKey}`,
            },
            body: {
                model,
                input: [
                    {
                        role: 'user',
                        content: [
                            {
                                type: 'input_text',
                                text: prompt,
                            },
                        ],
                    },
                ],
                max_output_tokens: 2048,
                store: false,
                text: {
                    format: {
                        type: 'json_schema',
                        name: 'model_insight',
                        schema: {
                            type: 'object',
                            additionalProperties: false,
                            required: ['priority', 'explanation', 'impactOnProject', 'severityRationale', 'recommendedActions', 'codeFix'],
                            properties: {
                                priority: { type: 'string', enum: ['high', 'medium', 'low'] },
                                explanation: { type: 'string' },
                                impactOnProject: { type: 'string' },
                                severityRationale: { type: 'string' },
                                recommendedActions: {
                                    type: 'array',
                                    items: { type: 'string' },
                                },
                                codeFix: {
                                    anyOf: [
                                        {
                                            type: 'object',
                                            additionalProperties: false,
                                            required: ['filePath', 'before', 'after', 'description', 'warnings'],
                                            properties: {
                                                filePath: { type: 'string' },
                                                before: { type: 'string' },
                                                after: { type: 'string' },
                                                description: { type: 'string' },
                                                warnings: {
                                                    type: 'array',
                                                    items: { type: 'string' },
                                                },
                                            },
                                        },
                                        { type: 'null' },
                                    ],
                                },
                            },
                        },
                    },
                },
            },
            signal,
        });
        if (!res.ok) {
            throw new Error(res.bodyText);
        }
        const insightRaw = extractJsonFromResponses(res.bodyText);
        const validator = (0, validator_1.createModelInsightValidator)();
        return validator.validate(insightRaw);
    }
    getCacheKey() {
        return (vscode.workspace.getConfiguration('trident').get('openai.model')?.trim() ||
            defaults_1.DEFAULT_MODELS.openai);
    }
}
exports.OpenAIProvider = OpenAIProvider;
//# sourceMappingURL=openai.js.map