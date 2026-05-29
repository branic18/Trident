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
const OPENAI_API_URL = 'https://api.openai.com/v1/chat/completions';
const OPENAI_API_KEY_SECRET = 'trident.openai.apiKey';
function isRecord(value) {
    return !!value && typeof value === 'object' && !Array.isArray(value);
}
function buildPrompt(context) {
    const cvssScore = context.cvss?.score ?? 'unknown';
    const cvssVector = context.cvss?.vectorString ?? 'no vector';
    const cwe = context.cwe?.ids?.length ? context.cwe.ids.join(', ') : 'unknown';
    const advisory = context.githubAdvisory?.summary ?? 'none';
    const fixName = context.fixAvailable?.name ?? 'unknown';
    const fixVersion = context.fixAvailable?.version ?? 'unknown';
    const usedInFiles = Array.isArray(context.usedInFiles) && context.usedInFiles.length ? context.usedInFiles.join(', ') : 'none';
    const codeSnippetText = context.codeSnippet?.before ? `\nCode snippet:\n${context.codeSnippet.before}` : '';
    return (`You are a security advisor analyzing a Node.js dependency vulnerability.\n\n` +
        `Package: ${context.packageName}@${context.version}\n` +
        `Severity: ${context.npmSeverity}\n` +
        `CVSS Score: ${cvssScore} (${cvssVector})\n` +
        `CWE: ${cwe}\n` +
        `Advisory: ${advisory}\n` +
        `Fix available: ${context.fixAvailable.type} (${fixName}@${fixVersion})\n` +
        `Used in files: ${usedInFiles}\n` +
        `${codeSnippetText}\n\n` +
        `Respond with a JSON object only - no markdown, no surrounding text:\n` +
        `{\n` +
        `  "priority": "high" | "medium" | "low",\n` +
        `  "explanation": "2-3 plain-language sentences about this specific vulnerability",\n` +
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
function extractAssistantJsonFromChatCompletions(bodyText) {
    const parsed = JSON.parse(bodyText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('OpenAI response was not an object');
    }
    const choices = parsed.choices;
    if (!Array.isArray(choices) || choices.length < 1 || !isRecord(choices[0])) {
        throw new Error('OpenAI response missing choices[0]');
    }
    const message = choices[0].message;
    if (!isRecord(message) || typeof message.content !== 'string') {
        throw new Error('OpenAI response missing choices[0].message.content');
    }
    return parseJsonObjectFromText(message.content);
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
                messages: [{ role: 'user', content: prompt }],
                response_format: { type: 'json_object' },
            },
            signal,
        });
        if (!res.ok) {
            throw new Error(res.bodyText);
        }
        const insightRaw = extractAssistantJsonFromChatCompletions(res.bodyText);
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