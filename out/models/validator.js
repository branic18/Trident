"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ModelInsightValidator = void 0;
exports.createModelInsightValidator = createModelInsightValidator;
function isRecord(value) {
    return !!value && typeof value === 'object' && !Array.isArray(value);
}
/**
 * Validates and sanitizes ModelInsight output from AI providers.
 *
 * A6 PRD constraints:
 * - priority: "high" | "medium" | "low"
 * - explanation: 1–2000 chars
 * - recommendedActions: 1–15 items, each 1–300 chars
 * - codeFix: optional, validated with CodeFix rules (same as Goose validator)
 */
class ModelInsightValidator {
    validate(data) {
        if (!isRecord(data)) {
            throw new Error('Invalid ModelInsight data type');
        }
        const obj = data;
        const insight = {
            priority: this.validatePriority(obj.priority),
            explanation: this.validateExplanation(obj.explanation),
            recommendedActions: this.validateRecommendedActions(obj.recommendedActions),
            codeFix: this.safeValidateCodeFix(obj.codeFix),
            impactOnProject: this.safeValidateOptionalText(obj.impactOnProject, 1000),
            severityRationale: this.safeValidateOptionalText(obj.severityRationale, 1000),
        };
        return this.filterSuspiciousContent(insight);
    }
    filterSuspiciousContent(insight) {
        const filtered = { ...insight };
        filtered.explanation = this.filterText(filtered.explanation);
        filtered.recommendedActions = filtered.recommendedActions.map((a) => this.filterText(a));
        if (filtered.impactOnProject) {
            filtered.impactOnProject = this.filterText(filtered.impactOnProject);
        }
        if (filtered.severityRationale) {
            filtered.severityRationale = this.filterText(filtered.severityRationale);
        }
        if (filtered.codeFix) {
            filtered.codeFix = {
                ...filtered.codeFix,
                filePath: this.filterText(filtered.codeFix.filePath),
                before: this.filterText(filtered.codeFix.before),
                after: this.filterText(filtered.codeFix.after),
                description: this.filterText(filtered.codeFix.description),
                warnings: filtered.codeFix.warnings.map((w) => this.filterText(w)),
            };
        }
        return filtered;
    }
    validatePriority(priority) {
        if (priority !== 'high' && priority !== 'medium' && priority !== 'low') {
            throw new Error('Invalid priority (must be "high", "medium", or "low")');
        }
        return priority;
    }
    validateExplanation(explanation) {
        if (typeof explanation !== 'string') {
            throw new Error('Invalid explanation type');
        }
        const trimmed = explanation.trim();
        if (trimmed.length < 1 || trimmed.length > 2000) {
            throw new Error('Invalid explanation length');
        }
        return trimmed;
    }
    validateRecommendedActions(actions) {
        if (!Array.isArray(actions)) {
            throw new Error('Invalid recommendedActions type');
        }
        if (actions.length < 1 || actions.length > 15) {
            throw new Error('Invalid recommendedActions count (must be 1-15)');
        }
        return actions.map((action, index) => {
            if (typeof action !== 'string') {
                throw new Error(`Invalid recommendedAction[${index}] type`);
            }
            const trimmed = action.trim();
            if (trimmed.length < 1 || trimmed.length > 300) {
                throw new Error(`Invalid recommendedAction[${index}] length`);
            }
            return trimmed;
        });
    }
    validateCodeFix(codeFix) {
        if (!isRecord(codeFix)) {
            throw new Error('Invalid codeFix type');
        }
        const obj = codeFix;
        return {
            filePath: this.validateFilePath(obj.filePath),
            before: this.validateCodeContent(obj.before, 'before'),
            after: this.validateCodeContent(obj.after, 'after'),
            description: this.validateCodeDescription(obj.description),
            warnings: this.validateWarnings(obj.warnings),
        };
    }
    safeValidateOptionalText(value, maxLen) {
        if (value === undefined || value === null)
            return undefined;
        if (typeof value !== 'string')
            return undefined;
        const trimmed = value.trim();
        if (trimmed.length === 0 || trimmed.length > maxLen)
            return undefined;
        return trimmed;
    }
    safeValidateCodeFix(codeFix) {
        if (!codeFix)
            return undefined;
        try {
            return this.validateCodeFix(codeFix);
        }
        catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            console.warn(`Dropping invalid codeFix: ${message}`);
            return undefined;
        }
    }
    validateFilePath(filePath) {
        if (typeof filePath !== 'string') {
            throw new Error('Invalid codeFix.filePath type');
        }
        const trimmed = filePath.trim();
        if (trimmed.length < 1 || trimmed.length > 260) {
            throw new Error('Invalid codeFix.filePath length');
        }
        // Basic path validation - no directory traversal
        if (trimmed.includes('..') || trimmed.startsWith('/')) {
            throw new Error('Invalid codeFix.filePath format');
        }
        return trimmed;
    }
    validateCodeContent(content, field) {
        if (typeof content !== 'string') {
            throw new Error(`Invalid codeFix.${field} type`);
        }
        if (content.length > 5000) {
            throw new Error(`Invalid codeFix.${field} length (too long)`);
        }
        return content;
    }
    validateCodeDescription(description) {
        if (typeof description !== 'string') {
            throw new Error('Invalid codeFix.description type');
        }
        const trimmed = description.trim();
        if (trimmed.length < 1 || trimmed.length > 500) {
            throw new Error('Invalid codeFix.description length');
        }
        return trimmed;
    }
    validateWarnings(warnings) {
        if (!Array.isArray(warnings)) {
            throw new Error('Invalid codeFix.warnings type');
        }
        if (warnings.length > 10) {
            throw new Error('Too many codeFix.warnings');
        }
        return warnings.map((warning, index) => {
            if (typeof warning !== 'string') {
                throw new Error(`Invalid codeFix.warnings[${index}] type`);
            }
            const trimmed = warning.trim();
            if (trimmed.length > 200) {
                throw new Error(`Invalid codeFix.warnings[${index}] length`);
            }
            return trimmed;
        });
    }
    // Copy of src/goose/validator.ts JsonSchemaValidator.filterText()
    filterText(text) {
        // Remove potential script injection attempts
        let filtered = text
            .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '[REMOVED_SCRIPT]')
            .replace(/<iframe\b[^>]*>/gi, '[REMOVED_IFRAME]')
            .replace(/javascript:/gi, 'javascript-removed:')
            .replace(/data:text\/html/gi, 'data-html-removed')
            .replace(/on\w+\s*=/gi, 'event-removed=');
        // Remove potential command injection
        filtered = filtered
            .replace(/`[^`]*`/g, '[REMOVED_BACKTICKS]') // Template literals / backticks
            .replace(/\$\([^)]*\)/g, '[REMOVED_COMMAND_SUB]') // Command substitution
            .replace(/;\s*rm\s/gi, '; [REMOVED_RM]')
            .replace(/;\s*curl\s/gi, '; [REMOVED_CURL]')
            .replace(/;\s*wget\s/gi, '; [REMOVED_WGET]');
        // Remove potential path traversal in text
        filtered = filtered.replace(/\.\.\/\.\.\//g, '[REMOVED_TRAVERSAL]');
        return filtered.trim();
    }
}
exports.ModelInsightValidator = ModelInsightValidator;
function createModelInsightValidator() {
    return new ModelInsightValidator();
}
//# sourceMappingURL=validator.js.map