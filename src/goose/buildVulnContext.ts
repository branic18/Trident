import { VulnContext } from "./types";
import { findFilesUsingPackage, extractCodeSnippet, detectEnvironment } from "./fileAnalysis";
import {
  sanitizeId,
  sanitizePackageName,
  sanitizeVersion,
  validateSeverity,
  validateEnvironment,
  sanitizeProjectType,
  sanitizeCvssData,
  sanitizeCweData,
  sanitizeAdvisoryData,
  sanitizeFilePaths,
  sanitizePaths,
  sanitizeFixData,
  sanitizeCodeSnippet
} from "./security";

type CvssParsed = {
  attackVector?: string;
  attackComplexity?: string;
  privilegesRequired?: string;
  userInteraction?: string;
  confidentiality?: string;
  integrity?: string;
  availability?: string;
};

type PublicExploitSignal = {
  hasPublicPoC: boolean;
  evidence: string[];
};

type SecurityBoundary = {
  kind: 'dev-only' | 'prod-exposed' | 'unknown';
  evidence?: string;
};

function sanitizeSignalText(value: unknown): string {
  if (typeof value !== 'string') {
    return '';
  }

  return value
    .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '[REMOVED_SCRIPT]')
    .replace(/<iframe\b[^>]*>/gi, '[REMOVED_IFRAME]')
    .replace(/javascript:/gi, 'javascript-removed:')
    .replace(/data:text\/html/gi, 'data-html-removed')
    .replace(/`[^`]*`/g, '[REMOVED_BACKTICKS]')
    .replace(/\$\([^)]*\)/g, '[REMOVED_COMMAND_SUB]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 400);
}

function inferDependencyDepth(paths: string[][]): number | null {
  if (!Array.isArray(paths) || paths.length === 0) {
    return null;
  }

  const depths = paths
    .map((path) => (Array.isArray(path) ? path.length : 0))
    .filter((depth) => depth > 0);

  if (depths.length === 0) {
    return null;
  }

  return Math.min(...depths);
}

function inferIsDirectDependency(paths: string[][]): boolean | undefined {
  if (!Array.isArray(paths) || paths.length === 0) {
    return undefined;
  }
  return paths.some((path) => Array.isArray(path) && path.length === 1);
}

function inferPublicExploitSignal(context: VulnContext): PublicExploitSignal | undefined {
  const evidence: string[] = [];
  const haystacks = [
    context.githubAdvisory?.summary,
    context.githubAdvisory?.url,
    context.githubAdvisory?.id,
  ]
    .map(sanitizeSignalText)
    .filter((value) => value.length > 0);

  const exploitPattern = /(?:proof of concept|\bpoc\b|public exploit|weaponized exploit|exploit available|exploit published|publicly exploited)/i;
  const negativePattern = /(?:no|without|not|none|absent).*(?:proof of concept|\bpoc\b|public exploit|exploit)|no public exploit signal|not detected/i;
  for (const candidate of haystacks) {
    if (negativePattern.test(candidate)) {
      continue;
    }
    if (exploitPattern.test(candidate)) {
      evidence.push(candidate);
    }
  }

  if (evidence.length === 0) {
    return undefined;
  }

  return {
    hasPublicPoC: true,
    evidence: [...new Set(evidence)].slice(0, 3),
  };
}

function inferSecurityBoundary(context: VulnContext): SecurityBoundary | undefined {
  const usedInFiles = Array.isArray(context.usedInFiles) ? context.usedInFiles : [];
  const configLikePattern = /(^|\/)(test|tests|spec|specs|__tests__|storybook|stories|config|configs|scripts|build|webpack|vite|rollup|eslint|babel|tsconfig)(\/|\.|$)/i;
  const sourceLikePattern = /\.(ts|tsx|js|jsx|mjs|cjs|json|yaml|yml)$/i;

  if (context.environment === 'dev') {
    return {
      kind: 'dev-only',
      evidence: 'environment=dev',
    };
  }

  if (usedInFiles.length === 0) {
    return undefined;
  }

  const onlyConfigOrTestFiles = usedInFiles.every((file) => configLikePattern.test(file) || !sourceLikePattern.test(file));
  if (onlyConfigOrTestFiles) {
    return {
      kind: 'dev-only',
      evidence: `usedInFiles=${usedInFiles.slice(0, 3).join(', ')}`,
    };
  }

  return {
    kind: 'prod-exposed',
    evidence: `usedInFiles=${usedInFiles.slice(0, 3).join(', ')}`,
  };
}

// CVSS parsing helper functions
function parseCvssVector(vectorString: string | null): CvssParsed | undefined {
  if (!vectorString || typeof vectorString !== 'string') {
    return undefined;
  }

  const match = vectorString.match(/CVSS:3\.1\/(.+)/);
  if (!match) {
    return undefined;
  }

  const metrics: CvssParsed = {};
  const parts = match[1].split('/');
  
  for (const part of parts) {
    const [key, value] = part.split(':');
    switch (key) {
      case 'AV':
        metrics.attackVector = value === 'N' ? 'Network' : 
                              value === 'A' ? 'Adjacent' :
                              value === 'L' ? 'Local' : 
                              value === 'P' ? 'Physical' : value;
        break;
      case 'AC':
        metrics.attackComplexity = value === 'L' ? 'Low' : 
                                  value === 'H' ? 'High' : value;
        break;
      case 'PR':
        metrics.privilegesRequired = value === 'N' ? 'None' :
                                   value === 'L' ? 'Low' :
                                   value === 'H' ? 'High' : value;
        break;
      case 'UI':
        metrics.userInteraction = value === 'N' ? 'None' :
                                 value === 'R' ? 'Required' : value;
        break;
      case 'C':
        metrics.confidentiality = value === 'N' ? 'None' :
                                 value === 'L' ? 'Low' :
                                 value === 'H' ? 'High' : value;
        break;
      case 'I':
        metrics.integrity = value === 'N' ? 'None' :
                           value === 'L' ? 'Low' :
                           value === 'H' ? 'High' : value;
        break;
      case 'A':
        metrics.availability = value === 'N' ? 'None' :
                              value === 'L' ? 'Low' :
                              value === 'H' ? 'High' : value;
        break;
    }
  }

  return Object.keys(metrics).length > 0 ? metrics : undefined;
}

/**
 * Sanitizes the complete vulnerability context for secure processing
 */
function sanitizeVulnContext(context: VulnContext): VulnContext {
  return {
    vulnId: sanitizeId(context.vulnId),
    packageName: sanitizePackageName(context.packageName),
    version: sanitizeVersion(context.version),
    npmSeverity: validateSeverity(context.npmSeverity),
    isDirectDependency: context.isDirectDependency,
    dependencyDepth: typeof context.dependencyDepth === 'number' ? context.dependencyDepth : context.dependencyDepth ?? null,
    publicExploitSignal: context.publicExploitSignal
      ? {
          hasPublicPoC: Boolean(context.publicExploitSignal.hasPublicPoC),
          evidence: (context.publicExploitSignal.evidence || [])
            .map((item) => sanitizeSignalText(item))
            .filter((item) => item.length > 0)
            .slice(0, 3),
        }
      : undefined,
    securityBoundary: context.securityBoundary
      ? {
          kind: context.securityBoundary.kind,
          evidence: context.securityBoundary.evidence ? sanitizeSignalText(context.securityBoundary.evidence) : undefined,
        }
      : undefined,
    cvss: sanitizeCvssData(context.cvss),
    cwe: sanitizeCweData(context.cwe),
    githubAdvisory: sanitizeAdvisoryData(context.githubAdvisory),
    paths: sanitizePaths(context.paths),
    usedInFiles: sanitizeFilePaths(context.usedInFiles),
    environment: validateEnvironment(context.environment),
    projectType: sanitizeProjectType(context.projectType),
    fixAvailable: sanitizeFixData(context.fixAvailable),
    codeSnippet: sanitizeCodeSnippet(context.codeSnippet)
  };
}

export async function buildVulnContext(args: {
  vulnId: string;
  pkgName: string;
  pkgVersion: string;
  npmSeverity: "low" | "moderate" | "high" | "critical";
  cvssScore: number | null;
  cvssVector: string | null;
  cweIds?: string[];
  cweNames?: string[];
  githubAdvisoryId?: string;
  githubSummary?: string;
  githubUrl?: string;
  paths: string[][];
  usedInFiles?: string[]; // Now optional, will be detected if not provided
  environment?: "dev" | "staging" | "prod"; // Now optional, will be detected
  projectType: string;
  projectRoot?: string; // Added to enable file analysis
  fixInfo: {
    type: "auto" | "manual" | "none";
    name?: string;
    version?: string;
    isSemVerMajor?: boolean;
    resolvesCount?: number;
  };
  codeSnippet?: {
    filePath: string;
    startLine: number;
    endLine: number;
    before: string;
  };
}): Promise<VulnContext> {
  const parsedCvss = parseCvssVector(args.cvssVector);
  
  // Build initial context (before sanitization to allow file analysis)
  let usedInFiles = args.usedInFiles || [];
  let codeSnippet = args.codeSnippet;
  let environment = args.environment;

  if (args.projectRoot && (!args.usedInFiles || args.usedInFiles.length === 0)) {
    try {
      // Find files that actually use this package
      usedInFiles = await findFilesUsingPackage(args.pkgName, args.projectRoot);
      
      // Extract code snippet from the first relevant file
      if (usedInFiles.length > 0 && !codeSnippet) {
        // Prioritize non-config files for code snippets
        const codeFiles = usedInFiles.filter(file => 
          !file.includes('config') && 
          !file.includes('package.json') &&
          (file.endsWith('.js') || file.endsWith('.ts') || file.endsWith('.jsx') || file.endsWith('.tsx'))
        );
        
        const targetFile = codeFiles.length > 0 ? codeFiles[0] : usedInFiles[0];
        codeSnippet = await extractCodeSnippet(targetFile, args.pkgName, args.projectRoot);
      }
      
      // Detect environment if not provided
      if (!environment) {
        environment = detectEnvironment(args.pkgName, args.paths, args.projectRoot);
      }
    } catch (error) {
      console.error('Error during file analysis:', error);
      // Continue with provided data if file analysis fails
    }
  }

  // Default environment if still not determined
  if (!environment) {
    environment = 'prod'; // Conservative default for security prioritization
  }
  
  // Build the context object
  const baseContext: VulnContext = {
    vulnId: args.vulnId,
    packageName: args.pkgName,
    version: args.pkgVersion,
    npmSeverity: args.npmSeverity,
    cvss: {
      score: args.cvssScore,
      vectorString: args.cvssVector,
      ...(parsedCvss && { parsed: parsedCvss })
    },
    cwe: (args.cweIds && args.cweIds.length) || (args.cweNames && args.cweNames.length)
      ? { 
          ids: args.cweIds || [], 
          names: args.cweNames || [] 
        }
      : undefined,
    githubAdvisory: (args.githubAdvisoryId || args.githubSummary || args.githubUrl)
      ? {
          id: args.githubAdvisoryId,
          summary: args.githubSummary,
          url: args.githubUrl,
        }
      : undefined,
    paths: args.paths || [],
    usedInFiles: usedInFiles,
    environment: environment,
    projectType: args.projectType,
    fixAvailable: args.fixInfo,
    codeSnippet: codeSnippet,
  };

  const context: VulnContext = {
    ...baseContext,
    isDirectDependency: inferIsDirectDependency(baseContext.paths),
    dependencyDepth: inferDependencyDepth(baseContext.paths),
    publicExploitSignal: inferPublicExploitSignal(baseContext),
    securityBoundary: inferSecurityBoundary(baseContext),
  };

  // Apply comprehensive security sanitization
  return sanitizeVulnContext(context);
}

// Legacy synchronous version for backward compatibility
export function buildVulnContextSync(args: {
  vulnId: string;
  pkgName: string;
  pkgVersion: string;
  npmSeverity: "low" | "moderate" | "high" | "critical";
  cvssScore: number | null;
  cvssVector: string | null;
  cweIds?: string[];
  cweNames?: string[];
  githubAdvisoryId?: string;
  githubSummary?: string;
  githubUrl?: string;
  paths: string[][];
  usedInFiles: string[];
  environment: "dev" | "staging" | "prod";
  projectType: string;
  fixInfo: {
    type: "auto" | "manual" | "none";
    name?: string;
    version?: string;
    isSemVerMajor?: boolean;
    resolvesCount?: number;
  };
  codeSnippet?: {
    filePath: string;
    startLine: number;
    endLine: number;
    before: string;
  };
}): VulnContext {
  const parsedCvss = parseCvssVector(args.cvssVector);
  
  const context: VulnContext = {
    vulnId: args.vulnId,
    packageName: args.pkgName,
    version: args.pkgVersion,
    npmSeverity: args.npmSeverity,
    cvss: {
      score: args.cvssScore,
      vectorString: args.cvssVector,
      ...(parsedCvss && { parsed: parsedCvss })
    },
    cwe: (args.cweIds && args.cweIds.length) || (args.cweNames && args.cweNames.length)
      ? { 
          ids: args.cweIds || [], 
          names: args.cweNames || [] 
        }
      : undefined,
    githubAdvisory: (args.githubAdvisoryId || args.githubSummary || args.githubUrl)
      ? {
          id: args.githubAdvisoryId,
          summary: args.githubSummary,
          url: args.githubUrl,
        }
      : undefined,
    paths: args.paths || [],
    usedInFiles: args.usedInFiles || [],
    environment: args.environment,
    projectType: args.projectType,
    fixAvailable: args.fixInfo,
    codeSnippet: args.codeSnippet,
    isDirectDependency: inferIsDirectDependency(args.paths || []),
    dependencyDepth: inferDependencyDepth(args.paths || []),
    publicExploitSignal: inferPublicExploitSignal({
      vulnId: args.vulnId,
      packageName: args.pkgName,
      version: args.pkgVersion,
      npmSeverity: args.npmSeverity,
      cvss: {
        score: args.cvssScore,
        vectorString: args.cvssVector,
        ...(parsedCvss && { parsed: parsedCvss })
      },
      cwe: (args.cweIds && args.cweIds.length) || (args.cweNames && args.cweNames.length)
        ? {
            ids: args.cweIds || [],
            names: args.cweNames || []
          }
        : undefined,
      githubAdvisory: (args.githubAdvisoryId || args.githubSummary || args.githubUrl)
        ? {
            id: args.githubAdvisoryId,
            summary: args.githubSummary,
            url: args.githubUrl,
          }
        : undefined,
      paths: args.paths || [],
      usedInFiles: args.usedInFiles || [],
      environment: args.environment,
      projectType: args.projectType,
      fixAvailable: args.fixInfo,
      codeSnippet: args.codeSnippet,
    }),
    securityBoundary: inferSecurityBoundary({
      vulnId: args.vulnId,
      packageName: args.pkgName,
      version: args.pkgVersion,
      npmSeverity: args.npmSeverity,
      cvss: {
        score: args.cvssScore,
        vectorString: args.cvssVector,
        ...(parsedCvss && { parsed: parsedCvss })
      },
      cwe: (args.cweIds && args.cweIds.length) || (args.cweNames && args.cweNames.length)
        ? {
            ids: args.cweIds || [],
            names: args.cweNames || []
          }
        : undefined,
      githubAdvisory: (args.githubAdvisoryId || args.githubSummary || args.githubUrl)
        ? {
            id: args.githubAdvisoryId,
            summary: args.githubSummary,
            url: args.githubUrl,
          }
        : undefined,
      paths: args.paths || [],
      usedInFiles: args.usedInFiles || [],
      environment: args.environment,
      projectType: args.projectType,
      fixAvailable: args.fixInfo,
      codeSnippet: args.codeSnippet,
    }),
  };

  // Apply security sanitization
  return sanitizeVulnContext(context);
}
