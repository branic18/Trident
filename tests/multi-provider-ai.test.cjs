const assert = require('assert');
const fs = require('fs');
const path = require('path');
const Module = require('module');

function enableVscodeStub() {
  process.env.NODE_PATH = __dirname;
  Module._initPaths();
}

function freshRequire(modulePath) {
  delete require.cache[require.resolve(modulePath)];
  return require(modulePath);
}

function installVscodeHarness() {
  const vscode = require('vscode');
  const warnings = [];
  const infos = [];
  const errors = [];
  const commands = [];
  const workspaceConfig = {
    'trident': {
      'ai.provider': 'openai',
      'claude.model': 'claude-sonnet-4-0',
      'openai.model': 'gpt-5.5',
    },
    'trident.goose': {
      enabled: true,
      provider: 'openrouter',
      model: 'openai/gpt-5.1',
      maxConcurrency: 2,
    },
  };

  vscode.workspace.getConfiguration = (section) => ({
    get(key, defaultValue) {
      const sectionValues = workspaceConfig[section] || {};
      return Object.prototype.hasOwnProperty.call(sectionValues, key)
        ? sectionValues[key]
        : defaultValue;
    },
    update: async (key, value) => {
      workspaceConfig[section] = workspaceConfig[section] || {};
      workspaceConfig[section][key] = value;
    },
  });

  vscode.window.showWarningMessage = async (...args) => {
    warnings.push(args);
    return args[1];
  };
  vscode.window.showInformationMessage = async (...args) => {
    infos.push(args);
    return args[1];
  };
  vscode.window.showErrorMessage = async (...args) => {
    errors.push(args);
    return args[1];
  };
  vscode.commands.executeCommand = async (...args) => {
    commands.push(args);
    return undefined;
  };

  return { vscode, warnings, infos, errors, commands, workspaceConfig };
}

async function run() {
  enableVscodeStub();

  const packageJson = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  assert.ok(
    packageJson.activationEvents.includes('onCommand:trident.configureAIProvider'),
    'Expected multi-provider configuration command to activate the extension'
  );

  const providerEnum = packageJson.contributes.configuration.properties['trident.ai.provider'].enum;
  assert.deepStrictEqual(
    providerEnum,
    ['claude', 'openai', 'copilot'],
    'Expected Goose to stay hidden from the user-facing provider configuration'
  );

  const { warnings, commands, workspaceConfig } = installVscodeHarness();
  const factoryPath = '../out/models/providers/factory';
  const factory = freshRequire(factoryPath);

  const claudeError = factory.classifyProviderError(new Error('model_not_found'), 'claude');
  assert.strictEqual(claudeError.kind, 'model_deprecated', 'Expected Claude deprecation classification');
  assert.strictEqual(claudeError.settingKey, 'trident.claude.model', 'Expected Claude model setting key');
  assert.strictEqual(
    claudeError.original.message,
    'model_not_found',
    'Expected original Claude error to be preserved'
  );

  const copilotError = factory.classifyProviderError(new Error('model_not_found'), 'copilot');
  assert.strictEqual(copilotError.kind, 'model_deprecated', 'Expected deprecation classification for Copilot');
  assert.strictEqual(copilotError.settingKey, undefined, 'Expected no setting key for Copilot');

  const context = {
    packageName: 'demo-pkg',
    version: '1.0.0',
    npmSeverity: 'high',
    isDirectDependency: true,
    dependencyDepth: 1,
    publicExploitSignal: {
      hasPublicPoC: true,
      evidence: ['Proof of concept exploit published'],
    },
    securityBoundary: {
      kind: 'prod-exposed',
      evidence: 'usedInFiles=src/index.ts',
    },
    cvss: { score: 9.1, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
    cwe: { ids: ['CWE-79'], names: ['Cross-site scripting'] },
    githubAdvisory: { id: 'GHSA-demo', summary: 'Demo advisory', url: 'https://example.com' },
    paths: [['src/index.ts']],
    usedInFiles: ['src/index.ts'],
    fixAvailable: { type: 'upgrade', name: 'demo-pkg', version: '1.0.1', isSemVerMajor: false, resolvesCount: 1 },
    codeSnippet: undefined,
  };

  let analyzeCalls = 0;
  const provider = {
    type: 'openai',
    validateConfig: async () => undefined,
    getCacheKey: () => workspaceConfig['trident']['openai.model'],
    analyze: async () => {
      analyzeCalls += 1;
      return {
        priority: 'high',
        explanation: 'Upgrade the vulnerable dependency.',
        recommendedActions: ['Update demo-pkg to 1.0.1'],
      };
    },
  };

  const first = await factory.analyzeWithProvider(provider, context, new AbortController().signal);
  const second = await factory.analyzeWithProvider(provider, context, new AbortController().signal);
  assert.deepStrictEqual(first, second, 'Expected cached result to be returned unchanged');
  assert.strictEqual(analyzeCalls, 1, 'Expected provider analysis to be cached for identical inputs');
  assert.strictEqual(warnings.length, 0, 'Expected no deprecation warning for a successful cached provider call');

  const phaseBVariant = {
    ...context,
    dependencyDepth: 2,
    publicExploitSignal: {
      hasPublicPoC: false,
      evidence: [],
    },
    securityBoundary: {
      kind: 'unknown',
      evidence: 'manual override',
    },
  };

  await factory.analyzeWithProvider(provider, phaseBVariant, new AbortController().signal);
  assert.strictEqual(analyzeCalls, 2, 'Expected Phase B context changes to invalidate the provider cache key');

  const deprecatedProvider = {
    type: 'openai',
    validateConfig: async () => undefined,
    getCacheKey: () => 'broken-model',
    analyze: async () => {
      throw new Error('model_not_found: this model has been retired');
    },
  };

  await assert.rejects(
    () => factory.analyzeWithProvider(deprecatedProvider, context, new AbortController().signal),
    /model_not_found/i,
    'Expected provider deprecation to surface as a rejected analysis'
  );
  assert.strictEqual(warnings.length, 1, 'Expected a model deprecation warning to be shown');
  assert.deepStrictEqual(
    warnings[0],
    [
      'The configured OpenAI model is no longer available.',
      'Update Model Setting',
    ],
    'Expected the deprecation toast text to reference the configured provider'
  );
  assert.deepStrictEqual(
    commands[0],
    ['workbench.action.openSettings', 'trident.openai.model'],
    'Expected the model update action to open the OpenAI model setting'
  );

  console.log('✅ Multi-provider AI tests passed');
}

run().catch((err) => {
  console.error('❌ Multi-provider AI tests failed');
  console.error(err);
  process.exit(1);
});
