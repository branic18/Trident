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

function makeQueue(values) {
  const queue = Array.from(values);
  return () => queue.shift();
}

async function run() {
  enableVscodeStub();

  const packageJson = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  assert.ok(
    packageJson.activationEvents.includes('onCommand:trident.configureAIProvider'),
    'Expected configureAIProvider to be an activation event'
  );

  const vscode = require('vscode');
  const updates = [];
  const infoMessages = [];
  const errorMessages = [];
  const secretWrites = [];
  const inputPrompts = [];
  const apiKeyDecisionPrompts = [];
  const validations = [];
  const probes = [];
  const secretState = new Map();
  let currentProvider = undefined;
  let currentClaudeModel = 'claude-opus-4-8';
  let currentOpenAIModel = 'gpt-5.5';

  vscode.workspace.getConfiguration = (section) => ({
    get(key, defaultValue) {
      if (section !== 'trident') return defaultValue;
      if (key === 'ai.provider') return currentProvider ?? defaultValue;
      if (key === 'claude.model') return currentClaudeModel ?? defaultValue;
      if (key === 'openai.model') return currentOpenAIModel ?? defaultValue;
      return defaultValue;
    },
    update: async (key, value) => {
      updates.push({ section, key, value });
      if (section === 'trident' && key === 'ai.provider') currentProvider = value;
      if (section === 'trident' && key === 'claude.model') currentClaudeModel = value;
      if (section === 'trident' && key === 'openai.model') currentOpenAIModel = value;
    },
  });

  vscode.window.showInformationMessage = async (message) => {
    infoMessages.push(message);
    return undefined;
  };
  vscode.window.showErrorMessage = async (message) => {
    errorMessages.push(message);
    return undefined;
  };

  const providerPickQueue = makeQueue([
    { label: 'OpenAI', provider: 'openai' },
    { label: 'OpenAI', provider: 'openai' },
    { label: 'OpenAI', provider: 'openai' },
    { label: 'GitHub Copilot', provider: 'copilot' },
  ]);
  const modelPickQueue = makeQueue([
    { label: 'gpt-5.4-mini' },
    { label: 'gpt-5.4-mini' },
    { label: 'gpt-5.4-mini' },
    { label: 'gpt-4o-mini' },
  ]);
  const apiKeyDecisionQueue = makeQueue([
    'Keep Existing API Key',
    'Update API Key',
  ]);
  const apiKeyQueue = makeQueue([
    'sk-test-openai',
    'sk-test-openai-updated',
  ]);

  vscode.window.showQuickPick = async (items, options) => {
    if (options && options.title === 'Configure AI Provider') {
      return providerPickQueue();
    }
    if (options && /API Key$/.test(options.title || '')) {
      const next = apiKeyDecisionQueue();
      if (!next) return undefined;
      return items.find((item) => item.label === next);
    }
    return modelPickQueue();
  };

  vscode.window.showInputBox = async (options) => {
    if (options && /API Key/i.test(options.title || '')) {
      inputPrompts.push(options.title);
      return apiKeyQueue();
    }
    return undefined;
  };

  const factory = freshRequire('../out/models/providers/factory');
  factory.createProvider = (type) => ({
    type,
    validateConfig: async () => {
      validations.push(type);
    },
    probeConnection: async () => {
      probes.push(type);
    },
    getCacheKey: () => `${type}-model`,
    analyze: async () => ({
      priority: 'low',
      explanation: type,
      recommendedActions: ['review'],
    }),
  });

  const { configureProvider } = freshRequire('../out/models/configureProvider');
  const secrets = {
    get: async (key) => secretState.get(key),
    store: async (key, value) => {
      secretWrites.push({ key, value });
      secretState.set(key, value);
    },
  };

  await configureProvider({ secrets });

  assert.deepStrictEqual(
    updates,
    [
      { section: 'trident', key: 'openai.model', value: 'gpt-5.4-mini' },
      { section: 'trident', key: 'ai.provider', value: 'openai' },
    ],
    'Expected OpenAI configuration to update workspace settings'
  );
  assert.deepStrictEqual(
    secretWrites,
    [{ key: 'trident.openai.apiKey', value: 'sk-test-openai' }],
    'Expected OpenAI API key to be stored in secret storage'
  );
  assert.deepStrictEqual(inputPrompts, ['OpenAI API Key'], 'Expected a key prompt when no stored key exists');
  assert.ok(
    infoMessages.includes('OpenAI configuration saved and verified.'),
    'Expected a success message after OpenAI configuration'
  );

  updates.length = 0;
  infoMessages.length = 0;
  errorMessages.length = 0;
  secretWrites.length = 0;
  inputPrompts.length = 0;

  await configureProvider({ secrets });

  assert.deepStrictEqual(
    secretWrites,
    [],
    'Expected stored OpenAI key to be reused without another write'
  );
  assert.deepStrictEqual(
    inputPrompts,
    [],
    'Expected OpenAI stored-key flow to skip the secret input prompt'
  );
  assert.deepStrictEqual(
    updates,
    [
      { section: 'trident', key: 'openai.model', value: 'gpt-5.4-mini' },
      { section: 'trident', key: 'ai.provider', value: 'openai' },
    ],
    'Expected OpenAI stored-key flow to keep the same workspace updates'
  );
  assert.ok(
    infoMessages.includes('OpenAI configuration saved and verified.'),
    'Expected a success message after OpenAI reuse'
  );

  updates.length = 0;
  infoMessages.length = 0;
  errorMessages.length = 0;
  secretWrites.length = 0;
  inputPrompts.length = 0;

  await configureProvider({ secrets });

  assert.deepStrictEqual(
    secretWrites,
    [{ key: 'trident.openai.apiKey', value: 'sk-test-openai-updated' }],
    'Expected the stored OpenAI key to be replaced when the user chooses update'
  );
  assert.deepStrictEqual(
    inputPrompts,
    ['OpenAI API Key'],
    'Expected the update path to prompt for a replacement key'
  );
  assert.deepStrictEqual(
    updates,
    [
      { section: 'trident', key: 'openai.model', value: 'gpt-5.4-mini' },
      { section: 'trident', key: 'ai.provider', value: 'openai' },
    ],
    'Expected OpenAI update flow to keep the same workspace updates'
  );
  assert.ok(
    infoMessages.includes('OpenAI configuration saved and verified.'),
    'Expected a success message after OpenAI update'
  );

  updates.length = 0;
  infoMessages.length = 0;
  errorMessages.length = 0;
  secretWrites.length = 0;
  inputPrompts.length = 0;

  await configureProvider({ secrets });

  assert.deepStrictEqual(
    updates,
    [
      { section: 'trident', key: 'copilot.modelFamily', value: 'gpt-4o-mini' },
      { section: 'trident', key: 'ai.provider', value: 'copilot' },
    ],
    'Expected Copilot selection to update the family and active provider'
  );
  assert.deepStrictEqual(secretWrites, [], 'Expected Copilot flow to skip API key storage');
  assert.deepStrictEqual(inputPrompts, [], 'Expected Copilot flow to skip API key input');
  assert.ok(
    infoMessages.includes('GitHub Copilot is configured and ready.'),
    'Expected a ready message for Copilot'
  );
  assert.deepStrictEqual(errorMessages, [], 'Expected no configuration errors');
  assert.deepStrictEqual(
    validations,
    ['openai', 'openai', 'openai', 'copilot'],
    'Expected validation to run for each configuration flow'
  );
  assert.deepStrictEqual(
    probes,
    ['openai', 'openai', 'openai', 'copilot'],
    'Expected connection probes to run for each configuration flow'
  );

  console.log('✅ Configure provider tests passed');
}

run().catch((err) => {
  console.error('❌ Configure provider tests failed');
  console.error(err);
  process.exit(1);
});
