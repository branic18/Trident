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
  let currentProvider = undefined;
  let currentClaudeModel = 'claude-opus-4-8';
  let currentOpenAIModel = 'gpt-4o';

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
    { label: 'GitHub Copilot', provider: 'copilot' },
  ]);
  const modelPickQueue = makeQueue([
    { label: 'gpt-4o-mini' },
  ]);
  const apiKeyQueue = makeQueue([
    'sk-test-openai',
  ]);

  vscode.window.showQuickPick = async (items, options) => {
    if (options && options.title === 'Configure AI Provider') {
      return providerPickQueue();
    }
    return modelPickQueue();
  };

  vscode.window.showInputBox = async (options) => {
    if (options && /API Key/i.test(options.title || '')) {
      return apiKeyQueue();
    }
    return undefined;
  };

  const factory = freshRequire('../out/models/providers/factory');
  let validateConfigCalls = 0;
  factory.createProvider = () => ({
    type: 'copilot',
    validateConfig: async () => {
      validateConfigCalls += 1;
    },
    getCacheKey: () => 'copilot',
    analyze: async () => ({
      priority: 'low',
      explanation: 'copilot',
      recommendedActions: ['review'],
    }),
  });

  const { configureProvider } = freshRequire('../out/models/configureProvider');

  await configureProvider({
    secrets: {
      store: async (key, value) => {
        secretWrites.push({ key, value });
      },
    },
  });

  assert.deepStrictEqual(
    updates,
    [
      { section: 'trident', key: 'openai.model', value: 'gpt-4o-mini' },
      { section: 'trident', key: 'ai.provider', value: 'openai' },
    ],
    'Expected OpenAI configuration to update workspace settings'
  );
  assert.deepStrictEqual(
    secretWrites,
    [{ key: 'trident.openai.apiKey', value: 'sk-test-openai' }],
    'Expected OpenAI API key to be stored in secret storage'
  );
  assert.ok(
    infoMessages.includes('OpenAI configuration saved.'),
    'Expected a success message after OpenAI configuration'
  );

  updates.length = 0;
  infoMessages.length = 0;
  errorMessages.length = 0;
  secretWrites.length = 0;

  await configureProvider({
    secrets: {
      store: async (key, value) => {
        secretWrites.push({ key, value });
      },
    },
  });

  assert.strictEqual(validateConfigCalls, 1, 'Expected Copilot config validation to be invoked once');
  assert.deepStrictEqual(
    updates,
    [{ section: 'trident', key: 'ai.provider', value: 'copilot' }],
    'Expected Copilot selection to update only the active provider'
  );
  assert.deepStrictEqual(secretWrites, [], 'Expected Copilot flow to skip API key storage');
  assert.ok(
    infoMessages.includes('GitHub Copilot is configured and ready.'),
    'Expected a ready message for Copilot'
  );
  assert.deepStrictEqual(errorMessages, [], 'Expected no configuration errors');

  console.log('✅ Configure provider tests passed');
}

run().catch((err) => {
  console.error('❌ Configure provider tests failed');
  console.error(err);
  process.exit(1);
});
