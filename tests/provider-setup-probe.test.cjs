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

async function run() {
  enableVscodeStub();

  const vscode = require('vscode');
  const messages = [];
  const updates = [];
  const secretWrites = [];
  let selectedProvider = { label: 'OpenAI', provider: 'openai' };
  let probeCalls = 0;

  vscode.workspace.getConfiguration = (section) => ({
    get(key, defaultValue) {
      if (section !== 'trident') return defaultValue;
      if (key === 'ai.provider') return 'claude';
      if (key === 'claude.model') return 'claude-opus-4-8';
      if (key === 'openai.model') return 'gpt-5.5';
      return defaultValue;
    },
    update: async (key, value) => {
      updates.push({ section, key, value });
    },
  });

  vscode.window.showQuickPick = async (items, options) => {
    if (options && options.title === 'Configure AI Provider') {
      return selectedProvider;
    }
    return items[0];
  };
  vscode.window.showInputBox = async (options) => {
    if (options && /API Key/i.test(options.title || '')) {
      return 'sk-test-key';
    }
    return undefined;
  };
  vscode.window.showInformationMessage = async (message) => {
    messages.push(message);
    return undefined;
  };
  vscode.window.showErrorMessage = async (message) => {
    messages.push(message);
    return undefined;
  };

  const factory = freshRequire('../out/models/providers/factory');
  const originalCreateProvider = factory.createProvider;
  factory.createProvider = (type) => ({
    type,
    validateConfig: async () => undefined,
    probeConnection: async () => {
      probeCalls += 1;
    },
    getCacheKey: () => 'probe-model',
    analyze: async () => ({
      priority: 'low',
      explanation: 'ok',
      recommendedActions: ['review'],
    }),
  });

  const { configureProvider } = freshRequire('../out/models/configureProvider');
  await configureProvider({
    secrets: {
      get: async () => undefined,
      store: async (key, value) => {
        secretWrites.push({ key, value });
      },
    },
  });

  assert.deepStrictEqual(
    secretWrites,
    [{ key: 'trident.openai.apiKey', value: 'sk-test-key' }],
    'Expected OpenAI key to be stored before probe'
  );
  assert.ok(
    messages.includes('OpenAI configuration saved and verified.'),
    'Expected a success message after probe-backed configuration'
  );
  assert.deepStrictEqual(
    updates,
    [
      { section: 'trident', key: 'openai.model', value: 'gpt-5.5' },
      { section: 'trident', key: 'ai.provider', value: 'openai' },
    ],
    'Expected OpenAI setup to update the model and active provider'
  );
  assert.strictEqual(probeCalls, 1, 'Expected a live OpenAI probe during configuration');
  factory.createProvider = originalCreateProvider;

  console.log('✅ Provider setup probe tests passed');
}

run().catch((err) => {
  console.error('❌ Provider setup probe tests failed');
  console.error(err);
  process.exit(1);
});
