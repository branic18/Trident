const assert = require('assert');
const Module = require('module');

function enableVscodeStub() {
  process.env.NODE_PATH = __dirname;
  Module._initPaths();
}

function freshRequire(modulePath) {
  delete require.cache[require.resolve(modulePath)];
  return require(modulePath);
}

async function testHttpPostJsonForwardsAbortSignal() {
  const http = freshRequire('../out/models/http');
  const originalFetch = global.fetch;
  let forwardedSignal = null;

  global.fetch = (url, init = {}) => {
    forwardedSignal = init.signal || null;
    return new Promise((resolve, reject) => {
      if (init.signal) {
        init.signal.addEventListener('abort', () => reject(new Error('Aborted')), { once: true });
      }
      // Keep the promise pending until abort is triggered.
      void url;
      void resolve;
    });
  };

  const controller = new AbortController();
  const promise = http.httpPostJson({
    url: 'https://example.com/analysis',
    headers: { 'x-test': '1' },
    body: { hello: 'world' },
    signal: controller.signal,
  });

  controller.abort();

  await assert.rejects(promise, /Aborted/);
  assert.strictEqual(forwardedSignal, controller.signal, 'Expected AbortSignal to be forwarded to fetch');

  global.fetch = originalFetch;
}

async function testAnalyzeWithProviderPropagatesAbortAndDoesNotCacheIt() {
  enableVscodeStub();

  const factory = freshRequire('../out/models/providers/factory');
  const context = {
    packageName: 'demo-pkg',
    version: '1.0.0',
    npmSeverity: 'high',
    cvss: { score: 7.5, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
    usedInFiles: [],
    fixAvailable: { type: 'none' },
    paths: [],
  };

  let analyzeCalls = 0;
  const provider = {
    type: 'openai',
    validateConfig: async () => undefined,
    getCacheKey: () => 'demo-model',
    analyze: async (_context, signal) => {
      analyzeCalls += 1;
      if (analyzeCalls === 1) {
        return await new Promise((_, reject) => {
          if (signal.aborted) {
            reject(new Error('Aborted'));
            return;
          }
          signal.addEventListener('abort', () => reject(new Error('Aborted')), { once: true });
        });
      }
      return {
        priority: 'low',
        explanation: 'ok',
        recommendedActions: ['review'],
      };
    },
  };

  const controller = new AbortController();
  const firstPromise = factory.analyzeWithProvider(provider, context, controller.signal);
  controller.abort();
  await assert.rejects(firstPromise, /Aborted/);

  const secondResult = await factory.analyzeWithProvider(provider, context, new AbortController().signal);
  assert.strictEqual(analyzeCalls, 2, 'Expected aborted analysis not to be cached');
  assert.strictEqual(secondResult.priority, 'low');
}

async function run() {
  await testHttpPostJsonForwardsAbortSignal();
  await testAnalyzeWithProviderPropagatesAbortAndDoesNotCacheIt();
  console.log('✅ Connection path tests passed');
}

run().catch((err) => {
  console.error('❌ Connection path tests failed');
  console.error(err);
  process.exit(1);
});
