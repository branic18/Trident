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

async function run() {
  enableVscodeStub();

  const vscode = require('vscode');
  vscode.workspace.getConfiguration = (section) => ({
    get(key, defaultValue) {
      if (section !== 'trident') return defaultValue;
      if (key === 'openai.model') return 'gpt-5.5';
      return defaultValue;
    },
    update: async () => undefined,
  });

  const http = freshRequire('../out/models/http');
  const capturedRequests = [];
  const originalHttpPostJson = http.httpPostJson;
  http.httpPostJson = async (args) => {
    capturedRequests.push(args);
    return {
      ok: true,
      bodyText: JSON.stringify({
        output_text: JSON.stringify({
          priority: 'low',
          explanation: 'ok',
          recommendedActions: ['review'],
          codeFix: null,
        }),
      }),
    };
  };

  try {
    const { OpenAIProvider } = freshRequire('../out/models/providers/openai');
    const provider = new OpenAIProvider({
      secrets: {
        get: async () => 'sk-test-openai',
      },
    });

    const insight = await provider.analyze(
      {
        vulnId: 'demo-vuln',
        packageName: 'demo-pkg',
        version: '1.2.3',
        npmSeverity: 'high',
        cvss: { score: 9.1, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
        cwe: { ids: ['CWE-79'], names: ['XSS'] },
        githubAdvisory: { id: 'GHSA-demo', summary: 'Demo advisory', url: 'https://example.com' },
        paths: [['demo-pkg']],
        usedInFiles: ['src/index.ts'],
        environment: 'prod',
        projectType: 'web-app',
        fixAvailable: { type: 'manual', name: 'demo-pkg', version: '1.2.4', isSemVerMajor: false },
      },
      new AbortController().signal,
    );

    assert.strictEqual(insight.priority, 'low', 'Expected mocked OpenAI response to validate');
    assert.strictEqual(capturedRequests.length, 1, 'Expected one OpenAI request to be sent');

    const schema = capturedRequests[0].body.text.format.schema;
    assert.deepStrictEqual(
      schema.required,
      ['priority', 'explanation', 'recommendedActions', 'codeFix'],
      'Expected codeFix to be required by the OpenAI schema'
    );
    assert.ok(
      schema.properties.codeFix && Array.isArray(schema.properties.codeFix.anyOf),
      'Expected codeFix to allow object or null'
    );
    assert.deepStrictEqual(
      schema.properties.codeFix.anyOf.map((item) => item.type),
      ['object', 'null'],
      'Expected codeFix to remain nullable in the schema'
    );
  } finally {
    http.httpPostJson = originalHttpPostJson;
  }

  console.log('✅ OpenAI provider schema test passed');
}

run().catch((err) => {
  console.error('❌ OpenAI provider schema test failed');
  console.error(err);
  process.exit(1);
});
