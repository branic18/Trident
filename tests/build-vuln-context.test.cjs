const assert = require('assert');

const { buildVulnContext, buildVulnContextSync } = require('../out/goose/buildVulnContext');

async function run() {
  const syncContext = buildVulnContextSync({
    vulnId: 'demo-vuln',
    pkgName: 'demo-pkg',
    pkgVersion: '1.2.3',
    npmSeverity: 'high',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweIds: ['CWE-79'],
    cweNames: ['Cross-site scripting'],
    githubAdvisoryId: 'GHSA-demo',
    githubSummary: 'Proof of concept exploit published for demo-pkg <script>alert(1)</script>',
    githubUrl: 'https://example.com/advisory',
    paths: [['demo-pkg'], ['root', 'nested', 'demo-pkg']],
    usedInFiles: ['src/app.ts', 'tests/app.spec.ts'],
    environment: 'prod',
    projectType: 'web-app',
    fixInfo: { type: 'auto', name: 'demo-pkg', version: '1.2.4', isSemVerMajor: false, resolvesCount: 1 },
    codeSnippet: {
      filePath: 'src/app.ts',
      startLine: 10,
      endLine: 20,
      before: 'import demo from "demo-pkg";',
    },
  });

  assert.strictEqual(syncContext.isDirectDependency, true, 'Expected direct dependency flag to be inferred');
  assert.strictEqual(syncContext.dependencyDepth, 1, 'Expected the shortest dependency path to define depth');
  assert.ok(syncContext.publicExploitSignal, 'Expected public exploit signal to be inferred');
  assert.strictEqual(syncContext.publicExploitSignal.hasPublicPoC, true, 'Expected public exploit signal to be detected');
  assert.ok(
    syncContext.publicExploitSignal.evidence[0].includes('Proof of concept exploit published'),
    'Expected exploit evidence to preserve the advisory signal'
  );
  assert.ok(
    !syncContext.publicExploitSignal.evidence[0].includes('<script>'),
    'Expected exploit evidence to be sanitized'
  );
  assert.strictEqual(syncContext.securityBoundary?.kind, 'prod-exposed', 'Expected prod exposure for source usage');

  const asyncContext = await buildVulnContext({
    vulnId: 'demo-vuln-2',
    pkgName: 'demo-pkg',
    pkgVersion: '1.2.3',
    npmSeverity: 'moderate',
    cvssScore: 6.5,
    cvssVector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N',
    cweIds: ['CWE-94'],
    cweNames: ['Code Injection'],
    githubAdvisoryId: 'GHSA-demo-2',
    githubSummary: 'No public exploit signal detected',
    githubUrl: 'https://example.com/advisory-2',
    paths: [['demo-pkg']],
    usedInFiles: ['tests/app.spec.ts'],
    environment: 'dev',
    projectType: 'cli-tool',
    projectRoot: undefined,
    fixInfo: { type: 'manual', name: 'demo-pkg', version: '1.2.4', isSemVerMajor: false, resolvesCount: 1 },
    codeSnippet: undefined,
  });

  assert.strictEqual(asyncContext.isDirectDependency, true, 'Expected async builder to infer direct dependency');
  assert.strictEqual(asyncContext.dependencyDepth, 1, 'Expected async builder to infer chain depth');
  assert.strictEqual(asyncContext.publicExploitSignal, undefined, 'Expected no exploit signal when no keywords are present');
  assert.strictEqual(asyncContext.securityBoundary?.kind, 'dev-only', 'Expected dev-only boundary from dev environment');

  console.log('✅ Build vuln context tests passed');
}

run().catch((err) => {
  console.error('❌ Build vuln context tests failed');
  console.error(err);
  process.exit(1);
});
