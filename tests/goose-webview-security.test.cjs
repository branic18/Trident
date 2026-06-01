const assert = require('assert');
const fs = require('fs');
const path = require('path');

function run() {
  const extensionPath = path.join(__dirname, '..', 'out', 'extension.js');
  const contents = fs.readFileSync(extensionPath, 'utf8');

  assert.ok(
    contents.includes('Content-Security-Policy'),
    'Expected CSP meta tag in webview content'
  );
  assert.ok(
    contents.includes("nonce-"),
    'Expected CSP nonce usage in webview content'
  );
  assert.ok(
    contents.includes('AI Security Analysis'),
    'Expected generic AI analysis header in webview content'
  );
  assert.ok(
    contents.includes('Was this analysis helpful?'),
    'Expected generic feedback prompt text'
  );
  assert.ok(
    contents.includes('AI Analysis Unavailable'),
    'Expected generic analysis error state in webview content'
  );

  console.log('✅ AI webview security tests passed');
}

try {
  run();
} catch (err) {
  console.error('❌ AI webview security tests failed');
  console.error(err);
  process.exit(1);
}
