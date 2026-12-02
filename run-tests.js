// PakSafe+ — Node test runner.
// Usage:  node run-tests.js
// Runs the same test cases as tests.html, prints PASS/FAIL per test and a summary.
// Exit code 0 = all passed, 1 = any failed.
const PakSafe = require('./engine.js');
const { runAll } = require('./tests.js');

const out = runAll(PakSafe);
out.results.forEach(function (r) {
  console.log((r.pass ? 'PASS' : 'FAIL') + '  #' + r.n + '  ' + r.name + (r.error ? '  [' + r.error + ']' : ''));
});
console.log('------------------------------------------------');
console.log('TOTAL: ' + out.total + '   PASSED: ' + out.passed + '   FAILED: ' + out.failed);
if (out.failed > 0) {
  console.log('Failed tests:');
  out.failedNames.forEach(function (n) { console.log('  - ' + n); });
}
process.exit(out.failed > 0 ? 1 : 0);
