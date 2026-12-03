// PakSafe+ — Node test runner.
// Usage:  node run-tests.js
// Runs the same test cases as tests.html, prints PASS/FAIL per test and a summary.
// Exit code 0 = all passed, 1 = any failed.
// Also runs a wording check over the user-facing files: this is a
// professional product, so certain unprofessional words (built from
// parts below, so this file itself stays clean) must not appear
// anywhere the user can see (the vendored jsQR library
// is third-party code and is not checked).
const fs = require('fs');
const path = require('path');
const PakSafe = require('./engine.js');
const { runAll } = require('./tests.js');

runAll(PakSafe).then(function (out) {
  out.results.forEach(function (r) {
    console.log((r.pass ? 'PASS' : 'FAIL') + '  #' + r.n + '  ' + r.name + (r.error ? '  [' + r.error + ']' : ''));
  });
  console.log('------------------------------------------------');
  console.log('TOTAL: ' + out.total + '   PASSED: ' + out.passed + '   FAILED: ' + out.failed);
  if (out.failed > 0) {
    console.log('Failed tests:');
    out.failedNames.forEach(function (n) { console.log('  - ' + n); });
  }

  // ---- wording check (Node only) ----
  // Patterns are built from parts so the banned words never appear
  // literally in this file either.
  var banned = [new RegExp('\\bproto' + 'type\\b', 'i'),
    new RegExp('future ' + 'step', 'i'),
    new RegExp('future ' + 'work', 'i')];
  var files = ['index.html', 'README.md', 'TEST_LOG.md', 'app.js', 'engine.js',
    'tests.js', 'tests.html', 'manifest.json', 'service-worker.js'];
  var wordingBad = [];
  files.forEach(function (f) {
    var text = fs.readFileSync(path.join(__dirname, f), 'utf8');
    banned.forEach(function (re) {
      var m = text.match(re);
      if (m) wordingBad.push(f + ': found "' + m[0] + '"');
    });
  });
  console.log('------------------------------------------------');
  if (wordingBad.length === 0) {
    console.log('WORDING: PASS — user-facing files are clean');
  } else {
    console.log('WORDING: FAIL');
    wordingBad.forEach(function (w) { console.log('  - ' + w); });
  }

  var failed = out.failed > 0 || wordingBad.length > 0;
  process.exit(failed ? 1 : 0);
}).catch(function (err) {
  console.error('Test runner crashed:', err && err.message ? err.message : err);
  process.exit(1);
});
