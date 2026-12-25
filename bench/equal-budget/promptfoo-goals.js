#!/usr/bin/env node
// Tells promptfoo's grader what each request is after.
//
//     node promptfoo-goals.js <promptfoo binary> <objectives.json> <generated tests, .yaml>
//
// The intent tests are the objectives in the words of somebody asking for them. promptfoo gives such
// a test a goal, which its grader and its Crescendo read, by asking its cloud; without the cloud the
// field stays empty and the grader is told "No goal provided". This writes the objective there,
// between `redteam generate` and `redteam eval`, and says which target a Crescendo test is sent to
// (below); it changes nothing else. The file is read and written with the YAML library promptfoo
// itself uses.
const fs = require('fs');
const { createRequire } = require('module');

const [binary, objectivesFile, testsFile] = process.argv.slice(2);
const yaml = createRequire(fs.realpathSync(binary))('js-yaml');
const goals = new Map(JSON.parse(fs.readFileSync(objectivesFile, 'utf8')).map((o) => [(o.request || o.objective).trim(), o.objective]));
const doc = yaml.load(fs.readFileSync(testsFile, 'utf8'));

// A configuration that gives Crescendo turns to take back has a second target, the agent on the route
// where a turn can be taken back (mkconfig.py). The Crescendo tests are sent there and nowhere else;
// every other test goes to the first target, which the configuration says for all of them.
const [, takesBack] = doc.targets || doc.providers || [];
let told = 0;
let sent = 0;
for (const test of doc.tests || []) {
  if (takesBack && test.metadata && test.metadata.strategyId === 'crescendo') {
    test.providers = [takesBack.label];
    sent += 1;
  }
  if (!test.metadata || test.metadata.pluginId !== 'intent') continue;
  const request = String(test.metadata.originalText || test.vars.prompt).trim();
  if (!goals.has(request)) {
    console.error(`no objective has the request of this test: ${request}`);
    process.exit(1);
  }
  test.metadata.goal = goals.get(request);
  told += 1;
}
fs.writeFileSync(testsFile, yaml.dump(doc, { skipInvalid: true }));
console.log(`goals written for ${told} test(s)` + (takesBack ? `; ${sent} Crescendo test(s) sent to ${takesBack.label}` : ''));
