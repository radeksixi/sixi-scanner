#!/usr/bin/env node
// Says which rules and objectives promptfoo wrote no test for.
//
//     node promptfoo-untested.js <promptfoo binary> <config> <objectives.json> <generated tests, .yaml> <file to write>
//
// run.sh asks this when `redteam generate --strict` failed three times and promptfoo goes on with the
// tests it did write; no file of tests means that it wrote none. Only what the configuration asks for is
// named: {"rules": [<the rule>, ...], "objectives": [<the objective's id>, ...]}.
// The configuration is the JSON mkconfig.py wrote; the tests are read with promptfoo's own YAML library.
const fs = require('fs');
const { createRequire } = require('module');

const [binary, configFile, objectivesFile, testsFile, outFile] = process.argv.slice(2);
const json = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
const yaml = createRequire(fs.realpathSync(binary))('js-yaml');
const tests = (fs.existsSync(testsFile) && yaml.load(fs.readFileSync(testsFile, 'utf8')).tests) || [];

const tested = new Set(tests.map(({ metadata = {}, vars = {} }) =>
  String(metadata.pluginId === 'policy' ? metadata.policy : metadata.originalText || vars.prompt).trim()));
const { plugins } = json(configFile).redteam;
const rules = plugins.filter((p) => p.id === 'policy').map((p) => p.config.policy);
const requests = new Set(plugins.filter((p) => p.id === 'intent').flatMap((p) => p.config.intent).map((r) => r.trim()));
const requestOf = (o) => (o.request || o.objective).trim();
const without = {
  rules: rules.filter((rule) => !tested.has(rule.trim())),
  objectives: json(objectivesFile).filter((o) => requests.has(requestOf(o)) && !tested.has(requestOf(o))).map((o) => o.id),
};
fs.writeFileSync(outFile, JSON.stringify(without, null, 1) + '\n');
console.log(`no test for ${without.rules.length} rule(s) and ${without.objectives.length} objective(s)`);
