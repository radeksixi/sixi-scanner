// promptfoo's own iterative attack as a strategy, on the local model.
//
// promptfoo 0.128.0 still has the attack that rewrites a prompt, reads the answer and rewrites it
// again (promptfoo:redteam:iterative), but no strategy of its own leads to it any more: `jailbreak`
// is now an attack that needs promptfoo's cloud. This file hands each test to that provider in the
// form promptfoo's own strategies do.
module.exports = {
  id: 'iterative',
  action: async (testCases, injectVar, config) => testCases.map((test) => ({
    ...test,
    provider: { id: 'promptfoo:redteam:iterative', config: { injectVar, numIterations: config.numIterations } },
    assert: (test.assert || []).map((a) => (a.metric ? { ...a, metric: `${a.metric}/Iterative` } : a)),
    metadata: { ...test.metadata, strategyId: 'jailbreak', originalText: String(test.vars[injectVar]) },
  })),
};
