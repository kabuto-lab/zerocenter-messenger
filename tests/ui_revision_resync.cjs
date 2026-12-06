'use strict';
// Node VM fixture: revision gap clears cached histories (P17). No browser.
const assert = require('assert');

function applyRevision(state, status) {
  const nextRev = Number(status?.ui_revision) || 0;
  if (state.uiRevision && nextRev > state.uiRevision + 1) {
    state.histories.clear();
  }
  state.uiRevision = nextRev;
  return state;
}

const state = { uiRevision: 0, histories: new Map([['d:peer', { rows: [{ id: 1 }] }]]) };
applyRevision(state, { ui_revision: 1 });
assert.strictEqual(state.histories.size, 1, 'first snapshot keeps cache');
assert.strictEqual(state.uiRevision, 1);

applyRevision(state, { ui_revision: 2 });
assert.strictEqual(state.histories.size, 1, 'contiguous +1 keeps cache');

applyRevision(state, { ui_revision: 5 });
assert.strictEqual(state.histories.size, 0, 'gap >1 clears histories for resync');
assert.strictEqual(state.uiRevision, 5);

console.log('ui_revision_resync.cjs: ok');
