// The page does not use the term "actionable", but policy still records its reasons
// in the API's own wording. Both reason shapes must be translated wherever a reason
// reaches the page: the queue cell, the hover text and the detail panel.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: 'http://x/' });
globalThis.document = dom.window.document;
globalThis.window = dom.window;
globalThis.location = dom.window.location;
globalThis.history = dom.window.history;

const { policyReason } = await import('./util.js');
const { ruleName } = await import('./cells.js');

test('policy reasons are reworded for the page', () => {
  assert.equal(policyReason('matched actionable rule "urgent"'), 'matched policy rule "urgent"');
  assert.equal(policyReason('no actionable rule matched'), 'no policy rule matched');
  assert.equal(policyReason('suppressed by rule "x"'), 'suppressed by rule "x"');
  assert.equal(policyReason(undefined), '');
});

test('the rule cell never shows the API wording', () => {
  assert.equal(ruleName({ reasons: ['matched actionable rule "urgent"'] }), 'urgent');
  assert.equal(ruleName({ reasons: ['no actionable rule matched'] }), 'no policy rule matched');
  assert.equal(ruleName({ reasons: [] }), 'no rule matched');
});
