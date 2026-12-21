import { test } from 'node:test';
import assert from 'node:assert/strict';
import { JSDOM } from 'jsdom';

const dom = new JSDOM(`<!doctype html><body>
  <input id="onlyFixable" type="checkbox" checked>
  <input id="groupRows" type="checkbox" checked>
  <input id="search">
  <button id="tabQueue" aria-selected="true"></button>
  <button id="tabCVEs" aria-selected="false"></button>
  <details id="fixFilter"><div class="ms-menu"></div></details>
  <span id="queueCount"></span>
  <table id="findings"><thead><tr></tr></thead><tbody></tbody></table>
</body>`, { url: 'http://x/' });
globalThis.document = dom.window.document;
globalThis.window = dom.window;
globalThis.location = dom.window.location;
globalThis.history = dom.window.history;

const { applyOwnerFilters } = await import('./queue.js');
const { S } = await import('./state.js');

const finding = (name, upgrade) => ({
  image: `reg/${name}:1`, repository: name, owner: { class: 'product', team: 'orders' },
  counts: {}, signals: [], remediation_checked: true, upgrade,
});

test('hidden note counts findings passing every other filter in both queue modes', () => {
  S.queueRows = [
    finding('fixed', { kind: 'base', resolved: true, available: true, actionable: true }),
    finding('stuck', { kind: 'base', resolved: true, available: false }),
    finding('unknown', { kind: 'base', resolved: false }),
  ];
  applyOwnerFilters();
  assert.match(document.querySelector('#queueCount').textContent, /2 findings without a fix hidden/);
  document.querySelector('#groupRows').checked = false;
  applyOwnerFilters();
  assert.match(document.querySelector('#queueCount').textContent, /2 findings without a fix hidden/);
  document.querySelector('#search').value = 'stuck';
  applyOwnerFilters();
  assert.match(document.querySelector('#queueCount').textContent, /1 finding without a fix hidden/);
  document.querySelector('#onlyFixable').checked = false;
  document.querySelector('#search').value = '';
  applyOwnerFilters();
  assert.equal(S.filtered.length, 3);
  assert.doesNotMatch(document.querySelector('#queueCount').textContent, /hidden/);
});

test('the hidden count respects the fix facet', () => {
  document.querySelector('#onlyFixable').checked = true;
  const menu = document.querySelector('#fixFilter .ms-menu');
  menu.innerHTML = '<input type="checkbox" value="none" checked>';
  applyOwnerFilters();
  assert.match(document.querySelector('#queueCount').textContent, /1 finding without a fix hidden/);
});
