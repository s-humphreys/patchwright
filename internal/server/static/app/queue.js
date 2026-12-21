import { GROUP_COLUMNS, groupFindings } from './groups.js';
import { apply, filterState, looksLikeVulnID, populate } from './filters.js';
import { renderCVEs } from './cves.js';
import { current as currentView } from './tabs.js';
import { writeURL } from './urlstate.js';
import { renderFreshness } from './panels.js';
import { S } from './state.js';
import { FINDING_COLUMNS, renderTable } from './table.js';
import { $, get } from './util.js';
import { ensureVulns, resetVulns } from './vulns.js';

export function renderFindings(rows) {
  // Grouped by default: one row per piece of work rather than per deployment. Both
  // counts are shown, because neither alone is the whole truth: the item count is what
  // there is to do, the finding count is what it covers.
  if (grouped()) {
    const groups = groupFindings(rows);
    S.groupRows = groups;
    $("#queueCount").textContent = countText(
      `${groups.length} item${groups.length === 1 ? "" : "s"} covering`, rows.length);
    renderTable("findings", GROUP_COLUMNS, groups);
    return;
  }
  // Cleared rather than left holding the last grouped render: state that describes
  // something no longer on screen is state something else will act on.
  S.groupRows = [];
  $("#queueCount").textContent = countText("", rows.length).trimStart();
  renderTable("findings", FINDING_COLUMNS, rows);
}

/** grouped reports whether the queue is collapsed to work items. */
export function grouped() {
  const el = /** @type {any} */ ($("#groupRows"));
  return !el || el.checked;
}

// Only "include suppressed" changes which findings the API returns; the other
// controls narrow the returned population locally.
export async function loadFindings() {
  const params = new URLSearchParams();
  if ($("#showSuppressed").checked) params.set("suppressed", "true");
  // Without the per-CVE arrays, which are 97% of this payload and none of what the
  // queue draws. The CVE view and the detail panels load them on demand; see vulns.js.
  params.set("vulns", "false");
  const d = await get("/api/v1/findings?" + params);
  S.queueRows = d.findings || [];
  S.ticketsByRepo = d.tickets;
  const stamp = d.assessment?.generated_at || null;
  if (stamp !== S.assessedAt) {
    // A different assessment: the CVEs loaded for the last one describe findings that
    // may no longer exist, and merging them into these would date the answer silently.
    S.assessedAt = stamp;
    resetVulns();
  }
  applyOwnerFilters();
  renderFreshness(d.assessment);
}

// applyOwnerFilters is the single entry point after any control changes: it records the
// state in the URL, works out what survives, refreshes the dropdowns against that, and
// re-renders whichever view is showing.
//
// Named for what it did originally; it now governs the whole page rather than the queue,
// which is the point of the change.
export function applyOwnerFilters() {
  writeURL();
  const st = filterState();
  S.filtered = apply(S.queueRows, st, null);
  populate(S.queueRows, st);
  renderCurrentView();
}

/**
 * renderCurrentView draws the visible view from the filtered set.
 *
 * Every view reads S.filtered, so switching tabs cannot show a differently-filtered
 * population - which is exactly what the CVE view used to do by rendering S.queueRows.
 */
export function renderCurrentView() {
  if (currentView() === "cves") {
    // The CVE view is the one thing on this page that genuinely needs every CVE, so
    // it is what triggers the load. Until it lands the table says so rather than
    // rendering an empty estate.
    //
    // Re-filtered rather than just repainted when it lands: a search for a CVE id was
    // applied before the ids were on the page, so it matched nothing.
    const state = ensureVulns(() => applyOwnerFilters());
    if (state !== "ready") {
      // An empty table would read as an estate with no CVEs, which is the one thing
      // this page exists not to say.
      showVulnWait(state, "#cves");
      return;
    }
    // The filter state goes in too: narrowing the FINDINGS is not enough here.
    // Picking the kev signal narrowed the queue to findings carrying a
    // known-exploited CVE and then listed every CVE on them, so a reader who asked
    // for KEV got nine thousand rows.
    const { groups, total } = renderCVEs(S.filtered, filterState());
    $("#queueCount").textContent = countText(
      `${groups.length} CVE${groups.length === 1 ? "" : "s"} across`, total);
    return;
  }
  // A CVE id can only be matched against per-CVE detail, which the queue is fetched
  // without. Loaded for that search alone: an ordinary one needs none of it.
  if (looksLikeVulnID(filterState().q)) {
    const state = ensureVulns(() => applyOwnerFilters());
    if (state !== "ready") {
      // Otherwise the empty table reads as "no image has this CVE".
      S.groupRows = [];
      showVulnWait(state, "#findings");
      return;
    }
  }
  renderFindings(S.filtered);
}

function showVulnWait(state, table) {
  $("#queueCount").textContent = state === "failed"
    ? `CVE detail could not be loaded: ${S.vulnError}`
    : "loading CVE detail\u2026";
  $(`${table} tbody`).innerHTML = "";
}

// countText says how much of the estate the number describes, and only mentions the
// total when filtering is actually narrowing it.
function countText(prefix, shown) {
  const all = S.queueRows.length;
  const st = filterState();
  const hidden = st.fixable ? apply(S.queueRows, st, "fixable").length - S.filtered.length : 0;
  const count = shown === all
    ? `${prefix} ${shown} findings`
    : `${prefix} ${shown} of ${all} findings`;
  return hidden > 0 ? `${count} · ${hidden} finding${hidden === 1 ? "" : "s"} without a fix hidden` : count;
}

// populateOwnerFilters refreshes the dropdowns against the current control state. Kept as
// a named export because it is the step that has to happen after new findings arrive and
// before anything reads the controls.
export function populateOwnerFilters(rows) {
  populate(rows || S.queueRows, filterState());
}

// Pending ticket actions.
//
// The page showed which findings had tickets but nothing about writes waiting to
// happen, so an imminent rewrite or close was invisible unless someone read the logs.
// A service about to change a tracker should say so where people are looking.
//
// Read-only by design: there is no apply button. A POST that writes to Jira should
// not be one stray click away from a dashboard behind a shared token.
// What each action does, in words somebody who did not build this would use. The kind
// itself ("note-done", "extend") is internal vocabulary: useful for matching a row to a
// log line, which is why it stays in the hover, but meaningless as a column.
