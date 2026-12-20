// Exposure operations dashboard: reads GET /summary and GET /exposures with the ops token
// (sent only in the Authorization header) and shows them. Nothing of the fleet is shown
// before a successful open, or while an error is shown.
"use strict";

(() => {
  const ROWS = 50;
  const SUMMARY = {
    day: "summary-day",
    open_exposures: "summary-open-exposures",
    overdue: "summary-overdue",
    exploited_open: "summary-exploited-open",
    risk: "summary-risk",
  };
  const MESSAGES = {
    401: "That token is not recognised. Paste the operations token and open again.",
    403: "That token is not the operations token. Only operations can open the dashboard.",
  };

  const byId = (id) => document.getElementById(id);
  const form = byId("access");
  const tokenInput = byId("token");
  const ecosystemSelect = byId("ecosystem");
  const refreshButton = byId("refresh");
  const status = byId("status");
  const errorBox = byId("error");
  const fleet = byId("fleet");
  const rows = byId("exposures");
  const empty = byId("empty");
  const count = byId("exposure-count");

  let openedToken = null;   // the token of the last open; refresh and the filter reuse it
  let sequence = 0;         // only the latest read may change the page

  class ReadError extends Error {}

  // JSON with integers kept as written, so large values stay exact decimal integers.
  function parseExact(text) {
    return JSON.parse(text, (key, value, context) =>
      typeof value === "number" && context && typeof context.source === "string"
        ? context.source : value);
  }

  async function read(path, token) {
    let response;
    try {
      response = await fetch(path, {
        headers: { Authorization: `Bearer ${token}` },
        cache: "no-store",
      });
    } catch (failure) {
      throw new ReadError("The service could not be reached. Check the connection and refresh.");
    }
    if (!response.ok) {
      throw new ReadError(MESSAGES[response.status] ||
        `The service answered ${response.status}. Try again in a moment.`);
    }
    try {
      return parseExact(await response.text());
    } catch (failure) {
      throw new ReadError("The service sent an answer the dashboard cannot read.");
    }
  }

  function exposuresPath() {
    const query = new URLSearchParams({ limit: String(ROWS) });
    if (ecosystemSelect.value) query.set("ecosystem", ecosystemSelect.value);
    return `/exposures?${query}`;
  }

  function stateOf(exposure) {
    if (exposure.exploited === true) return "exploited";
    if (exposure.overdue === true) return "overdue";
    return "open";
  }

  function cell(row, testId, text, label) {
    const td = document.createElement("td");
    td.dataset.label = label;
    const value = document.createElement("span");
    if (testId) value.dataset.testid = testId;
    value.textContent = String(text);
    td.append(value);
    row.append(td);
    return value;
  }

  function exposureRow(exposure) {
    const id = `exposure-${exposure.deployment_id}/${exposure.advisory_id}`;
    const row = document.createElement("tr");
    row.dataset.testid = id;
    cell(row, null, exposure.deployment_id, "Deployment");
    cell(row, null, exposure.advisory_id, "Advisory");
    cell(row, `${id}-package`, `${exposure.ecosystem} ${exposure.package}`, "Package");
    cell(row, `${id}-version`, exposure.version, "Version");
    const via = Array.isArray(exposure.via) && exposure.via.length ? exposure.via.join(", ") : "—";
    cell(row, `${id}-via`, via, "Via");
    cell(row, `${id}-due`, exposure.fix_by, "Fix by");
    const state = stateOf(exposure);
    const badge = cell(row, `${id}-state`, state, "State");
    badge.className = `badge badge-${state}`;
    return row;
  }

  function clearFleet() {
    fleet.hidden = true;
    for (const id of Object.values(SUMMARY)) byId(id).textContent = "";
    rows.replaceChildren();
    empty.hidden = true;
    count.textContent = "";
  }

  function showFleet(summary, listed) {
    for (const [field, id] of Object.entries(SUMMARY)) byId(id).textContent = String(summary[field]);
    const exposures = Array.isArray(listed.exposures) ? listed.exposures.slice(0, ROWS) : [];
    rows.replaceChildren(...exposures.map(exposureRow));
    empty.hidden = exposures.length > 0;
    const filter = ecosystemSelect.value ? ` in ${ecosystemSelect.value}` : "";
    count.textContent = exposures.length === 0 ? "" :
      `Showing ${exposures.length}${listed.has_more ? " (the first 50)" : ""}${filter}`;
    errorBox.hidden = true;
    errorBox.textContent = "";
    fleet.hidden = false;
  }

  function showError(message) {
    clearFleet();
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  async function load(token) {
    const mine = ++sequence;
    status.textContent = "Loading…";
    document.body.classList.add("busy");
    try {
      const [summary, listed] = await Promise.all([
        read("/summary", token), read(exposuresPath(), token)]);
      if (mine !== sequence) return;
      showFleet(summary, listed);
      status.textContent = `Updated for day ${summary.day}.`;
    } catch (failure) {
      if (mine !== sequence) return;
      showError(failure instanceof ReadError ? failure.message :
        "Something went wrong while reading the fleet.");
      status.textContent = "";
    } finally {
      if (mine === sequence) document.body.classList.remove("busy");
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    openedToken = tokenInput.value;
    load(openedToken);
  });

  refreshButton.addEventListener("click", () => {
    if (openedToken === null) {
      openedToken = tokenInput.value;
    }
    load(openedToken);
  });

  ecosystemSelect.addEventListener("change", () => {
    if (openedToken !== null) load(openedToken);
  });
})();
