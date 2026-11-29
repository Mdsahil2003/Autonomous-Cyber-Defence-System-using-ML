const el = id => document.getElementById(id);
const dialog = el("incident-dialog");
const form = el("incident-review-form");
const pageSize = 15;
let offset = 0;
let queueRequest = 0;
let detailRequest = 0;
let account;
let families = new Map();
let selected;
let trigger;

function node(tag, text, className) {
  const item = document.createElement(tag);
  item.textContent = text;
  if (className) item.className = className;
  return item;
}

async function api(path, body) {
  const response = await fetch("/soc/api" + path, {
    method: body ? "POST" : "GET",
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal: AbortSignal.timeout(12000),
  });
  const data = await response.json();
  if (!response.ok) throw Object.assign(new Error(data.error || "Request failed."), { status: response.status });
  return data;
}

function errorAt(id, message = "") {
  const element = el(id);
  element.textContent = message;
  element.hidden = !message;
}

const display = value => String(value ?? "").replaceAll("_", " ");
const timestamp = value => value ? new Date(value).toLocaleString() : "No receipt yet";
const chip = (value, verified = false) => node("span", value, "coverage-chip" + (verified ? " verified" : ""));

function renderCoverage(data) {
  families = new Map(data.families.map(entry => [entry.rule, entry.family]));
  el("family-count").textContent = data.families.length;
  el("fixture-count").textContent = data.families.filter(entry => entry.fixture_verified).length;
  el("representative-count").textContent = data.families.filter(entry => entry.representative_verified).length;
  el("connected-count").textContent = data.sources.filter(entry => entry.connection_status === "connected").length;
  const ruleSelect = el("incident-rule");
  const previousFilter = ruleSelect.value;
  ruleSelect.replaceChildren(new Option("All detections", ""));
  for (const entry of data.families) ruleSelect.append(new Option(entry.family, entry.rule));
  ruleSelect.value = families.has(previousFilter) ? previousFilter : "";
  el("coverage-families").replaceChildren(...data.families.map(entry => {
    const card = node("article", "", "family-card");
    const dependency = entry.live_dependency;
    const availability = {
      ready: "Live source ready", unconfigured: "No live source configured",
      unavailable: "Live source unavailable", partial: "Some live sources unavailable",
    };
    card.append(
      node("h3", entry.family),
      chip(entry.fixture_verified ? "Fixture verified" : "Fixture pending", entry.fixture_verified),
      chip(entry.representative_verified ? "Representative verified" : "Representative pending", entry.representative_verified),
      node("p", display(entry.source) + " · " + entry.required_fields.join(", ")),
      chip(availability[dependency.status], dependency.status === "ready"),
      node("p", "Blind spot: " + entry.blind_spot),
    );
    if (dependency.missing_sources.length) {
      card.append(node("p", "Awaiting or stale: " + dependency.missing_sources.join(", ")));
    }
    return card;
  }));
  el("source-status").textContent = data.sources.length ? "" : "No configured or replayed sources.";
  el("source-rows").replaceChildren(...data.sources.map(source => {
    const row = node("li");
    row.append(
      node("strong", source.source),
      node("div", display(source.type) + " · " + ("Last received: " + timestamp(source.last_seen)), "muted"),
      chip(display(source.connection_status), source.connection_status === "connected"),
    );
    return row;
  }));
}

async function loadIncidents() {
  const requestId = ++queueRequest;
  const query = new URLSearchParams({
    limit: pageSize, offset, rule: el("incident-rule").value, mode: el("incident-mode").value,
  });
  el("incident-status").textContent = "Loading incidents…";
  el("incident-prev").disabled = true;
  el("incident-next").disabled = true;
  el("incident-rows").replaceChildren();
  try {
    const data = await api("/incidents?" + query);
    if (requestId !== queueRequest) return;
    el("incident-status").textContent = data.total ? "" : "No incidents match these filters.";
    el("incident-total").textContent = data.total + (data.total === 1 ? " incident" : " incidents");
    el("incident-prev").disabled = offset === 0;
    el("incident-next").disabled = offset + pageSize >= data.total;
    el("incident-rows").replaceChildren(...data.incidents.map(item => {
      const row = node("li");
      const button = node("button", "", "incident-open");
      button.type = "button";
      button.append(
        node("strong", families.get(item.rule) ?? display(item.rule)),
        node("span", item.entity + " · " + item.source),
        node("small", display(item.mode) + " · " + item.evidence_count + " evidence · " + display(item.review_status)),
      );
      button.addEventListener("click", () => {
        selected = item.id;
        trigger = button;
        form.reset();
        dialog.showModal();
        void loadDetail(item.id);
      });
      row.append(button);
      return row;
    }));
  } catch (error) {
    if (requestId === queueRequest) el("incident-status").textContent = error.message;
  }
}

async function loadDetail(id) {
  const requestId = ++detailRequest;
  errorAt("detail-error");
  el("incident-detail").hidden = true;
  el("detail-status").textContent = "Loading incident…";
  try {
    const item = await api("/incidents/" + id);
    if (requestId !== detailRequest || !dialog.open) return;
    el("incident-title").textContent = families.get(item.rule) ?? display(item.rule);
    el("incident-reason").textContent = item.reason;
    el("incident-review-status").textContent = "Review: " + display(item.review_status);
    el("evidence-count").textContent = "Showing " + item.evidence.length + " of " + item.evidence_count + " supporting observations";
    el("incident-evidence").replaceChildren(...item.evidence.map(event => {
      const row = node("li");
      const details = node("details");
      details.append(
        node("summary", event.source + " · " + event.event_id + " · " + timestamp(event.observed_at)),
        node("pre", JSON.stringify(event.fields, null, 2)),
      );
      row.append(details);
      return row;
    }));
    el("incident-reviews").replaceChildren(...item.reviews.map(review =>
      node("li", review.analyst + " · " + display(review.verdict) + (review.note ? " · " + review.note : ""))
    ));
    if (!item.reviews.length) el("incident-reviews").append(node("li", "No reviews yet."));
    el("detail-status").textContent = "";
    el("incident-detail").hidden = false;
    form.hidden = account?.role !== "analyst";
  } catch (error) {
    if (requestId !== detailRequest) return;
    el("detail-status").textContent = "";
    errorAt("detail-error", error.message);
  }
}

async function refresh() {
  errorAt("coverage-error");
  el("coverage-signin").hidden = true;
  el("coverage-status").textContent = "Refreshing coverage…";
  try {
    account = await api("/session");
    renderCoverage(await api("/coverage"));
    el("coverage-content").hidden = false;
    el("coverage-status").textContent = "";
    await loadIncidents();
  } catch (error) {
    el("coverage-status").textContent = "";
    el("coverage-content").hidden = true;
    el("coverage-signin").hidden = error.status !== 401;
    if (error.status !== 401) errorAt("coverage-error", error.message);
  }
}

dialog.addEventListener("close", () => {
  detailRequest++;
  selected = null;
  if (trigger?.isConnected) trigger.focus();
  else el("incident-rule").focus();
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  const id = selected;
  const button = form.querySelector("button");
  button.disabled = true;
  try {
    await api("/incidents/" + id + "/reviews", Object.fromEntries(new FormData(form)));
    if (selected !== id) return;
    form.reset();
    await loadDetail(id);
    await loadIncidents();
  } catch (error) {
    if (selected === id) errorAt("detail-error", error.message);
  } finally {
    button.disabled = false;
  }
});
for (const id of ["incident-rule", "incident-mode"]) {
  el(id).addEventListener("change", () => { offset = 0; void loadIncidents(); });
}
el("incident-prev").addEventListener("click", () => { offset -= pageSize; void loadIncidents(); });
el("incident-next").addEventListener("click", () => { offset += pageSize; void loadIncidents(); });
el("coverage-refresh").addEventListener("click", () => void refresh());
void refresh();