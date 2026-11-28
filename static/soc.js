const byId = (id) => document.getElementById(id);
const pageSize = 20;
const state = { account: null, offset: 0, total: 0, listRequest: 0, detailRequest: 0 };
const dialog = byId("event-dialog");
const loginForm = byId("login-form");
const ingestForm = byId("ingest-form");
const reviewForm = byId("review-form");
const filter = byId("filter");

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function api(path, body) {
  const options = { credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(12000) };
  if (body !== undefined) {
    options.method = "POST";
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(body);
  }
  const response = await fetch("/soc/api" + path, options);
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const message = data?.error ?? data?.detail;
    throw new ApiError(typeof message === "string" ? message : "Request failed (HTTP " + response.status + ").", response.status);
  }
  return data;
}

function showError(message, id = "error") {
  const element = byId(id);
  element.textContent = message;
  element.hidden = !message;
}

function setAccount(account) {
  state.account = account;
  byId("sign-in").hidden = Boolean(account);
  byId("workspace").hidden = !account;
  byId("identity").hidden = !account;
  byId("account").textContent = account ? account.username + " · " + account.role : "";
  byId("ingest").hidden = account?.role !== "analyst";
  reviewForm.hidden = account?.role !== "analyst";
  if (account) void showReadiness();
  if (!account) {
    state.offset = 0;
    state.listRequest++;
    state.detailRequest++;
    if (dialog.open) dialog.close();
    byId("events").replaceChildren();
    byId("event-content").hidden = true;
    byId("event-features").textContent = "";
    byId("reviews").replaceChildren();
    filter.value = "";
    ingestForm.reset();
    reviewForm.reset();
  }
}

function handleError(error, target) {
  if (error.status === 401 && state.account) {
    setAccount(null);
    byId("login-title").focus();
    showError("Your session ended. Sign in again.");
    return;
  }
  const message = error instanceof ApiError ? error.message : "The server could not be reached. Try again.";
  showError(message, target);
}

function dateLabel(value) {
  const date = new Date(value);
  return value && !Number.isNaN(date.getTime()) ? date.toLocaleString() : "Time unavailable";
}

function confidenceLabel(value) {
  return typeof value === "number" ? new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 }).format(value) : "Unavailable";
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function updatePagination() {
  byId("previous").disabled = state.offset === 0;
  byId("next").disabled = state.offset + pageSize >= state.total;
  byId("range").textContent = state.total
    ? (state.offset + 1) + "–" + Math.min(state.offset + pageSize, state.total)
    : "";
}

async function loadEvents() {
  const request = ++state.listRequest;
  const params = new URLSearchParams({ limit: pageSize, offset: state.offset });
  if (filter.value) params.set("label", filter.value);
  byId("queue").setAttribute("aria-busy", "true");
  byId("queue-message").textContent = "Loading events…";
  byId("events").replaceChildren();
  byId("event-count").textContent = "";
  byId("range").textContent = "";
  byId("previous").disabled = true;
  byId("next").disabled = true;
  try {
    const { events, total } = await api("/events?" + params);
    if (request !== state.listRequest) return;
    state.total = total;
    byId("event-count").textContent = total + (total === 1 ? " matching event" : " matching events");
    byId("queue-message").textContent = events.length ? "" : "No events match this view.";
    for (const event of events) {
      const row = document.createElement("li");
      const button = element("button", "", "event");
      button.type = "button";
      button.append(
        element("strong", event.label),
        element("span", confidenceLabel(event.confidence) + " confidence"),
        element("time", dateLabel(event.created_at)),
      );
      button.addEventListener("click", () => openEvent(event.id, button));
      row.append(button);
      byId("events").append(row);
    }
    updatePagination();
  } catch (error) {
    if (request !== state.listRequest) return;
    byId("queue-message").textContent = "The event queue is unavailable.";
    handleError(error);
  } finally {
    if (request === state.listRequest) byId("queue").setAttribute("aria-busy", "false");
  }
}

let openEventId = null;
let detailTrigger = null;

function renderDetails(event) {
  const metadata = byId("event-meta");
  metadata.replaceChildren();
  for (const [label, value] of [
    ["Event ID", event.id],
    ["Classification", event.label],
    ["Confidence", confidenceLabel(event.confidence)],
    ["Received", dateLabel(event.created_at)],
    ["Submitted by", event.submitted_by],
    ["Model version", event.model_version],
  ]) {
    metadata.append(element("dt", label), element("dd", value ?? "Unavailable"));
  }
  byId("event-features").textContent = JSON.stringify(event.features, null, 2);
  const reviews = byId("reviews");
  reviews.replaceChildren();
  for (const review of event.reviews ?? []) {
    const item = document.createElement("li");
    item.append(
      element("strong", review.verdict.replaceAll("_", " ")),
      element("p", (review.analyst ?? review.username ?? review.author ?? "Analyst") + " · " + dateLabel(review.created_at), "muted"),
      element("p", review.note ?? ""),
    );
    reviews.append(item);
  }
  if (!reviews.childElementCount) reviews.append(element("li", "No reviews recorded.", "muted"));
  byId("event-content").hidden = false;
}

async function loadDetails(id) {
  const request = ++state.detailRequest;
  byId("detail-message").textContent = "Loading event…";
  showError("", "detail-error");
  try {
    const event = await api("/events/" + encodeURIComponent(id));
    if (request !== state.detailRequest) return false;
    renderDetails(event);
    byId("detail-message").textContent = "";
    return true;
  } catch (error) {
    if (request === state.detailRequest) {
      byId("detail-message").textContent = "";
      handleError(error, "detail-error");
    }
    return false;
  }
}

function openEvent(id, trigger) {
  detailTrigger = trigger;
  openEventId = id;
  byId("event-content").hidden = true;
  reviewForm.reset();
  dialog.showModal();
  void loadDetails(id);
}

dialog.addEventListener("close", () => {
  state.detailRequest++;
  openEventId = null;
  if (state.account) {
    const focusTarget = detailTrigger?.isConnected ? detailTrigger : byId("workspace-title");
    focusTarget.focus();
  }
  detailTrigger = null;
});

async function showReadiness() {
  const message = byId("classifier-status");
  try {
    const response = await fetch("/ready", { cache: "no-store", signal: AbortSignal.timeout(3000) });
    message.textContent = response.ok
      ? "Classifier ready. Historical testing showed low recall for R2L and U2R. Review classifications manually. Production alerting is pending validation."
      : "Classifier unavailable. Stored events and analyst reviews remain accessible.";
  } catch {
    message.textContent = "Classifier status unavailable.";
  }
}
async function checkSession() {
  byId("status").textContent = "Checking session…";
  showError("");
  byId("retry").hidden = true;
  try {
    setAccount(await api("/session"));
    await loadEvents();
  } catch (error) {
    if (error.status === 401) {
      setAccount(null);
    } else {
      handleError(error);
      byId("retry").hidden = false;
    }
  } finally {
    byId("status").textContent = "";
  }
}

function bindForm(form, handler, errorTarget) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    showError("", errorTarget);
    try {
      await handler(Object.fromEntries(new FormData(form)), button);
    } catch (error) {
      handleError(error, errorTarget);
    } finally {
      button.disabled = false;
    }
  });
}

bindForm(loginForm, async (credentials) => {
  try {
    await api("/login", credentials);
  } finally {
    loginForm.elements.password.value = "";
  }
  setAccount(await api("/session"));
  byId("workspace-title").focus();
  await loadEvents();
});

bindForm(ingestForm, async (_, button) => {
  let features;
  try {
    features = JSON.parse(byId("features").value);
  } catch {
    showError("Enter valid JSON for the raw features.", "ingest-error");
    return;
  }
  if (!features || typeof features !== "object" || Array.isArray(features)) {
    showError("Raw features must be a JSON object.", "ingest-error");
    return;
  }
  const event = await api("/events", { features });
  ingestForm.reset();
  filter.value = "";
  state.offset = 0;
  byId("status").textContent = "Telemetry classified and stored.";
  if (event?.id) openEvent(event.id, button);
  await loadEvents();
}, "ingest-error");

bindForm(reviewForm, async (review) => {
  const id = openEventId;
  await api("/events/" + encodeURIComponent(id) + "/reviews", review);
  if (openEventId !== id) return;
  reviewForm.reset();
  if (await loadDetails(id)) byId("detail-message").textContent = "Review saved.";
}, "detail-error");

byId("logout").addEventListener("click", async () => {
  const button = byId("logout");
  button.disabled = true;
  showError("");
  try {
    await api("/logout", {});
    setAccount(null);
    byId("status").textContent = "Signed out.";
    byId("login-title").focus();
  } catch (error) {
    handleError(error);
  } finally {
    button.disabled = false;
  }
});

filter.addEventListener("change", () => {
  state.offset = 0;
  showError("");
  void loadEvents();
});

for (const [id, direction] of [["previous", -1], ["next", 1]]) {
  byId(id).addEventListener("click", () => {
    state.offset += direction * pageSize;
    showError("");
    void loadEvents();
  });
}

byId("retry").addEventListener("click", checkSession);
void checkSession();
