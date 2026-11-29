(() => {
  const el = id => document.getElementById(id);
  const dialog = el("advisory-dialog");
  const form = el("advisory-review");
  const pageSize = 20;
  let offset = 0;
  let selection;
  let trigger;
  let reviewer = false;
  let requestNumber = 0;

  // The Coverage page loads its shared request and DOM helpers first.
  async function openDetails(id) {
    el("advisory-detail").hidden = true;
    el("advisory-detail-status").textContent = "Loading evidence…";
    try {
      const result = await api("/advisories/" + id);
      if (selection !== id || !dialog.open) return;
      const status = ["Limited validation", result.review_status.replaceAll("_", " ")];
      if (result.weak_model_evidence) status.push("Weak model evidence");
      if (result.mixed_classifications) status.push("Mixed classifications");
      el("advisory-title").textContent = result.rare_families.join(" / ") + " advisory";
      el("advisory-evidence-status").textContent = status.join(" · ") +
        " · Showing " + result.evidence.length + " of " + result.evidence_total + " observations";
      el("advisory-evidence").replaceChildren(...result.evidence.map(item => node("li",
        item.source + " · " + item.event_id + " · " + new Date(item.observed_at).toLocaleString() +
        " · " + item.family + " · classifier " + item.model_version + " · model score " + Number(item.confidence).toFixed(3)
      )));
      el("advisory-reviews").replaceChildren(...result.reviews.map(review => node("li",
        review.analyst + " · " + review.verdict + (review.note ? " · " + review.note : "")
      )));
      if (!result.reviews.length) el("advisory-reviews").append(node("li", "No reviews yet."));
      el("advisory-detail-status").textContent = "";
      el("advisory-detail").hidden = false;
      form.hidden = !reviewer;
    } catch (error) {
      if (selection === id) el("advisory-detail-status").textContent = error.message;
    }
  }

  async function refresh() {
    const currentRequest = ++requestNumber;
    el("advisory-status").textContent = "Loading advisories…";
    try {
      const user = await api("/session");
      const result = await api("/advisories?" + new URLSearchParams({ limit: pageSize, offset }));
      if (currentRequest !== requestNumber) return;
      reviewer = user.role === "analyst";
      el("rare-advisory-panel").hidden = false;
      el("advisory-status").textContent = result.total ? result.total + " advisories" : "No rare-attack advisories.";
      el("advisory-prev").disabled = offset === 0;
      el("advisory-next").disabled = offset + pageSize >= result.total;
      el("advisory-list").replaceChildren(...result.advisories.map(item => {
        const row = node("li", "");
        const button = node("button", item.rare_families.join(" / ") + " · " + item.source + " · " + item.mode +
                            " · " + item.review_status.replaceAll("_", " "));
        button.className = "incident-open";
        button.type = "button";
        button.addEventListener("click", () => {
          trigger = button;
          selection = item.id;
          form.reset();
          dialog.showModal();
          void openDetails(item.id);
        });
        row.append(button);
        return row;
      }));
    } catch (error) {
      if (currentRequest !== requestNumber) return;
      el("rare-advisory-panel").hidden = error.status === 401;
      el("advisory-status").textContent = error.message;
    }
  }

  dialog.addEventListener("close", () => {
    selection = null;
    if (trigger?.isConnected) trigger.focus();
    else el("advisory-refresh").focus();
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const id = selection;
    const button = form.querySelector("button");
    button.disabled = true;
    try {
      await api("/advisories/" + id + "/reviews", Object.fromEntries(new FormData(form)));
      if (selection === id) {
        form.reset();
        await openDetails(id);
        await refresh();
      }
    } catch (error) {
      if (selection === id) el("advisory-detail-status").textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });
  el("advisory-prev").addEventListener("click", () => { offset -= pageSize; void refresh(); });
  el("advisory-next").addEventListener("click", () => { offset += pageSize; void refresh(); });
  el("advisory-refresh").addEventListener("click", () => void refresh());
  void refresh();
})();