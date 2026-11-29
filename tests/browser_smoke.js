const assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const fs = require("node:fs");
const { once } = require("node:events");
const os = require("node:os");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");

const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-browser-"));
const password = "disposable-browser-only";
const chrome = process.env.SENTINEL_CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
const python = process.env.SENTINEL_TEST_PYTHON || ".venv/Scripts/python.exe";
const fixture = JSON.parse(fs.readFileSync("data/verified_samples.json")).normal.features;
const mapping = JSON.parse(fs.readFileSync("data/feature_mappings.json"));
const names = JSON.parse(fs.readFileSync("models/feature_order.json"));
const sample = Object.fromEntries(names.map(name => [name, mapping[name]?.[fixture[name]] ?? fixture[name]]));
const loopback = "http://127.0.0.1:5019";
const server = spawn(python, ["-X", "utf8", "-B", "-c", [
  "import sys; sys.path.insert(0, 'src')",
  "from soc import set_account",
  "from pathlib import Path",
  "from soc_runtime import create_app, replay",
  "replay(Path(sys.argv[1]), Path('data/telemetry_network_auth_web.jsonl'))",
  "replay(Path(sys.argv[1]), Path('data/telemetry_endpoint_email_egress_cloud.jsonl'))",
  "import json",
  "data_file = Path(sys.argv[1]).with_suffix('.advisory.jsonl')",
  "names = json.loads(Path('models/feature_order.json').read_text(encoding='utf-8'))",
  "mappings = json.loads(Path('data/feature_mappings.json').read_text(encoding='utf-8'))",
  "raw = json.loads(Path('data/verified_samples.json').read_text(encoding='utf-8'))['R2L']['features']",
  "features = {name: mappings[name][int(raw[name])] if name in mappings else raw[name] for name in names}",
  "data_file.write_text(json.dumps(dict(schema_version=1, source='fixture-network', event_id='browser-rare', type='network', observed_at='2026-11-10T13:03:10Z', fields=dict(peer='192.0.2.51', packets=1, destination_ports=[443], features=features))) + '\\n', encoding='utf-8')",
  "assert replay(Path(sys.argv[1]), data_file)['accepted'] == 1",
  "app = create_app(sys.argv[1])",
  "set_account(sys.argv[1], 'browser-analyst', sys.argv[2], 'analyst')",
  "set_account(sys.argv[1], 'browser-viewer', sys.argv[2], 'viewer')",
  "app.run(host='127.0.0.1', port=5019, debug=False)",
].join("\n"), path.join(directory, "test.sqlite3"), password], { stdio: "ignore", windowsHide: true });
let chromeProcess;
let socket;

async function retry(callback) {
  for (let attempt = 0; attempt < 160; attempt++) {
    try {
      const result = await callback();
      if (result) return result;
    } catch (error) {
      if (error instanceof assert.AssertionError) throw error;
    }
    await delay(250);
  }
  throw new Error("Timed out waiting for localhost or browser condition.");
}

async function run() {
  await retry(async () => (await fetch(loopback + "/ready")).ok);
  chromeProcess = spawn(chrome, [
    "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-breakpad", "--disable-crash-reporter",
    "--remote-debugging-port=0", "--user-data-dir=" + path.join(directory, "chrome"), "about:blank",
  ], { stdio: "ignore", windowsHide: true });
  const port = await retry(() => fs.readFileSync(path.join(directory, "chrome", "DevToolsActivePort"), "utf8").split("\n")[0]);
  const page = await retry(async () => (await (await fetch("http://127.0.0.1:" + port + "/json/list")).json()).find(item => item.type === "page"));
  socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });
  let id = 0;
  const pending = new Map();
  socket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    const reply = pending.get(message.id);
    if (!reply) return;
    pending.delete(message.id);
    if (message.error) reply.reject(new Error(message.error.message));
    else reply.resolve(message.result);
  });
  function call(method, params = {}) {
    const requestId = ++id;
    return new Promise((resolve, reject) => {
      pending.set(requestId, { resolve, reject });
      socket.send(JSON.stringify({ id: requestId, method, params }));
    });
  }
  async function js(expression) {
    const reply = await call("Runtime.evaluate", { expression, returnByValue: true });
    if (reply.exceptionDetails) throw new Error("Browser expression failed: " + expression);
    return reply.result.value;
  }
  const wait = expression => retry(() => js(expression));
  const visible = id => "Boolean(document.getElementById(" + JSON.stringify(id) + ")?.getClientRects().length)";
  const click = selector => js("document.querySelector(" + JSON.stringify(selector) + ").click()");
  const enter = async () => {
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", text: "\r", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  };
  async function login(user) {
    await wait(visible("sign-in"));
    await js("document.querySelector('#login-form [name=username]').value=" + JSON.stringify(user));
    await js("document.querySelector('#login-form [name=password]').value=" + JSON.stringify(password));
    await js("document.querySelector('#login-form [name=password]').focus()");
    await call("Page.bringToFront");
    await enter();
    await wait(visible("workspace"));
  }
  async function flow(width, height, mobile) {
    await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile });
    await call("Page.navigate", { url: loopback });
    await login("browser-analyst");
    assert.ok(await js("document.documentElement.scrollWidth <= innerWidth"));
    await wait("document.querySelector('#classifier-status').textContent.includes('Classifier ready')");
    await js("document.querySelector('#features').value='{}'");
    await click("#ingest-form button");
    await wait(visible("ingest-error"));
    await js("document.querySelector('#features').value=" + JSON.stringify(JSON.stringify(sample)));
    await click("#ingest-form button");
    await wait("document.querySelector('#event-dialog').open && !document.querySelector('#event-content').hidden");
    assert.match(await js("document.querySelector('#event-features').textContent"), /protocol_type/);
    await js("document.querySelector('#review-form textarea').value='Checked in Chrome'");
    await click("#review-form button");
    await wait("document.querySelector('#reviews').textContent.includes('browser-analyst')");
    await js("document.querySelector('#event-dialog').close()");
    await js("document.querySelector('#filter').value='normal'; document.querySelector('#filter').dispatchEvent(new Event('change'))");
    await wait("!!document.querySelector('#events .event')");
    await js("document.querySelector('#events .event').focus()");
    await wait("document.activeElement.matches('#events .event')");
    await call("Page.bringToFront");
    await enter();
    await wait("document.querySelector('#event-dialog').open");
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await wait("!document.querySelector('#event-dialog').open");
    assert.ok(await js("document.activeElement.matches('#events .event')"));
    if (!mobile) {
      const seeded = await call("Runtime.evaluate", {
        expression: "(async () => { for (let i = 0; i < 20; i++) { const response = await fetch('/soc/api/events', {method:'POST',headers:{'Content-Type':'application/json'},body:" + JSON.stringify(JSON.stringify({features:sample})) + "}); if (response.status !== 201) return false; } return true; })()",
        awaitPromise: true,
        returnByValue: true,
      });
      assert.equal(seeded.result.value, true);
      await js("document.querySelector('#filter').dispatchEvent(new Event('change'))");
      await wait("!document.querySelector('#next').disabled");
      await click("#next");
      await wait("document.querySelector('#range').textContent.startsWith('21')");
      await click("#previous");
      await wait("document.querySelector('#range').textContent.startsWith('1')");
    }
    await click('a[href="/soc/coverage"]');
    await wait(visible("coverage-content"));
    assert.ok(await js("document.documentElement.scrollWidth <= innerWidth"));
    assert.equal(await js("document.querySelector('#fixture-count').textContent"), "13");
    assert.equal(await js("document.querySelector('#representative-count').textContent"), "0");
    assert.equal(await js("document.querySelectorAll('#source-rows li').length"), 7);
    assert.match(await js("document.querySelector('#source-rows').textContent"), /Last received:/);
    assert.match(await js("document.querySelector('#coverage-families').textContent"), /No live source configured/);
    await js("document.querySelector('#incident-mode').value='live'; document.querySelector('#incident-mode').dispatchEvent(new Event('change'))");
    await wait("document.querySelector('#incident-status').textContent.includes('No incidents')");
    await js("document.querySelector('#incident-mode').value='fixture'; document.querySelector('#incident-mode').dispatchEvent(new Event('change')); document.querySelector('#incident-rule').value='unusual_egress'; document.querySelector('#incident-rule').dispatchEvent(new Event('change'))");
    await wait("document.querySelectorAll('#incident-rows button').length === 1");
    await js("document.querySelector('#incident-rows button').focus()");
    await enter();
    await wait(visible("incident-detail"));
    assert.match(await js("document.querySelector('#incident-reason').textContent"), /outbound bytes/);
    assert.equal(await js("document.querySelectorAll('#incident-evidence li').length"), 2);
    await click("#incident-evidence summary");
    await wait("document.querySelector('#incident-evidence details').open");
    await js("document.querySelector('#incident-review-form textarea').value='Checked coverage at " + width + "'");
    await click("#incident-review-form button");
    await wait("document.querySelector('#incident-reviews').textContent.includes('Checked coverage at " + width + "')");
    await click("#incident-dialog form[method=dialog] button");
    await wait("!document.querySelector('#incident-dialog').open");
    await wait("document.querySelectorAll('#advisory-list button').length === 1");
    await click("#advisory-list button");
    await wait(visible("advisory-detail"));
    assert.match(await js("document.querySelector('#advisory-title').textContent"), /R2L/);
    assert.match(await js("document.querySelector('#advisory-evidence').textContent"), /browser-rare.*classifier/);
    assert.match(await js("document.querySelector('#advisory-evidence-status').textContent"), /Limited validation/);
    await js("document.querySelector('#advisory-review textarea').value='Advisory checked at " + width + "'");
    await click("#advisory-review button");
    await wait("document.querySelector('#advisory-reviews').textContent.includes('Advisory checked at " + width + "')");
    await click("#advisory-dialog form[method=dialog] button");
    await wait("!document.querySelector('#advisory-dialog').open");
    console.log("Chrome " + width + "x" + height + ": advisory evidence and attributed review passed");
    await click('a[href="/soc"]');
    await wait(visible("workspace"));
    console.log("Chrome " + width + "x" + height + ": 13 fixture families, source health, filtered incidents, evidence and review passed");
    await click("#logout");
    await wait(visible("sign-in"));
    console.log("Chrome " + width + "x" + height + ": analyst, ingest, validation, filter, keyboard details, attributed review and sign-out passed");
  }
  await flow(1366, 900, false);
  await flow(390, 844, true);
  await login("browser-viewer");
  assert.equal(await js(visible("ingest")), false);
  await wait("!!document.querySelector('#events .event')");
  await click("#events .event");
  await wait(visible("event-content"));
  assert.equal(await js(visible("review-form")), false);
  await js("document.querySelector('#event-dialog').close()");
  await click('a[href="/soc/coverage"]');
  await wait("Boolean(document.querySelector('#incident-rows button'))");
  await click("#incident-rows button");
  await wait(visible("incident-detail"));
  assert.equal(await js(visible("incident-review-form")), false);
  await click("#incident-dialog form[method=dialog] button");
  await wait("Boolean(document.querySelector('#advisory-list button'))");
  await click("#advisory-list button");
  await wait(visible("advisory-detail"));
  assert.equal(await js(visible("advisory-review")), false);
  await click("#advisory-dialog form[method=dialog] button");
  await click('a[href="/soc"]');
  await wait(visible("workspace"));
  await call("Network.enable");
  await call("Network.setBlockedURLs", { urls: ["*/soc/api/events?*"] });
  await js("document.querySelector('#filter').dispatchEvent(new Event('change'))");
  await wait("document.querySelector('#error').textContent.includes('could not be reached')");
  await call("Network.setBlockedURLs", { urls: [] });
  await click("#logout");
  await wait(visible("sign-in"));
  console.log("Chrome mobile: viewer restrictions and API failure state passed");
}

function terminate(child) {
  if (!child || child.exitCode !== null) return;
  if (process.platform === "win32") {
    try { execFileSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true }); }
    catch { child.kill(); }
  } else child.kill();
}

run().catch(error => { console.error(error); process.exitCode = 1; }).finally(async () => {
  if (socket?.readyState === WebSocket.OPEN && chromeProcess.exitCode === null) {
    const exited = once(chromeProcess, "exit");
    socket.send(JSON.stringify({ id: 1000000, method: "Browser.close" }));
    await Promise.race([exited, delay(3000)]);
  }
  socket?.close();
  terminate(chromeProcess);
  terminate(server);
  await fs.promises.rm(directory, { recursive: true, force: true, maxRetries: 15, retryDelay: 200 });
});