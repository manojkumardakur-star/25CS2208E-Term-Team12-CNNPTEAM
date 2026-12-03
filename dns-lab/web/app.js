"use strict";

const $ = id => document.getElementById(id);
const cards = new Map();
let timer;
let failures = 0;
let inFlight = false;
let actionBusy = false;
let nextPoll = 0;
let actionUntil = 0;
let live = false;

function setControls() {
  const disabled = !live || actionBusy || Date.now() < actionUntil;
  document.querySelectorAll("button[data-action]").forEach(button => {
    button.disabled = disabled;
  });
}

async function request(path, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4000);
  try {
    const response = await fetch(path, {...options, signal: controller.signal});
    const data = await response.json();
    if (!response.ok) {
      const error = new Error(data.error || "Request failed");
      error.retry = response.status === 429 ? Number(response.headers.get("Retry-After")) || 3 : 0;
      throw error;
    }
    return data;
  } finally {
    clearTimeout(timeout);
  }
}

function render(data) {
  $("healthy").textContent = `${data.nodes.filter(node => node.status === "up").length} / ${data.nodes.length}`;
  $("queries").textContent = data.queries;
  $("ttl").textContent = `${data.ttl}s`;
  $("probe").textContent = `${data.probeInterval}s`;
  $("domain").textContent = data.domain;
  for (const node of data.nodes) {
    if (!cards.has(node.id)) {
      const card = document.createElement("article");
      card.className = "node";
      card.innerHTML = '<div class="node-head"><h3></h3><span class="pill"></span></div><code></code><dl><dt>Probe time</dt><dd></dd><dt>DNS answers</dt><dd></dd></dl><button type="button" data-action=""></button>';
      $("pool").append(card);
      cards.set(node.id, card);
    }
    const card = cards.get(node.id);
    card.dataset.state = node.status;
    card.querySelector("h3").textContent = `Origin 0${node.id}`;
    const badge = card.querySelector(".pill");
    badge.dataset.state = node.status;
    badge.textContent = {up:"Healthy", down:"Unavailable", pending:"Checking"}[node.status];
    card.querySelector("code").textContent = `${node.ip}:${node.port}`;
    const [latency, count] = card.querySelectorAll("dd");
    latency.textContent = node.latency === null ? "—" : `${node.latency} ms`;
    count.textContent = node.answers;
    const button = card.querySelector("button");
    const verb = node.enabled ? "Pause" : "Restore";
    button.textContent = verb;
    button.setAttribute("aria-label", `${verb} Origin ${node.id}`);
    button.dataset.action = `/api/origins/${node.id}/${verb.toLowerCase()}`;
  }
  $("events").replaceChildren(...(data.events.length ? data.events : [null]).map(event => {
    const row = document.createElement("li");
    row.textContent = event
      ? `${new Date(event.at).toLocaleTimeString()} · Origin 0${event.node} · ${event.status === "up" ? "Healthy" : "Unavailable"}`
      : "Waiting for probes.";
    return row;
  }));
  $("updated").textContent = `Updated at ${new Date().toLocaleTimeString()}`;
}

function schedule() {
  clearTimeout(timer);
  if (!document.hidden) timer = setTimeout(poll, Math.max(0, nextPoll - Date.now()));
}

async function poll() {
  if (document.hidden || inFlight) return;
  if (Date.now() < nextPoll) { schedule(); return; }
  inFlight = true;
  try {
    render(await request("/api/status"));
    failures = 0;
    live = true;
    $("connection").textContent = "Live";
    $("connection").dataset.state = "up";
    nextPoll = Date.now() + 3000;
  } catch (error) {
    live = false;
    failures++;
    $("connection").textContent = error.retry ? "Rate limited" : "Reconnecting";
    $("connection").dataset.state = "down";
    nextPoll = Date.now() + Math.max(error.retry * 1000 || 0, Math.min(30000, 3000 * 2 ** failures));
  } finally {
    inFlight = false;
    setControls();
    schedule();
  }
}

document.addEventListener("visibilitychange", schedule);
$("pool").closest("main").addEventListener("click", async event => {
  const button = event.target.closest("button[data-action]");
  if (!button || button.disabled || actionBusy) return;
  actionBusy = true;
  setControls();
  const path = button.dataset.action;
  try {
    const data = await request(path, {method:"POST", headers:{"X-DNS-Lab":"dashboard"}});
    if (path.startsWith("/api/query/")) {
      const answer = data.ip ? `${data.ip} · TTL ${data.ttl}s` : "No A record returned";
      $("answer").textContent = `${data.transport} · ${data.rcode}\n${answer}`;
      const row = document.createElement("li");
      row.textContent = `${new Date().toLocaleTimeString()} · ${data.transport} · ${data.ip || data.rcode}`;
      $("lookups").prepend(row);
      if ($("lookups").children.length > 5) $("lookups").lastElementChild.remove();
      $("action-status").textContent = "Lookup complete.";
    } else {
      $("action-status").textContent = data.message;
    }
  } catch (error) {
    if (error.retry) {
      actionUntil = Date.now() + error.retry * 1000;
      setTimeout(setControls, error.retry * 1000);
    }
    $("action-status").textContent = error.retry
      ? `Action limit reached. Try again in ${error.retry}s.`
      : `Action failed. ${error.message}`;
  } finally {
    actionBusy = false;
    setControls();
  }
});
schedule();
