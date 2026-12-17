"use strict";

const byId = (id) => document.getElementById(id);
const choices = document.querySelectorAll("[data-mode]");
let mode = "replay";

function render(trace) {
  const replay = mode === "replay";
  byId("scenario").textContent = replay
    ? "Rotate a refresh token, then use the original a second time. Will the new session survive?"
    : "Sign out after rotating the refresh token, then try opening the protected profile again.";
  const steps = [
    ["Sign in", "POST /auth/login"],
    ["Read the profile", "GET /me"],
    ["Request admin access", "GET /admin/users"],
    ["Rotate the token pair", "POST /auth/refresh"],
    replay ? ["Reuse the spent token", "POST /auth/refresh"] : ["Sign out", "POST /auth/logout"],
    ["Read the profile again", "GET /me"],
  ];
  byId("steps").replaceChildren(...steps.map(([title, path], index) => {
    const row = document.createElement("li");
    const label = document.createElement("div");
    const route = document.createElement("code");
    const status = document.createElement("b");
    const step = trace?.[index];
    label.textContent = title;
    route.textContent = step ? path + " · " + step.elapsed_ms + " ms" : path;
    status.textContent = step?.status ?? "—";
    if (step) status.className = step.status >= 400 ? "deny" : "pass";
    label.append(route);
    row.append(label, status);
    return row;
  }));
}

for (const choice of choices) {
  choice.onclick = () => {
    mode = choice.dataset.mode;
    for (const button of choices) button.setAttribute("aria-pressed", button === choice);
    byId("badge").textContent = "Ready";
    byId("result").textContent = "Only paths, status codes and timings leave the server.";
    render();
  };
}

byId("run").onclick = async () => {
  const buttons = [...choices, byId("run")];
  buttons.forEach(button => button.disabled = true);
  byId("badge").textContent = "Running…";
  byId("result").textContent = "Creating a disposable session…";
  render();
  try {
    const response = await fetch("/demo/" + mode, {
      method: "POST", headers: {"X-Demo-Run": "1"}, credentials: "omit", signal: AbortSignal.timeout(20000),
    });
    if (response.status === 429) {
      byId("badge").textContent = "Busy";
      byId("result").textContent = "Run limit reached. Try again in one minute.";
      return;
    }
    if (!response.ok) throw new Error();
    const trace = await response.json();
    if (trace.length !== 6) throw new Error();
    render(trace);
    byId("badge").textContent = "6 / 6 verified";
    byId("result").textContent = mode === "replay"
      ? "Replay detected. The new access token was rejected."
      : "Signed out. The protected profile rejected the revoked token.";
  } catch {
    byId("badge").textContent = "Unavailable";
    byId("result").textContent = "The API could not verify all six requests. Please retry later.";
  } finally {
    buttons.forEach(button => button.disabled = false);
  }
};

function calculate() {
  const members = Number(byId("members").value);
  byId("votes").max = members;
  const votes = Number(byId("votes").value);
  const threshold = Math.floor(members / 4) + 1;
  byId("count").value = members;
  byId("tally").value = votes;
  byId("people").replaceChildren(...Array.from({length: members}, (_, i) => {
    const tile = document.createElement("i");
    if (i < votes) tile.className = "yes";
    return tile;
  }));
  byId("decision").classList.toggle("blocked", votes >= threshold);
  byId("decision").textContent = !members ? "No eligible voters · Security review needed"
    : votes >= threshold ? "Suspend access · Threshold reached"
    : "Keep access · " + threshold + " votes required";
}

byId("members").oninput = byId("votes").oninput = calculate;
calculate();
render();
