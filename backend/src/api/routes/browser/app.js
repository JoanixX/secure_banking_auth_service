"use strict";

const byId = id => document.getElementById(id);
const dialog = document.querySelector("dialog");
const pageSize = 8;
let csrf;
let busy = false;
let expiry;
let offset = 0;
let canRevoke = false;
let selfId;

const messages = {
  invalid_credentials: "Check your email, password and authenticator code.",
  mfa_required: "Enter the six-digit code from your authenticator.",
  mfa_setup_required: "Contact your administrator to set up an authenticator.",
  login_throttled: "Too many attempts. Wait before trying again.",
  account_deactivated: "Access is disabled. Contact your administrator.",
  invalid_origin: "Open the portal at the configured identity provider address.",
  invalid_csrf: "Your session changed. Reload the page before continuing.",
  signed_out: "Your session has ended. Sign in again."
};

async function request(path, body) {
  const headers = { "X-BFF": "1" };
  if (body) {
    headers["Content-Type"] = "application/json";
    if (csrf) headers["X-CSRF-Token"] = csrf;
  }
  const response = await fetch("/bff/" + path, {
    method: body ? "POST" : "GET",
    mode: "same-origin",
    credentials: "same-origin",
    redirect: "error",
    headers,
    body: JSON.stringify(body)
  });
  if (response.status === 204) return;
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const fallback = response.status === 403 ? "You do not have access to this action."
      : response.status === 404 ? "This session no longer exists. Refresh the list."
      : "The request failed. Check your connection and try again.";
    const error = new Error(messages[data.error] || fallback);
    error.code = data.error;
    error.ended = path !== "login" && response.status === 401;
    throw error;
  }
  return data;
}

function showPassword(visible) {
  byId("password").type = visible ? "text" : "password";
  byId("reveal").setAttribute("aria-pressed", String(visible));
  byId("reveal").setAttribute("aria-label", visible ? "Hide password" : "Show password");
}

function signedOut(message = "") {
  clearTimeout(expiry);
  csrf = selfId = undefined;
  canRevoke = false;
  offset = 0;
  dialog.close();
  byId("confirm").onclick = null;
  for (const id of ["identity", "role", "devices", "users", "notice", "detail"]) {
    byId(id).replaceChildren();
  }
  byId("account").hidden = true;
  byId("entry").hidden = false;
  byId("error").textContent = message;
}

async function run(action) {
  if (busy) return;
  busy = true;
  document.querySelector("main").inert = true;
  byId("error").textContent = byId("notice").textContent = "";
  let focusCode = false;
  try {
    await action();
  } catch (error) {
    const message = error.code || error.ended !== undefined
      ? error.message : "Unable to reach the service. Please try again.";
    if (error.ended || error.code === "invalid_csrf") signedOut(message);
    else if (csrf) byId("notice").textContent = message;
    else {
      byId("entry").hidden = false;
      byId("error").textContent = message;
      focusCode = error.code === "mfa_required";
    }
  } finally {
    byId("loading").hidden = true;
    document.querySelector("main").inert = false;
    busy = false;
    if (focusCode) byId("totp").focus();
  }
}

function confirmAction(title, detail, action) {
  byId("question").textContent = title;
  byId("detail").textContent = detail;
  byId("confirm").onclick = () => {
    dialog.close();
    run(action);
  };
  dialog.showModal();
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function row(title, description, label, action) {
  const item = element("li");
  const info = element("div");
  info.append(element("strong", title), element("p", description));
  item.append(info);
  if (action) {
    const button = element("button", label, "danger");
    button.onclick = action;
    item.append(button);
  } else if (label) item.append(element("span", label, "badge"));
  return item;
}

const date = value => new Date(value).toLocaleString(undefined, {
  dateStyle: "medium", timeStyle: "short"
});

function deviceRow(device, current) {
  const description = "Last active " + date(device.last_seen) + " · Signed in " + date(device.created_at);
  const revoke = () => confirmAction("Sign out this browser?", device.device + " · " + description, async () => {
    await request("sessions/" + device.id + "/revoke", {});
    await refresh();
    byId("notice").textContent = "Browser signed out.";
  });
  const item = row(device.device, description, current ? "This browser" : "Sign out", current ? null : revoke);
  const ns = "http://www.w3.org/2000/svg";
  const icon = document.createElementNS(ns, "svg");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", "#screen");
  icon.setAttribute("aria-hidden", "true");
  icon.append(use);
  item.prepend(icon);
  return item;
}

async function directory(start) {
  const users = await request("admin/users?limit=" + (pageSize + 1) + "&offset=" + start);
  offset = start;
  byId("page").textContent = "Page " + (1 + offset / pageSize);
  byId("prev").disabled = offset === 0;
  byId("next").disabled = users.length <= pageSize;
  byId("users").replaceChildren(...users.slice(0, pageSize).map(user => {
    const revoke = () => confirmAction("Revoke sessions?", "End active sessions for " + user.email + "?", async () => {
      await request("admin/users/" + user.id + "/revoke-sessions", {});
      byId("notice").textContent = "Sessions revoked for " + user.email + ".";
      byId("notice").scrollIntoView({ block: "nearest" });
    });
    const allowed = canRevoke && user.role !== "super_admin" && user.id !== selfId;
    const status = user.role.replace("_", " ") + (user.is_active ? " · Active" : " · Inactive");
    return row(user.email, status, allowed ? "Revoke sessions" : "", allowed ? revoke : null);
  }));
  byId("admin").hidden = false;
}

async function refresh() {
  byId("admin").hidden = true;
  byId("users").replaceChildren();
  const data = await request("session");
  const current = data.devices.find(item => item.id === data.current);
  if (!current) return signedOut(messages.signed_out);
  clearTimeout(expiry);
  expiry = setTimeout(() => signedOut(messages.signed_out), Math.max(0, Date.parse(current.expires_at) - Date.now()));
  csrf = data.csrf;
  selfId = data.profile.id;
  canRevoke = data.profile.permissions.includes("sessions:revoke");
  byId("identity").textContent = data.profile.email;
  byId("role").textContent = data.profile.role.replace("_", " ");
  byId("devices").replaceChildren(...data.devices.map(item => deviceRow(item, item === current)));
  byId("entry").hidden = true;
  byId("account").hidden = false;
  if (data.profile.permissions.includes("users:read")) await directory(offset);
}

async function logout(path) {
  await request(path, {});
  signedOut();
}

byId("login").onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const input = {
      email: byId("email").value.trim(),
      password: byId("password").value,
      totp: byId("totp").value || undefined
    };
    byId("totp").value = "";
    showPassword(false);
    try {
      await request("login", input);
    } catch (error) {
      if (error.code !== "mfa_required") byId("password").value = "";
      throw error;
    }
    byId("login").reset();
    await refresh();
  });
};
byId("reveal").onclick = () => showPassword(byId("password").type === "password");
byId("refresh").onclick = () => run(refresh);
byId("logout").onclick = () => run(() => logout("logout"));
byId("all").onclick = () => confirmAction("Sign out everywhere?",
  "This ends your browser sessions and revokes renewable application sessions.", () => logout("logout-all"));
byId("cancel").onclick = () => dialog.close();
dialog.onclose = () => { byId("confirm").onclick = null; };
byId("prev").onclick = () => run(() => directory(offset - pageSize));
byId("next").onclick = () => run(() => directory(offset + pageSize));
window.addEventListener("pageshow", event => {
  if (event.persisted) location.reload();
});
run(async () => {
  try {
    await refresh();
  } catch (error) {
    if (error.ended) signedOut();
    else throw error;
  }
});
