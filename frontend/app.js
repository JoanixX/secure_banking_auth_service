// Browser demo for the token lifecycle.
//
// Tokens are held in memory for the life of the page and never written to
// localStorage. That is a deliberate simplification rather than a
// recommendation: a real front end has storage and XSS concerns this page does
// not address, and the README says so.

const session = {
  accessToken: null,
  refreshToken: null,
  spentRefreshToken: null,
  userId: null,
};

const elements = {
  apiBase: document.getElementById("api-base"),
  email: document.getElementById("email"),
  password: document.getElementById("password"),
  invitation: document.getElementById("invitation"),
  adminEmail: document.getElementById("admin-email"),
  adminTotp: document.getElementById("admin-totp"),
  adminPassword: document.getElementById("admin-password"),
  issue: document.getElementById("issue"),
  notice: document.getElementById("notice"),
  runAll: document.getElementById("run-all"),
  reset: document.getElementById("reset"),
  steps: document.getElementById("steps"),
  state: document.getElementById("state"),
  log: document.getElementById("log"),
};

/// Each step names what it expects, so a rejection that is supposed to happen
/// is reported as the step working rather than as an error.
const steps = [
  {
    title: "The service is up",
    expectation: "200",
    run: () => send("GET", "/health"),
  },
  {
    title: "Register a new account",
    expectation: "201",
    note: "An invitation creates a user account bound to the invited address.",
    run: async () => {
      const result = await send("POST", "/api/v1/auth/register", {
        invitation_token: elements.invitation.value,
        email: elements.email.value,
        password: elements.password.value,
      });
      if (result.body && result.body.id) {
        session.userId = result.body.id;
      }
      return result;
    },
  },
  {
    title: "Reuse the invitation",
    expectation: "400 invalid_invitation",
    run: () =>
      send("POST", "/api/v1/auth/register", {
        invitation_token: elements.invitation.value,
        email: elements.email.value,
        password: elements.password.value,
      }),
  },
  {
    title: "Sign in",
    expectation: "200",
    note: "Opens a refresh-token chain. The access token is a JWT; the refresh token is opaque.",
    run: async () => {
      const result = await send("POST", "/api/v1/auth/login", {
        email: elements.email.value,
        password: elements.password.value,
      });
      captureTokens(result.body);
      return result;
    },
  },
  {
    title: "Sign in with the wrong password",
    expectation: "401 invalid_credentials",
    note: "An unknown address answers identically, so this endpoint cannot be used to discover which addresses have accounts.",
    run: () =>
      send("POST", "/api/v1/auth/login", {
        email: elements.email.value,
        password: "not-the-password",
      }),
  },
  {
    title: "Read the protected profile",
    expectation: "200",
    run: () => send("GET", "/api/v1/me", null, session.accessToken),
  },
  {
    title: "Read the profile with no token",
    expectation: "401 unauthenticated",
    run: () => send("GET", "/api/v1/me"),
  },
  {
    title: "Reach an administrative route as an ordinary user",
    expectation: "403 permission_denied",
    note: "Authentication succeeded. What failed is authorization: the user role does not hold users:read.",
    run: () => send("GET", "/api/v1/admin/users", null, session.accessToken),
  },
  {
    title: "Rotate the refresh token",
    expectation: "200",
    note: "The presented token is spent by this call and its successor takes its place in the same family.",
    run: async () => {
      session.spentRefreshToken = session.refreshToken;
      const result = await send("POST", "/api/v1/auth/refresh", {
        refresh_token: session.refreshToken,
      });
      captureTokens(result.body);
      return result;
    },
  },
  {
    title: "Present the spent refresh token again",
    expectation: "401 refresh_token_reuse_detected",
    note: "Only a party that captured the token earlier can do this, so the whole family is revoked rather than the request merely refused.",
    run: () =>
      send("POST", "/api/v1/auth/refresh", {
        refresh_token: session.spentRefreshToken,
      }),
  },
  {
    title: "Use the access token issued moments ago",
    expectation: "401 token_revoked",
    note: "Still correctly signed, still unexpired. It is refused because the service now says so.",
    run: () => send("GET", "/api/v1/me", null, session.accessToken),
  },
  {
    title: "Sign in again after the chain was burned",
    expectation: "200",
    run: async () => {
      const result = await send("POST", "/api/v1/auth/login", {
        email: elements.email.value,
        password: elements.password.value,
      });
      captureTokens(result.body);
      return result;
    },
  },
  {
    title: "Sign out",
    expectation: "204",
    run: () =>
      send(
        "POST",
        "/api/v1/auth/logout",
        { refresh_token: session.refreshToken },
        session.accessToken,
      ),
  },
  {
    title: "Read the profile after signing out",
    expectation: "401 token_revoked",
    run: () => send("GET", "/api/v1/me", null, session.accessToken),
  },
  {
    title: "Refresh the closed chain",
    expectation: "401 invalid_refresh_token",
    run: () =>
      send("POST", "/api/v1/auth/refresh", {
        refresh_token: session.refreshToken,
      }),
  },
];

function captureTokens(body) {
  if (!body) return;
  if (body.access_token) session.accessToken = body.access_token;
  if (body.refresh_token) session.refreshToken = body.refresh_token;
}

async function send(method, path, body, bearer, base = elements.apiBase.value.replace(/\/$/, "")) {
  const url = base + path;
  const headers = {};
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
  if (body !== undefined && body !== null) headers["Content-Type"] = "application/json";

  const request = { method, headers, redirect: "error" };
  if (body !== undefined && body !== null) request.body = JSON.stringify(body);

  try {
    const response = await fetch(url, request);
    const text = await response.text();

    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }

    return { ok: true, status: response.status, body: parsed, method, path, sent: body, bearer };
  } catch (error) {
    // A network-level failure is usually the service not being up yet, or the
    // browser blocking the request because the origin is not in
    // AUTH_CORS_ALLOWED_ORIGINS.
    return { ok: false, status: null, error: String(error), method, path, sent: body, bearer };
  }
}

function describe(result) {
  if (!result.ok) return `${result.error}`;
  const code = result.body && result.body.error ? ` ${result.body.error}` : "";
  return `${result.status}${code}`;
}

function verdict(result, expectation) {
  if (!result.ok) return { label: "unreachable", kind: "unexpected" };

  const actual = describe(result);
  if (actual !== expectation) return { label: actual, kind: "unexpected" };

  return {
    label: actual,
    kind: result.status >= 400 ? "rejected" : "pass",
  };
}

function renderSteps() {
  elements.steps.innerHTML = "";
  steps.forEach((step, index) => {
    const item = document.createElement("li");
    item.id = `step-${index}`;

    const title = document.createElement("span");
    title.className = "title";
    title.textContent = step.title;

    const expectation = document.createElement("span");
    expectation.className = "expectation";
    expectation.textContent = `expects ${step.expectation}`;

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = "not run";

    item.append(title, expectation, badge);
    elements.steps.append(item);
  });
}

function markStep(index, result, expectation) {
  const badge = document.querySelector(`#step-${index} .badge`);
  const outcome = verdict(result, expectation);
  badge.className = `badge ${outcome.kind}`;
  badge.textContent = outcome.label;
}

function renderState() {
  const rows = [
    ["User id", session.userId],
    ["Access token", session.accessToken],
    ["Refresh token", session.refreshToken],
    ["Spent refresh token", session.spentRefreshToken],
  ];

  elements.state.innerHTML = "";
  for (const [name, value] of rows) {
    const term = document.createElement("dt");
    term.textContent = name;

    const definition = document.createElement("dd");
    definition.textContent = value ? abbreviate(value) : "—";

    elements.state.append(term, definition);
  }
}

function abbreviate(value) {
  return value.length > 56 ? `${value.slice(0, 28)}…${value.slice(-12)}` : value;
}

function logEntry(step, result) {
  if (elements.log.querySelector(".empty")) elements.log.innerHTML = "";

  const entry = document.createElement("article");
  entry.className = "entry";

  const head = document.createElement("div");
  head.className = "entry-head";

  const badge = document.createElement("span");
  const outcome = verdict(result, step.expectation);
  badge.className = `badge ${outcome.kind}`;
  badge.textContent = outcome.label;

  const path = document.createElement("span");
  path.className = "path";
  path.textContent = `${result.method} ${result.path}${result.bearer ? "  ·  Bearer token sent" : ""}`;

  head.append(badge, path);
  entry.append(head);

  if (result.sent) {
    entry.append(block("request", result.sent));
  }
  if (result.ok && result.body !== null) {
    entry.append(block("response", result.body));
  }
  if (!result.ok) {
    entry.append(block("error", result.error));
  }

  if (step.note) {
    const note = document.createElement("p");
    note.className = "note";
    note.textContent = step.note;
    entry.append(note);
  }

  elements.log.append(entry);
  elements.log.scrollTop = elements.log.scrollHeight;
}

function block(label, payload) {
  const wrapper = document.createElement("div");

  const caption = document.createElement("div");
  caption.className = "label";
  caption.textContent = label;

  const pre = document.createElement("pre");
  const redact = (key, value) =>
    key === "password" || key === "totp" || key.endsWith("_token") ? "[redacted]" : value;
  pre.textContent =
    typeof payload === "string" ? payload : JSON.stringify(payload, redact, 2);

  wrapper.append(caption, pre);
  return wrapper;
}

function setBusy(busy) {
  for (const input of document.querySelectorAll("main input, main button")) {
    input.disabled = busy;
  }
}

function confirmInvitation(email) {
  const dialog = document.getElementById("confirm-invite");
  const recipient = document.getElementById("recipient");
  const form = dialog.querySelector("form");
  recipient.textContent = email;
  dialog.returnValue = "";
  dialog.showModal();
  return new Promise(resolve => {
    const timer = setTimeout(() => dialog.close("timeout"), 120000);
    dialog.addEventListener("close", () => {
      clearTimeout(timer);
      const proof = dialog.returnValue === "issue" ? {
        password: document.getElementById("proof-password").value,
        totp: document.getElementById("proof-totp").value,
      } : null;
      form.reset();
      recipient.textContent = "";
      resolve(proof);
    }, { once: true });
  });
}

async function issueInvitation() {
  const base = elements.apiBase.value.replace(/\/$/, "");
  if (!/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(base)) {
    elements.notice.textContent = "Use a local API for demo administrator sign-in.";
    return;
  }
  setBusy(true);
  const email = elements.email.value.trim();
  elements.notice.textContent = "Signing in…";
  const login = await send("POST", "/api/v1/auth/login", {
    email: elements.adminEmail.value,
    password: elements.adminPassword.value,
    totp: elements.adminTotp.value,
  }, null, base);
  delete login.sent;
  elements.adminPassword.value = "";
  elements.adminTotp.value = "";
  const admin = login.body;
  if (!admin?.access_token) {
    const hints = {
      mfa_setup_required: "Set up the administrator authenticator in a private terminal first.",
      mfa_required: "Enter a fresh six-digit code from your authenticator.",
      invalid_credentials: "Check your credentials and use a new authenticator code.",
      login_throttled: "Too many sign-in attempts. Wait a minute before retrying.",
    };
    elements.notice.textContent = hints[admin?.error] || "Administrator sign-in failed. " + describe(login);
    setBusy(false);
    return;
  }

  try {
    elements.notice.textContent = "Confirm the recipient with a fresh code.";
    const proof = await confirmInvitation(email);
    if (!proof) {
      elements.notice.textContent = "Confirmation closed. No invitation was requested.";
      return;
    }
    const result = await send("POST", "/api/v1/admin/invitations",
      { email, proof }, admin.access_token, base);
    if (result.status === 201) {
      elements.invitation.value = result.body.invitation_token;
      elements.notice.textContent = "Invitation ready. Run the flow within 24 hours.";
    } else if (result.status === 401) {
      elements.notice.textContent = "Verification failed. Sign in again and use a different code for confirmation.";
    } else {
      elements.notice.textContent = "Invitation failed. " + describe(result);
    }
  } finally {
    const logout = await send("POST", "/api/v1/auth/logout",
      { refresh_token: admin.refresh_token }, admin.access_token, base);
    if (logout.status !== 204) {
      elements.notice.textContent += " Administrator sign-out could not be confirmed.";
    }
    setBusy(false);
  }
}

async function runAll() {
  if (!elements.invitation.value) {
    elements.notice.textContent = "Enter an invitation or issue one with the local administrator.";
    return;
  }
  setBusy(true);
  elements.notice.textContent = "";
  elements.log.innerHTML = "";

  for (const [index, step] of steps.entries()) {
    const result = await step.run();
    markStep(index, result, step.expectation);
    logEntry(step, result);
    renderState();
    if (verdict(result, step.expectation).kind === "unexpected") {
      elements.notice.textContent = "Stopped at “" + step.title + "”. Check the transcript.";
      break;
    }
  }

  elements.invitation.value = "";
  setBusy(false);
}

function reset() {
  session.accessToken = null;
  session.refreshToken = null;
  session.spentRefreshToken = null;
  session.userId = null;
  elements.invitation.value = "";
  elements.adminPassword.value = "";
  elements.adminTotp.value = "";
  elements.notice.textContent = "";

  elements.password.value = crypto.randomUUID();
  elements.email.value = `casey-${Math.random().toString(36).slice(2, 8)}@bank.example`;
  elements.log.innerHTML = '<p class="empty">Nothing sent yet.</p>';

  renderSteps();
  renderState();
}

elements.issue.addEventListener("click", issueInvitation);
elements.runAll.addEventListener("click", runAll);
elements.reset.addEventListener("click", reset);

reset();
