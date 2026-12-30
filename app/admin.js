const loginView = document.querySelector("[data-admin-login]");
const setupView = document.querySelector("[data-admin-setup-required]");
const loadingView = document.querySelector("[data-admin-loading]");
const adminShell = document.querySelector("[data-admin-shell]");
const loginForm = document.querySelector("[data-admin-login-form]");
const feedback = document.querySelector("[data-admin-feedback]");
const dashboardStatus = document.querySelector("[data-dashboard-status]");
const usersList = document.querySelector("[data-users-list]");
const activityList = document.querySelector("[data-activity-list]");
let csrfToken = "";

function setDashboardStatus(message, state = "") {
  dashboardStatus.textContent = message;
  dashboardStatus.dataset.state = state;
}

async function requestJson(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }
  const response = await fetch(url, {
    ...options,
    cache: "no-store",
    credentials: "same-origin",
    headers,
  });
  const result = await response.json();
  if (!response.ok) {
    throw new Error(result.error || "The request could not be completed.");
  }
  return result;
}

function showLogin(message = "") {
  loadingView.hidden = true;
  setupView.hidden = true;
  adminShell.hidden = true;
  loginView.hidden = false;
  feedback.textContent = message;
}

function showDashboard(username) {
  loadingView.hidden = true;
  loginView.hidden = true;
  setupView.hidden = true;
  adminShell.hidden = false;
  document.querySelector("[data-admin-username]").textContent = username;
}

function appendCell(row, value, className = "") {
  const cell = document.createElement("td");
  if (className) {
    cell.className = className;
  }
  cell.textContent = value;
  row.append(cell);
  return cell;
}

function renderUsers(users) {
  usersList.replaceChildren();
  const activeCount = users.filter((user) => !user.is_banned).length;
  document.querySelector("[data-total-users]").textContent = String(users.length);
  document.querySelector("[data-active-users]").textContent = String(activeCount);
  document.querySelector("[data-banned-users]").textContent = String(users.length - activeCount);

  if (users.length === 0) {
    const row = document.createElement("tr");
    const cell = appendCell(row, "No learner accounts yet.", "admin-table-empty");
    cell.colSpan = 5;
    usersList.append(row);
    return;
  }

  for (const user of users) {
    const row = document.createElement("tr");
    const identity = document.createElement("td");
    const name = document.createElement("strong");
    name.className = "admin-user-name";
    name.textContent = user.name;
    const email = document.createElement("small");
    email.className = "admin-user-email";
    email.textContent = user.email;
    identity.append(name, email);
    row.append(identity);
    appendCell(row, user.whatsapp);
    appendCell(row, formatDate(user.registered_at));

    const status = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = user.is_banned ? "admin-user-badge is-banned" : "admin-user-badge is-active";
    badge.textContent = user.is_banned ? "Banned" : "Active";
    status.append(badge);
    row.append(status);

    const actions = document.createElement("td");
    actions.className = "admin-row-actions";
    const banButton = document.createElement("button");
    banButton.type = "button";
    banButton.className = user.is_banned ? "admin-row-button" : "admin-row-button is-warning";
    banButton.textContent = user.is_banned ? "Unban" : "Ban";
    banButton.addEventListener("click", () => changeBanStatus(user, !user.is_banned));
    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "admin-row-button is-danger";
    deleteButton.textContent = "Delete";
    deleteButton.addEventListener("click", () => deleteUser(user));
    actions.append(banButton, deleteButton);
    row.append(actions);
    usersList.append(row);
  }
}

function formatDate(value) {
  const date = new Date(`${value.replace(" ", "T")}Z`);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function renderActivity(activity) {
  activityList.replaceChildren();
  document.querySelector("[data-total-activity]").textContent = String(activity.length);
  if (activity.length === 0) {
    const row = document.createElement("tr");
    const cell = appendCell(row, "No login attempts recorded yet.", "admin-table-empty");
    cell.colSpan = 3;
    activityList.append(row);
    return;
  }

  for (const entry of activity) {
    const row = document.createElement("tr");
    appendCell(row, entry.email);
    const resultCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `admin-activity-badge result-${entry.outcome}`;
    badge.textContent = entry.outcome === "success"
      ? "Successful"
      : entry.outcome === "banned"
        ? "Blocked · banned"
        : "Unsuccessful";
    resultCell.append(badge);
    row.append(resultCell);
    appendCell(row, formatDate(entry.occurred_at));
    activityList.append(row);
  }
}

async function refreshDashboard() {
  setDashboardStatus("");
  try {
    const [usersResult, activityResult] = await Promise.all([
      requestJson("/api/admin/users"),
      requestJson("/api/admin/login-activity"),
    ]);
    renderUsers(usersResult.users);
    renderActivity(activityResult.activity);
    return true;
  } catch (error) {
    setDashboardStatus(error instanceof Error ? error.message : "Unable to load admin data.", "error");
    return false;
  }
}

async function changeBanStatus(user, banned) {
  const action = banned ? "ban" : "unban";
  if (!window.confirm(`${action === "ban" ? "Ban" : "Unban"} ${user.name}?`)) {
    return;
  }
  try {
    const result = await requestJson(`/api/admin/users/${user.id}/ban`, {
      method: "POST",
      body: JSON.stringify({ banned }),
    });
    if (await refreshDashboard()) {
      setDashboardStatus(result.message, "success");
    }
  } catch (error) {
    setDashboardStatus(error instanceof Error ? error.message : `Unable to ${action} this user.`, "error");
  }
}

async function deleteUser(user) {
  if (!window.confirm(`Permanently delete ${user.name} (${user.email})? This cannot be undone.`)) {
    return;
  }
  try {
    const result = await requestJson(`/api/admin/users/${user.id}`, { method: "DELETE" });
    if (await refreshDashboard()) {
      setDashboardStatus(result.message, "success");
    }
  } catch (error) {
    setDashboardStatus(error instanceof Error ? error.message : "Unable to delete this user.", "error");
  }
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  feedback.textContent = "";
  const button = loginForm.querySelector('button[type="submit"]');
  button.disabled = true;
  try {
    const data = new FormData(loginForm);
    const result = await requestJson("/api/admin/login", {
      method: "POST",
      body: JSON.stringify({
        username: data.get("username"),
        password: data.get("password"),
      }),
    });
    csrfToken = result.csrfToken;
    loginForm.reset();
    window.alert("Administrator sign-in successful.");
    showDashboard(result.username);
    await refreshDashboard();
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unable to sign in.";
    feedback.textContent = message;
    window.alert(message);
  } finally {
    button.disabled = false;
  }
});

document.querySelectorAll("[data-admin-view]").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll("[data-admin-view]").forEach((item) => {
      item.classList.toggle("is-active", item === button);
      if (item === button) {
        item.setAttribute("aria-current", "page");
      } else {
        item.removeAttribute("aria-current");
      }
    });
    document.querySelectorAll("[data-view-panel]").forEach((panel) => {
      panel.hidden = panel.dataset.viewPanel !== button.dataset.adminView;
    });
  });
});

document.querySelectorAll("[data-refresh]").forEach((button) => {
  button.addEventListener("click", refreshDashboard);
});

document.querySelectorAll("[data-admin-logout]").forEach((button) => {
  button.addEventListener("click", async () => {
    try {
      await requestJson("/api/admin/logout", { method: "POST", body: "{}" });
      csrfToken = "";
      loginForm.reset();
      showLogin("You have signed out.");
    } catch (error) {
      setDashboardStatus(error instanceof Error ? error.message : "Unable to sign out.", "error");
    }
  });
});

async function initializeAdminDashboard() {
  try {
    const result = await requestJson("/api/admin/status");
    if (result.authenticated) {
      csrfToken = result.csrfToken;
      showDashboard(result.username);
      await refreshDashboard();
    } else if (result.configured) {
      showLogin();
    } else {
      loadingView.hidden = true;
      setupView.hidden = false;
    }
  } catch (error) {
    showLogin(error instanceof Error ? error.message : "Unable to verify admin access.");
  }
}

initializeAdminDashboard();
