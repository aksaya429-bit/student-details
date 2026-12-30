const setupPanel = document.querySelector("[data-setup-panel]");
const loginPanel = document.querySelector("[data-login-panel]");
const dashboard = document.querySelector("[data-dashboard]");
const adminStatus = document.querySelector("[data-admin-status]");
const messageList = document.querySelector("[data-message-list]");
const messageDetails = document.querySelector("[data-message-details]");
let csrfToken = "";
let selectedMessageId = null;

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
    credentials: "same-origin",
    headers,
  });
  const result = await response.json();
  if (!response.ok) {
    throw new Error(result.error || "The request could not be completed.");
  }
  return result;
}

function setStatus(message, state = "") {
  adminStatus.textContent = message;
  adminStatus.dataset.state = state;
}

function showDashboard() {
  setupPanel.hidden = true;
  loginPanel.hidden = true;
  dashboard.hidden = false;
}

function showLogin() {
  setupPanel.hidden = true;
  loginPanel.hidden = false;
  dashboard.hidden = true;
}

async function loadMessages() {
  const result = await requestJson("/api/admin/messages");
  messageList.replaceChildren();
  selectedMessageId = null;
  messageDetails.hidden = true;

  if (result.messages.length === 0) {
    const emptyItem = document.createElement("li");
    emptyItem.className = "admin-empty-state";
    emptyItem.textContent = "There are no contact messages yet.";
    messageList.append(emptyItem);
    return;
  }

  for (const message of result.messages) {
    const item = document.createElement("li");
    item.className = "admin-message-item";

    const summary = document.createElement("div");
    summary.className = "admin-message-summary";
    const name = document.createElement("strong");
    name.textContent = message.name;
    const email = document.createElement("span");
    email.textContent = message.email;
    const date = document.createElement("time");
    date.textContent = message.created_at;
    summary.append(name, email, date);

    const actions = document.createElement("div");
    actions.className = "admin-message-actions";
    const viewButton = document.createElement("button");
    viewButton.className = "admin-secondary-button";
    viewButton.type = "button";
    viewButton.textContent = "View";
    viewButton.addEventListener("click", () => viewMessage(message.id));

    const deleteButton = document.createElement("button");
    deleteButton.className = "admin-danger-button";
    deleteButton.type = "button";
    deleteButton.textContent = "Delete";
    deleteButton.addEventListener("click", () => deleteMessage(message.id));

    actions.append(viewButton, deleteButton);
    item.append(summary, actions);
    messageList.append(item);
  }
}

async function viewMessage(messageId) {
  try {
    const result = await requestJson(`/api/admin/messages/${messageId}`);
    const message = result.message;
    selectedMessageId = message.id;
    messageDetails.querySelector("[data-detail-name]").textContent = message.name;
    messageDetails.querySelector("[data-detail-email]").textContent = message.email;
    messageDetails.querySelector("[data-detail-date]").textContent = message.created_at;
    messageDetails.querySelector("[data-detail-message]").textContent = message.message;
    messageDetails.hidden = false;
    setStatus("");
  } catch (error) {
    setStatus(error instanceof Error ? error.message : "Unable to load this message.", "error");
  }
}

async function deleteMessage(messageId) {
  if (!window.confirm(`Delete message #${messageId}? This cannot be undone.`)) {
    return;
  }

  try {
    await requestJson(`/api/admin/messages/${messageId}`, { method: "DELETE" });
    await loadMessages();
    setStatus("Message deleted.", "success");
  } catch (error) {
    setStatus(error instanceof Error ? error.message : "Unable to delete this message.", "error");
  }
}

document.querySelector("[data-setup-form]").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const formData = new FormData(form);
  const password = formData.get("password");
  if (password !== formData.get("password-confirm")) {
    setStatus("The passwords do not match.", "error");
    return;
  }

  try {
    const result = await requestJson("/api/admin/setup", {
      method: "POST",
      body: JSON.stringify({ username: "aksaya429@gmail.com", password }),
    });
    csrfToken = result.csrfToken;
    form.reset();
    showDashboard();
    await loadMessages();
    setStatus("Admin access is set up.", "success");
  } catch (error) {
    setStatus(error instanceof Error ? error.message : "Unable to set up admin access.", "error");
  }
});

document.querySelector("[data-login-form]").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const formData = new FormData(form);

  try {
    const result = await requestJson("/api/admin/login", {
      method: "POST",
      body: JSON.stringify({
        username: formData.get("username"),
        password: formData.get("password"),
      }),
    });
    csrfToken = result.csrfToken;
    form.reset();
    showDashboard();
    await loadMessages();
    setStatus("");
  } catch (error) {
    setStatus(error instanceof Error ? error.message : "Unable to sign in.", "error");
  }
});

document.querySelector("[data-logout]").addEventListener("click", async () => {
  try {
    await requestJson("/api/admin/logout", { method: "POST" });
    csrfToken = "";
    showLogin();
    setStatus("You have signed out.");
  } catch (error) {
    setStatus(error instanceof Error ? error.message : "Unable to sign out.", "error");
  }
});

document.querySelector("[data-delete-selected]").addEventListener("click", () => {
  if (selectedMessageId !== null) {
    deleteMessage(selectedMessageId);
  }
});

async function initializeAdminPage() {
  try {
    const status = await requestJson("/api/admin/status");
    if (status.authenticated) {
      csrfToken = status.csrfToken;
      showDashboard();
      await loadMessages();
    } else if (status.configured) {
      showLogin();
    } else {
      setupPanel.hidden = false;
      loginPanel.hidden = true;
      dashboard.hidden = true;
    }
  } catch (error) {
    setStatus(error instanceof Error ? error.message : "Unable to connect to the admin service.", "error");
  }
}

initializeAdminPage();
