/* Shared browser helpers for CHILDSHIELD */
window.CS = (function () {
  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(message, kind = "info") {
    let wrap = document.getElementById("toastContainer");
    if (!wrap) {
      wrap = document.createElement("div");
      wrap.id = "toastContainer";
      wrap.className = "toast-container";
      document.body.appendChild(wrap);
    }
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    wrap.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s";
      setTimeout(() => el.remove(), 260);
    }, 3800);
  }

  async function api(url, opts = {}) {
    const headers = opts.headers ? { ...opts.headers } : {};
    if (opts.body && !(opts.body instanceof FormData) && typeof opts.body === "object") {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, { credentials: "same-origin", ...opts, headers });
    let data = null;
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      data = await res.json();
    } else {
      data = { detail: await res.text() };
    }
    if (!res.ok) {
      const msg = (data && (data.detail || data.message)) || `Request failed (${res.status})`;
      throw new Error(msg);
    }
    return data;
  }

  function priorityBadge(p) {
    const key = (p || "Medium").toLowerCase();
    return `<span class="badge badge-${key}">${escapeHtml(p || "Medium")}</span>`;
  }

  function statusBadge(s) {
    if (s === "Resolved" || s === "Closed") return `<span class="badge badge-success">${escapeHtml(s)}</span>`;
    if (s === "Action Initiated") return `<span class="badge badge-navy">${escapeHtml(s)}</span>`;
    if (s === "Verification in Progress") return `<span class="badge badge-medium">${escapeHtml(s)}</span>`;
    return `<span class="badge badge-neutral">${escapeHtml(s || "Submitted")}</span>`;
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleDateString("en-IN", { day: "2-digit", month: "short", year: "numeric" });
    } catch {
      return String(iso).slice(0, 10);
    }
  }

  function fmtDateTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleString("en-IN", {
        day: "2-digit",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return String(iso).slice(0, 16);
    }
  }

  async function logout() {
    try {
      await api("/api/auth/logout", { method: "POST" });
      window.location.href = "/";
    } catch (e) {
      toast(e.message, "error");
    }
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.add("open");
  }

  function closeModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.remove("open");
  }

  async function loadNotifications() {
    const listEl = document.getElementById("notifList");
    const countEl = document.getElementById("notifCount");
    if (!listEl) return;
    try {
      const data = await api("/api/notifications");
      const items = data.notifications || [];
      const unread = items.filter((n) => !n.is_read).length;
      if (countEl) {
        countEl.textContent = unread > 0 ? String(unread) : "";
        countEl.style.display = unread > 0 ? "grid" : "none";
      }
      if (!items.length) {
        listEl.innerHTML = `<div class="notif-item" style="color:#64748b;">No notifications yet.</div>`;
        return;
      }
      listEl.innerHTML = items
        .map(
          (n) => `
          <div class="notif-item ${n.is_read ? "" : "unread"}">
            <div style="font-weight:700;color:#0b192c;margin-bottom:2px;">${escapeHtml(n.title)}</div>
            <div style="color:#475569;">${escapeHtml(n.message)}</div>
            <div style="font-size:0.72rem;color:#94a3b8;margin-top:4px;">${fmtDateTime(n.created_at)}</div>
          </div>`
        )
        .join("");
    } catch {
      listEl.innerHTML = `<div class="notif-item" style="color:#64748b;">Unable to load notifications.</div>`;
    }
  }

  async function markNotificationsRead() {
    try {
      await api("/api/notifications/read-all", { method: "POST" });
      await loadNotifications();
    } catch (e) {
      toast(e.message, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.getElementById("navToggle");
    const links = document.getElementById("navLinks");
    if (toggle && links) {
      toggle.addEventListener("click", () => links.classList.toggle("open"));
    }
    const notifBtn = document.getElementById("notifBtn");
    const notifPanel = document.getElementById("notifPanel");
    if (notifBtn && notifPanel) {
      notifBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        notifPanel.classList.toggle("open");
        if (notifPanel.classList.contains("open")) {
          loadNotifications();
        }
      });
      document.addEventListener("click", () => notifPanel.classList.remove("open"));
      notifPanel.addEventListener("click", (e) => e.stopPropagation());
    }
  });

  return {
    escapeHtml,
    toast,
    api,
    priorityBadge,
    statusBadge,
    fmtDate,
    fmtDateTime,
    logout,
    openModal,
    closeModal,
    loadNotifications,
    markNotificationsRead,
  };
})();
