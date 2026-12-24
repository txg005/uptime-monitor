window.PulseWatch = {
  async apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    if (resp.status === 401) {
      window.location.href = "/login";
      throw new Error("Требуется авторизация");
    }
    if (resp.status === 204) {
      return null;
    }
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (!resp.ok) {
      const detail =
        data && typeof data === "object"
          ? Array.isArray(data.detail)
            ? data.detail.map((e) => e.msg || JSON.stringify(e)).join("; ")
            : data.detail || resp.statusText
          : resp.statusText;
      throw new Error(detail || `HTTP ${resp.status}`);
    }
    return data;
  },

  showToast(message, isError = false) {
    const el = document.getElementById("pw-toast");
    if (!el) return;
    el.textContent = message;
    el.style.borderLeftColor = isError ? "var(--down)" : "var(--up)";
    el.classList.add("visible");
    clearTimeout(window.__pwToastTimer);
    window.__pwToastTimer = setTimeout(() => el.classList.remove("visible"), 3600);
  },

  escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  },

  formatTime(iso) {
    if (!iso) return "—";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    return dt.toLocaleString("ru-RU", {
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  },

  formatDuration(seconds) {
    if (seconds === null || seconds === undefined) return "В процессе";
    if (seconds < 60) return `${seconds} с`;
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    if (mins < 60) return `${mins} м ${secs} с`;
    const hours = Math.floor(mins / 60);
    return `${hours} ч ${mins % 60} м`;
  },

  statusBadge(status) {
    const labels = {
      up: "Работает",
      degraded: "Деградация",
      down: "Недоступен",
      maintenance: "Техработы",
      paused: "Пауза",
      unknown: "Ожидает",
      open: "Открыт",
      resolved: "Решён",
    };
    const cls = `badge-${status || "unknown"}`;
    const label = labels[status] || status;
    return `<span class="badge ${cls}"><span class="badge-dot"></span>${this.escapeHtml(label)}</span>`;
  },

  async logout() {
    await fetch("/api/auth/logout", { method: "POST" });
    window.location.href = "/login";
  },
};
