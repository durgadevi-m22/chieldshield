/* Interactive SVG Chart Library for CHILDSHIELD (Zero external CDN dependency) */
window.CSCharts = (function () {
  function getTooltip() {
    let tip = document.getElementById("chartTooltip");
    if (!tip) {
      tip = document.createElement("div");
      tip.id = "chartTooltip";
      tip.className = "chart-tooltip";
      document.body.appendChild(tip);
    }
    return tip;
  }

  function bindTooltips(container) {
    const tip = getTooltip();
    container.querySelectorAll("[data-tip]").forEach((el) => {
      el.addEventListener("mouseenter", () => {
        tip.textContent = el.getAttribute("data-tip");
        tip.style.display = "block";
      });
      el.addEventListener("mousemove", (e) => {
        tip.style.left = `${e.clientX + 12}px`;
        tip.style.top = `${e.clientY - 28}px`;
      });
      el.addEventListener("mouseleave", () => {
        tip.style.display = "none";
      });
    });
  }

  function esc(s) {
    return window.CS.escapeHtml(s);
  }

  function renderBarChart(containerId, items, color = "#0d9488", colorMap = null) {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (!items || !items.length) {
      el.innerHTML = `<div style="padding:30px;text-align:center;color:#64748b;">No data available yet.</div>`;
      return;
    }
    const width = 560;
    const height = 250;
    const padL = 36, padR = 16, padT = 18, padB = 56;
    const innerW = width - padL - padR;
    const innerH = height - padT - padB;
    const maxVal = Math.max(1, ...items.map((d) => d.count));
    const step = innerW / items.length;
    const barW = Math.min(48, step * 0.62);

    let grid = "";
    const barSteps = Math.min(4, maxVal);
    for (let i = 0; i <= barSteps; i++) {
      const val = Math.round((maxVal * (barSteps - i)) / barSteps);
      const y = padT + innerH - (val / maxVal) * innerH;
      grid += `<line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="#e2e8f0" stroke-dasharray="3 3"/>`;
      grid += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#64748b" font-size="11">${val}</text>`;
    }

    const shortMap = {
      "Verification in Progress": "Verification",
      "Action Initiated": "Action",
      "Under Review": "In Review",
    };
    let bars = "";
    items.forEach((d, idx) => {
      const bh = (d.count / maxVal) * innerH;
      const x = padL + idx * step + (step - barW) / 2;
      const y = padT + innerH - bh;
      const fill = (colorMap && colorMap[d.label]) || color;
      const shortLabel = shortMap[d.label] || (d.label.length > 14 ? d.label.slice(0, 12) + "…" : d.label);
      bars += `<rect x="${x}" y="${y}" width="${barW}" height="${Math.max(2, bh)}" rx="5" fill="${fill}" style="cursor:pointer;" data-tip="${esc(d.label)}: ${d.count}"/>`;
      bars += `<text x="${x + barW / 2}" y="${y - 5}" text-anchor="middle" fill="#0f172a" font-size="11" font-weight="700">${d.count}</text>`;
      bars += `<text x="${x + barW / 2}" y="${height - 28}" text-anchor="middle" fill="#475569" font-size="11">${esc(shortLabel)}</text>`;
    });

    el.innerHTML = `<svg viewBox="0 0 ${width} ${height}">${grid}${bars}</svg>`;
    bindTooltips(el);
  }

  function renderHorizontalBarChart(containerId, items, color = "#0b192c") {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (!items || !items.length) {
      el.innerHTML = `<div style="padding:30px;text-align:center;color:#64748b;">No data available yet.</div>`;
      return;
    }
    const maxVal = Math.max(1, ...items.map((d) => d.count));
    el.innerHTML = items
      .map((d) => {
        const pct = Math.max(3, Math.round((d.count / maxVal) * 100));
        return `
          <div style="margin-bottom:12px;" data-tip="${esc(d.label)}: ${d.count} case(s)">
            <div style="display:flex;justify-content:space-between;font-size:0.82rem;margin-bottom:4px;">
              <span style="font-weight:600;color:#0f172a;">${esc(d.label)}</span>
              <span style="color:#475569;font-weight:700;">${d.count}</span>
            </div>
            <div style="background:#e2e8f0;border-radius:999px;height:10px;overflow:hidden;">
              <div style="background:${color};width:${pct}%;height:100%;border-radius:999px;transition:width 0.4s;"></div>
            </div>
          </div>`;
      })
      .join("");
    bindTooltips(el);
  }

  function renderDonutChart(containerId, items, colorMap = {}) {
    const el = document.getElementById(containerId);
    if (!el) return;
    const total = items.reduce((acc, d) => acc + d.count, 0);
    if (!total) {
      el.innerHTML = `<div style="padding:30px;text-align:center;color:#64748b;">No data available yet.</div>`;
      return;
    }
    const defaults = ["#0d9488", "#0b192c", "#0284c7", "#d97706", "#dc2626", "#64748b"];
    const r = 68;
    const cx = 92;
    const cy = 92;
    const circ = 2 * Math.PI * r;
    let offset = 0;

    const slices = items
      .map((d, idx) => {
        const frac = d.count / total;
        const dash = frac * circ;
        const col = colorMap[d.label] || defaults[idx % defaults.length];
        const seg = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="transparent" stroke="${col}" stroke-width="26"
          stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${cx} ${cy})"
          style="cursor:pointer;" data-tip="${esc(d.label)}: ${d.count} (${Math.round(frac * 100)}%)"/>`;
        offset += dash;
        return seg;
      })
      .join("");

    const legend = items
      .map((d, idx) => {
        const col = colorMap[d.label] || defaults[idx % defaults.length];
        const pct = Math.round((d.count / total) * 100);
        return `<div style="display:flex;align-items:center;gap:8px;font-size:0.82rem;margin-bottom:6px;">
          <span style="width:11px;height:11px;border-radius:3px;background:${col};flex-shrink:0;"></span>
          <span style="color:#334155;flex:1;">${esc(d.label)}</span>
          <strong style="color:#0b192c;">${d.count} (${pct}%)</strong>
        </div>`;
      })
      .join("");

    el.innerHTML = `
      <div style="display:flex;align-items:center;gap:20px;flex-wrap:wrap;justify-content:center;">
        <svg viewBox="0 0 184 184" style="width:184px;height:184px;flex-shrink:0;">
          ${slices}
          <text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="#0b192c" font-size="22" font-weight="800">${total}</text>
          <text x="${cx}" y="${cy + 16}" text-anchor="middle" fill="#64748b" font-size="11">Total Reports</text>
        </svg>
        <div style="min-width:170px;flex:1;">${legend}</div>
      </div>`;
    bindTooltips(el);
  }

  function renderLineChart(containerId, items, color = "#0284c7") {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (!items || !items.length) {
      el.innerHTML = `<div style="padding:30px;text-align:center;color:#64748b;">No time-series data yet.</div>`;
      return;
    }
    const width = 620, height = 230, padL = 36, padR = 20, padT = 18, padB = 42;
    const innerW = width - padL - padR;
    const innerH = height - padT - padB;
    const maxVal = Math.max(1, ...items.map((d) => d.count));

    const pts = items.map((d, i) => {
      const x = items.length === 1 ? padL + innerW / 2 : padL + (innerW * i) / (items.length - 1);
      const y = padT + innerH - (d.count / maxVal) * innerH;
      return { ...d, x, y };
    });

    const linePath = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x} ${p.y}`).join(" ");
    const areaPath = `${linePath} L ${pts[pts.length - 1].x} ${padT + innerH} L ${pts[0].x} ${padT + innerH} Z`;

    let grid = "";
    const lineSteps = Math.min(3, maxVal);
    for (let i = 0; i <= lineSteps; i++) {
      const val = Math.round((maxVal * (lineSteps - i)) / lineSteps);
      const y = padT + innerH - (val / maxVal) * innerH;
      grid += `<line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="#e2e8f0" stroke-dasharray="3 3"/>`;
      grid += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#64748b" font-size="11">${val}</text>`;
    }

    const dots = pts
      .map((p, idx) => {
        const showLabel = items.length <= 8 || idx % Math.ceil(items.length / 6) === 0 || idx === items.length - 1;
        const lbl = showLabel
          ? `<text x="${p.x}" y="${height - 16}" text-anchor="middle" fill="#64748b" font-size="10">${esc(p.label.slice(5))}</text>`
          : "";
        return `<circle cx="${p.x}" cy="${p.y}" r="4.5" fill="#fff" stroke="${color}" stroke-width="2.5" style="cursor:pointer;" data-tip="${esc(p.label)}: ${p.count} report(s)"/>${lbl}`;
      })
      .join("");

    el.innerHTML = `<svg viewBox="0 0 ${width} ${height}">
      ${grid}
      <path d="${areaPath}" fill="${color}" fill-opacity="0.12"/>
      <path d="${linePath}" fill="none" stroke="${color}" stroke-width="2.5" stroke-linejoin="round"/>
      ${dots}
    </svg>`;
    bindTooltips(el);
  }

  return { renderBarChart, renderHorizontalBarChart, renderDonutChart, renderLineChart };
})();
