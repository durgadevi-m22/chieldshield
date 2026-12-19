/* CHILDSHIELD Generalized Case Map & Heatmap (OpenStreetMap + Leaflet with graceful offline fallback) */
window.CSMap = (function () {
  let map = null;
  let markerLayer = null;
  let heatLayer = null;

  const PRIORITY_COLORS = {
    High: "#dc2626",
    Medium: "#d97706",
    Low: "#0d9488",
  };

  function renderOfflineGrid(container, points) {
    if (!points.length) {
      container.innerHTML = `<div style="display:grid;place-items:center;height:100%;color:#475569;">No cases match the selected filters.</div>`;
      return;
    }
    const minLat = 8.0, maxLat = 32.0, minLng = 68.0, maxLng = 94.0;
    const dots = points
      .map((p) => {
        const left = Math.min(95, Math.max(5, ((p.lng - minLng) / (maxLng - minLng)) * 100));
        const top = Math.min(92, Math.max(8, (1 - (p.lat - minLat) / (maxLat - minLat)) * 100));
        const col = PRIORITY_COLORS[p.priority] || "#0d9488";
        return `<div title="${CS.escapeHtml(p.district)}, ${CS.escapeHtml(p.state)} — ${CS.escapeHtml(p.priority)} (${CS.escapeHtml(p.status)})"
          style="position:absolute;left:${left}%;top:${top}%;transform:translate(-50%,-50%);
          width:26px;height:26px;border-radius:999px;background:${col};opacity:0.35;border:2px solid ${col};"></div>
          <div style="position:absolute;left:${left}%;top:${top}%;transform:translate(-50%,-50%);
          width:10px;height:10px;border-radius:999px;background:${col};"></div>`;
      })
      .join("");
    container.innerHTML = `
      <div style="position:relative;width:100%;height:100%;background:linear-gradient(180deg,#dbeafe 0%,#f0f9ff 100%);">
        <div style="position:absolute;top:12px;left:12px;background:#fff;padding:6px 10px;border-radius:8px;font-size:0.78rem;border:1px solid #cbd5e1;color:#0b192c;">
          Offline Coordinate Plot (OpenStreetMap tiles unavailable in current network)
        </div>
        ${dots}
      </div>`;
  }

  function ensureMap() {
    const container = document.getElementById("caseMap");
    if (!container) return null;
    if (typeof window.L === "undefined") {
      return null;
    }
    if (!map) {
      map = L.map("caseMap", { scrollWheelZoom: true }).setView([21.5, 78.9], 5);
      L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        maxZoom: 14,
        attribution: "&copy; OpenStreetMap contributors | CHILDSHIELD Generalized View",
      }).addTo(map);
      heatLayer = L.layerGroup().addTo(map);
      markerLayer = L.layerGroup().addTo(map);
    }
    return map;
  }

  async function loadMapData() {
    const district = document.getElementById("filterDistrict")?.value || "";
    const category = document.getElementById("filterCategory")?.value || "";
    const priority = document.getElementById("filterPriority")?.value || "";
    const status = document.getElementById("filterStatus")?.value || "";
    const showHeat = document.getElementById("toggleHeat")?.checked ?? true;

    const params = new URLSearchParams();
    if (district) params.set("district", district);
    if (category) params.set("category", category);
    if (priority) params.set("priority", priority);
    if (status) params.set("status", status);

    try {
      const data = await CS.api(`/api/map/cases?${params.toString()}`);
      const points = data.points || [];
      const regions = data.regions || [];

      const container = document.getElementById("caseMap");
      const m = ensureMap();
      if (m) {
        markerLayer.clearLayers();
        heatLayer.clearLayers();

        points.forEach((p) => {
          const color = PRIORITY_COLORS[p.priority] || "#0d9488";
          if (showHeat) {
            const radiusMeters = p.priority === "High" ? 42000 : p.priority === "Medium" ? 30000 : 22000;
            L.circle([p.lat, p.lng], {
              radius: radiusMeters,
              color: color,
              weight: 0,
              fillColor: color,
              fillOpacity: 0.22,
            }).addTo(heatLayer);
          }
          const marker = L.circleMarker([p.lat, p.lng], {
            radius: p.priority === "High" ? 9 : 7,
            color: "#ffffff",
            weight: 2,
            fillColor: color,
            fillOpacity: 0.92,
          });
          marker.bindPopup(`
            <div style="min-width:190px;font-family:Segoe UI,Arial,sans-serif;">
              <div style="font-weight:700;color:#0b192c;margin-bottom:4px;">${CS.escapeHtml(p.district)}, ${CS.escapeHtml(p.state)}</div>
              <div style="font-size:12px;color:#475569;margin-bottom:6px;">${CS.escapeHtml(p.title)}</div>
              <div style="font-size:12px;"><strong>Category:</strong> ${CS.escapeHtml(p.workplace_category)}</div>
              <div style="font-size:12px;"><strong>Priority:</strong> ${CS.escapeHtml(p.priority)}</div>
              <div style="font-size:12px;"><strong>Status:</strong> ${CS.escapeHtml(p.status)}</div>
              <div style="font-size:11px;color:#64748b;margin-top:6px;">Generalized region — exact address withheld.${p.is_demo ? " [DEMO DATA]" : ""}</div>
            </div>
          `);
          marker.addTo(markerLayer);
        });
        if (points.length && district) {
          m.setView([points[0].lat, points[0].lng], 9);
        }
      } else if (container) {
        renderOfflineGrid(container, points);
      }

      const tbody = document.getElementById("regionStatsBody");
      if (tbody) {
        if (!regions.length) {
          tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:#64748b;padding:24px;">No matching regions.</td></tr>`;
        } else {
          tbody.innerHTML = regions
            .map(
              (r) => `
              <tr>
                <td style="padding:9px 10px;"><strong>${CS.escapeHtml(r.district)}</strong><div style="font-size:0.72rem;color:#64748b;">${CS.escapeHtml(r.state)}</div></td>
                <td style="padding:9px 8px;"><strong>${r.total}</strong></td>
                <td style="padding:9px 8px;">${r.high > 0 ? `<span class="badge badge-high">${r.high}</span>` : `<span class="badge badge-neutral">0</span>`}</td>
                <td style="padding:9px 8px;">${r.pending_verification > 0 ? `<span class="badge badge-medium">${r.pending_verification}</span>` : `<span class="badge badge-success">Done</span>`}</td>
                <td style="padding:9px 10px;">${r.resolved}</td>
              </tr>`
            )
            .join("");
        }
      }
      const totalEl = document.getElementById("mapTotalCount");
      if (totalEl) totalEl.textContent = String(points.length);
    } catch (e) {
      CS.toast(e.message, "error");
    }
  }

  return { loadMapData };
})();
