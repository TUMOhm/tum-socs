# Handover: Unified Cyber Defense Console -> TUM-OpenSIEM Web Console

- **Status:** Historical Integration Note (`DEPRECATED` / Superseded by React Console `Tum.Siem.Web/`)
- **Destination Team:** TUM-OpenSIEM Contributors (`TUMOhm/tum-socs`)
- **Associated Tracking:** [`TUMOhm/tum-socs#2`](https://github.com/TUMOhm/tum-socs/issues/2)

---

## 1. Context & Purpose

The standalone **Interactive Cyber Attack Map & Executive HUD Visualizer** prototype was handed over to be consolidated directly into the **TUM-OpenSIEM** repository alongside the React-based Web Console (`Tum.Siem.Web/`).

---

## 2. Historical Handover Artifacts

| Artifact | Repository Path | Description |
| :--- | :--- | :--- |
| **Standalone Cyber Defense HUD** | `visualizers/index.html` | Static HTML/Canvas cyberpunk HUD prototype supporting visual topology and static demos. |
| **Legacy Telemetry Dashboard** | `docs/tumlog_dashboard.html` | Early standalone static dashboard concept for monitoring `Tum.Log` telemetry. |

*(For active Web Console UI implementation backed by authenticated backend APIs, see `Tum.Siem.Web/` and [`docs/architecture/SYSTEM_ARCHITECTURE.md`](architecture/SYSTEM_ARCHITECTURE.md).)*
