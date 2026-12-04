import { NavLink, Outlet } from "react-router-dom";

import { useHealthQuery } from "../api/queries";
import { humanize } from "../lib/format";
import { Icon, type IconName } from "./Icon";

const navigation: Array<{
  to: string;
  label: string;
  icon: IconName;
  end?: boolean;
}> = [
  { to: "/", label: "Overview", icon: "overview", end: true },
  { to: "/endpoints", label: "Endpoints", icon: "endpoints" },
  { to: "/alerts", label: "Alerts", icon: "alerts" },
  { to: "/cases", label: "Cases", icon: "cases" },
  { to: "/knowledge", label: "Knowledge", icon: "knowledge" },
  { to: "/reports", label: "Reports", icon: "reports" },
];

export function AppShell() {
  const health = useHealthQuery();
  const statusLabel = health.isLoading
    ? "Checking API"
    : health.isError
      ? "API unavailable"
      : "API online";
  const statusTone = health.isLoading
    ? "status-pending"
    : health.isError
      ? "status-offline"
      : "status-online";

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">
            <Icon name="shield" size={22} />
          </span>
          <span>
            <strong>SENTINEL</strong>
            <small>dfir / threat hunt</small>
          </span>
        </div>
        <nav className="primary-nav" aria-label="Primary navigation">
          {navigation.map((item) => (
            <NavLink
              className={({ isActive }) => (isActive ? "nav-link active" : "nav-link")}
              end={item.end}
              key={item.to}
              to={item.to}
            >
              <Icon name={item.icon} size={18} />
              <span>{item.label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-footer">
          <span className={`status-dot ${statusTone}`} />
          <span>{statusLabel}</span>
          {health.data ? <small>{humanize(health.data.environment)}</small> : null}
        </div>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <p>wazuh · local-first · analyst-controlled</p>
          <div className="topbar-meta">
            <span className="read-only-pill">read-only</span>
            {health.data ? <span>v{health.data.version}</span> : null}
          </div>
        </header>
        <main className="main-content" id="main-content">
          <Outlet />
        </main>
        <footer className="app-footer">
          Model output is a starting point, not a conclusion. You own the call.
        </footer>
      </div>
    </div>
  );
}
