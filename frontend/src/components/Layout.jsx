import { NavLink, Outlet, useLocation } from "react-router-dom";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", end: true, icon: "◫" },
  { to: "/results", label: "Threats", icon: "⌁" },
  { to: "/analyze", label: "Analyze logs", icon: "⌕" },
  { to: "/rules", label: "Detection rules", icon: "◈" },
  { to: "/lab", label: "Automata lab", icon: "◎" },
  { to: "/history", label: "History & benchmarks", icon: "▤" },
  { to: "/settings", label: "Response settings", icon: "⚙" },
];

const TITLES = { "/": "Threat Center", "/results": "Threats", "/analyze": "Log Analyzer", "/rules": "Detection Rules", "/lab": "Automata Lab", "/history": "History & Benchmarks", "/settings": "Response Settings" };

export default function Layout() {
  const location = useLocation();
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <NavLink to="/" className="brand"><span className="brand-mark">◇</span><span className="brand-name">CRUPA<span className="brand-caption">SECURITY OPERATIONS</span></span></NavLink>
        <div className="workspace-label">WORKSPACE</div>
        <nav aria-label="Main navigation" className="side-nav">
          {NAV_ITEMS.map((item) => <NavLink key={item.to} to={item.to} end={item.end} className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}><span className="nav-icon">{item.icon}</span>{item.label}{item.to === "/results" && <span className="nav-count">Live</span>}</NavLink>)}
        </nav>
        <div className="sidebar-bottom"><div className="status-dot" />API ready <span>local</span><p>CRUPA · open source<br />Automata-based log detection</p></div>
      </aside>
      <main className="main-area">
        <header className="topbar"><div className="breadcrumb">Workspace <span>/</span> <strong>{TITLES[location.pathname] || "Security"}</strong></div><div className="topbar-right"><span className="live-indicator"><i /> Detection engine</span><NavLink to="/analyze" className="button button-primary top-action">＋ New scan</NavLink><div className="avatar" title="Local workspace">C</div></div></header>
        <div className="page-content"><Outlet /></div>
        <footer className="page-footer">CRUPA <span>·</span> Educational security triage <span>·</span> Matches are indicators, not proof of an attack <span>·</span> Developed by CHARAN GOWDA M D</footer>
      </main>
    </div>
  );
}
