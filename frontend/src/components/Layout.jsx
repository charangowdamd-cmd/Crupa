import { NavLink, Outlet } from "react-router-dom";

const NAV_ITEMS = [
  { to: "/", label: "Overview" },
  { to: "/analyze", label: "Log Analyzer" },
  { to: "/results", label: "Detection Results" },
  { to: "/lab", label: "Automata Lab" },
  { to: "/rules", label: "Rules Manager" },
  { to: "/history", label: "History & Comparison" },
];

export default function Layout() {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col md:flex-row">
      <aside className="w-full md:w-60 shrink-0 border-b md:border-b-0 md:border-r border-slate-800 bg-slate-900/80 p-4">
        <div className="mb-6">
          <div className="text-xs font-semibold uppercase tracking-wider text-sky-400">TOC Security</div>
          <h1 className="text-lg font-bold text-white">CLPD Detector</h1>
        </div>
        <nav aria-label="Main navigation" className="flex flex-row md:flex-col gap-1 overflow-x-auto">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/"}
              className={({ isActive }) =>
                `whitespace-nowrap rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                    : "text-slate-300 hover:bg-slate-800 hover:text-white"
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
      </aside>
      <main className="flex-1 p-4 md:p-6 overflow-x-hidden">
        <div className="mx-auto max-w-7xl">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
