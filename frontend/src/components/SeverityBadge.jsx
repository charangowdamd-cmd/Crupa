const STYLES = {
  Critical: "bg-red-950/80 text-red-300 border-red-700/70",
  High: "bg-orange-950/80 text-orange-300 border-orange-700/70",
  Medium: "bg-amber-950/80 text-amber-300 border-amber-700/70",
  Low: "bg-sky-950/80 text-sky-300 border-sky-700/70",
};

export default function SeverityBadge({ severity }) {
  const cls = STYLES[severity] || "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold ${cls}`}>
      {severity || "Unknown"}
    </span>
  );
}
