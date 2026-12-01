import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import AutomatonGraph from "../components/AutomatonGraph";
import { EmptyState, ErrorState, LoadingState } from "../components/StateViews";
import {
  getRuleAutomaton,
  getScanAlerts,
  getScanTrace,
  listRules,
  listScans,
  simulateRule,
} from "../services/api";

function toArray(entry) {
  if (!entry) return [];
  return Array.isArray(entry) ? entry : [entry];
}

export default function AutomataLabPage() {
  const [searchParams] = useSearchParams();

  const [scans, setScans] = useState([]);
  const [rules, setRules] = useState([]);
  const [scanId, setScanId] = useState(searchParams.get("scanId") || "");
  const [ruleId, setRuleId] = useState(searchParams.get("rule") || "R1");
  const [ip, setIp] = useState(searchParams.get("ip") || "");
  const [ipOptions, setIpOptions] = useState([]);

  const [mode, setMode] = useState("scan"); // "scan" | "simulate"
  const [customInput, setCustomInput] = useState("FFFS");

  const [automaton, setAutomaton] = useState(null);
  const [traceData, setTraceData] = useState(null);
  const [stepIndex, setStepIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speedMs, setSpeedMs] = useState(700);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([listScans(), listRules()])
      .then(([scanList, ruleList]) => {
        setScans(scanList);
        setRules(ruleList);
        if (!scanId && scanList.length > 0) {
          setScanId(String(scanList[0].id));
        }
        if (!ruleId && ruleList.length > 0) {
          setRuleId(ruleList[0].id);
        }
        if (scanList.length === 0) {
          setMode("simulate");
        }
      })
      .catch((err) => setError(err.message || "Failed to initialize Automata Lab"))
      .finally(() => setLoading(false));
  }, []);

  // Load IP choices for selected scan
  useEffect(() => {
    if (!scanId) return;
    getScanAlerts(scanId, { limit: 200 })
      .then((res) => {
        const ips = Array.from(new Set((res.items || []).map((a) => a.source_ip)));
        setIpOptions(ips);
        if (!ip && ips.length > 0) {
          setIp(ips[0]);
        }
      })
      .catch(() => {});
  }, [scanId]);

  // Fetch automaton definition whenever ruleId changes
  useEffect(() => {
    if (!ruleId) return;
    getRuleAutomaton(ruleId)
      .then(setAutomaton)
      .catch((err) => setError(err.message || "Failed to load automaton"));
  }, [ruleId]);

  // Fetch scan trace in "scan" mode
  useEffect(() => {
    if (mode !== "scan" || !scanId || !ruleId || !ip) return;
    setError("");
    setPlaying(false);
    setStepIndex(0);
    getScanTrace(scanId, ruleId, ip)
      .then((res) => {
        const syms = res.symbols || [];
        const rawTrace = res.trace || [];
        const normalizedTrace =
          rawTrace.length === syms.length && automaton
            ? [automaton.start_state, ...rawTrace]
            : rawTrace;
        setTraceData({ ...res, trace: normalizedTrace });
      })
      .catch((err) => setError(err.message || "Failed to load trace"));
  }, [mode, scanId, ruleId, ip, automaton?.start_state]);

  async function runCustomSimulation(e) {
    if (e) e.preventDefault();
    if (!ruleId) return;
    setError("");
    setPlaying(false);
    setStepIndex(0);
    try {
      const res = await simulateRule(ruleId, customInput);
      const syms = res.symbols.split("");
      setTraceData({
        symbols: syms,
        line_numbers: syms.map((_, idx) => idx + 1),
        raw_lines: syms.map((s, idx) => `Step ${idx + 1}: symbol '${s}'`),
        trace: res.trace,
        accepted: res.accepted,
      });
    } catch (err) {
      setError(err.message || "Simulation failed");
      setTraceData(null);
    }
  }

  const maxStep = traceData?.trace ? traceData.trace.length - 1 : 0;

  useEffect(() => {
    if (!playing) return;
    if (stepIndex >= maxStep) {
      setPlaying(false);
      return;
    }
    const timer = setTimeout(() => {
      setStepIndex((prev) => Math.min(prev + 1, maxStep));
    }, speedMs);
    return () => clearTimeout(timer);
  }, [playing, stepIndex, maxStep, speedMs]);

  const currentStates = useMemo(() => {
    if (!traceData?.trace?.length) {
      return automaton ? [automaton.start_state] : [];
    }
    return toArray(traceData.trace[stepIndex]);
  }, [traceData, stepIndex, automaton]);

  const lastTransition = useMemo(() => {
    if (!traceData?.trace || stepIndex <= 0) return null;
    return {
      from: toArray(traceData.trace[stepIndex - 1]),
      to: toArray(traceData.trace[stepIndex]),
    };
  }, [traceData, stepIndex]);

  const isAccepting = useMemo(() => {
    const accSet = new Set(automaton?.accepting_states || []);
    return currentStates.some(
      (st) => accSet.has(st) || st === "q_match" || st === "matched"
    );
  }, [currentStates, automaton]);

  if (loading) return <LoadingState message="Loading Automata Lab..." />;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Automata Lab</h2>
          <p className="text-xs text-slate-400">
            Step-by-step DFA, NFA, and compiled-regex simulator synced with log lines.
          </p>
        </div>

        <div className="inline-flex rounded-md border border-slate-700 bg-slate-900 p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setMode("scan")}
            disabled={scans.length === 0}
            className={`rounded px-3 py-1.5 font-medium ${
              mode === "scan" ? "bg-sky-600 text-white" : "text-slate-300 hover:text-white"
            } disabled:opacity-40`}
          >
            Scan Trace
          </button>
          <button
            type="button"
            onClick={() => setMode("simulate")}
            className={`rounded px-3 py-1.5 font-medium ${
              mode === "simulate" ? "bg-sky-600 text-white" : "text-slate-300 hover:text-white"
            }`}
          >
            Try Your Own Input
          </button>
        </div>
      </div>

      {/* Controls Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4 text-xs">
        <div>
          <label htmlFor="lab-rule" className="block text-slate-400 mb-1">Rule</label>
          <select
            id="lab-rule"
            value={ruleId}
            onChange={(e) => setRuleId(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          >
            {rules.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id} — {r.name} ({r.type.toUpperCase()})
              </option>
            ))}
          </select>
        </div>

        {mode === "scan" ? (
          <>
            <div>
              <label htmlFor="lab-scan" className="block text-slate-400 mb-1">Scan</label>
              <select
                id="lab-scan"
                value={scanId}
                onChange={(e) => setScanId(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    #{s.id} — {s.filename}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="lab-ip" className="block text-slate-400 mb-1">Source IP</label>
              <div className="flex gap-1.5">
                <input
                  id="lab-ip"
                  list="lab-ip-options"
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                  placeholder="Enter or pick IP"
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                />
                <datalist id="lab-ip-options">
                  {ipOptions.map((opt) => (
                    <option key={opt} value={opt} />
                  ))}
                  <option value="unknown" />
                </datalist>
              </div>
            </div>
          </>
        ) : (
          <form onSubmit={runCustomSimulation} className="sm:col-span-2 flex items-end gap-2">
            <div className="flex-1">
              <label htmlFor="lab-custom-input" className="block text-slate-400 mb-1">
                Symbol String (e.g. FFFS or FNND)
              </label>
              <input
                id="lab-custom-input"
                type="text"
                value={customInput}
                onChange={(e) => setCustomInput(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>
            <button
              type="submit"
              className="rounded bg-sky-600 px-4 py-1.5 font-medium text-white hover:bg-sky-500"
            >
              Simulate
            </button>
          </form>
        )}
      </div>

      {error && <ErrorState message={error} />}

      {isAccepting && (
        <div
          role="status"
          className="rounded-lg border border-emerald-600/80 bg-emerald-950/60 px-4 py-2.5 text-sm font-semibold text-emerald-200"
        >
          Accepted! Automaton entered accepting state ({currentStates.join(", ")}) at step {stepIndex}.
        </div>
      )}

      {/* Main Workspace: Graph + Log Lines Side Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-4">
          <AutomatonGraph
            automaton={automaton}
            activeStates={currentStates}
            lastTransition={lastTransition}
          />

          {/* Playback Controls */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => { setPlaying(false); setStepIndex(0); }}
                disabled={!traceData || stepIndex === 0}
                className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 font-medium hover:bg-slate-700 disabled:opacity-40"
              >
                Reset
              </button>
              <button
                type="button"
                onClick={() => { setPlaying(false); setStepIndex((s) => Math.max(0, s - 1)); }}
                disabled={!traceData || stepIndex === 0}
                className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 font-medium hover:bg-slate-700 disabled:opacity-40"
              >
                Back
              </button>
              <button
                type="button"
                onClick={() => setPlaying((p) => !p)}
                disabled={!traceData || maxStep === 0}
                className="rounded bg-sky-600 px-4 py-1.5 font-medium text-white hover:bg-sky-500 disabled:opacity-40"
              >
                {playing ? "Pause" : "Play"}
              </button>
              <button
                type="button"
                onClick={() => { setPlaying(false); setStepIndex((s) => Math.min(maxStep, s + 1)); }}
                disabled={!traceData || stepIndex >= maxStep}
                className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 font-medium hover:bg-slate-700 disabled:opacity-40"
              >
                Step
              </button>
            </div>

            <div className="flex items-center gap-3">
              <span className="font-mono text-slate-300">
                Step {stepIndex} / {maxStep} · State:{" "}
                <strong className="text-emerald-300">{`{${currentStates.join(", ")}}`}</strong>
              </span>
              <label className="flex items-center gap-1.5 text-slate-400">
                Speed
                <input
                  type="range"
                  min={150}
                  max={1500}
                  step={50}
                  value={speedMs}
                  onChange={(e) => setSpeedMs(Number(e.target.value))}
                  aria-label="Playback speed"
                  className="w-24"
                />
              </label>
            </div>
          </div>

          {/* Token Tape */}
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <div className="text-xs font-semibold text-slate-300 mb-2">Token Tape</div>
            {!traceData?.symbols?.length ? (
              <p className="text-xs text-slate-500">No symbols loaded.</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {traceData.symbols.map((sym, idx) => {
                  const isCurrent = stepIndex > 0 && idx === stepIndex - 1;
                  const isProcessed = stepIndex > 0 && idx < stepIndex - 1;
                  return (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => { setPlaying(false); setStepIndex(idx + 1); }}
                      className={`h-8 w-8 rounded font-mono text-xs font-bold border transition-all ${
                        isCurrent
                          ? "border-emerald-400 bg-emerald-500/30 text-emerald-100 scale-110"
                          : isProcessed
                            ? "border-sky-700 bg-sky-950/60 text-sky-200"
                            : "border-slate-700 bg-slate-950 text-slate-400"
                      }`}
                      title={`Line ${traceData.line_numbers?.[idx] ?? idx + 1}`}
                    >
                      {sym}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Synced Log Lines Side Panel */}
        <aside className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 flex flex-col">
          <h3 className="text-sm font-semibold text-slate-200 mb-2">Synced Log Lines</h3>
          {!traceData?.raw_lines?.length ? (
            <EmptyState title="No log lines" description="Pick a scan and IP, or run a custom simulation." />
          ) : (
            <div className="flex-1 max-h-[460px] overflow-y-auto space-y-1.5 font-mono text-xs">
              {traceData.raw_lines.map((line, idx) => {
                const isActiveLine = stepIndex > 0 && idx === stepIndex - 1;
                return (
                  <div
                    key={idx}
                    onClick={() => { setPlaying(false); setStepIndex(idx + 1); }}
                    className={`cursor-pointer rounded border p-2 break-all transition-colors ${
                      isActiveLine
                        ? "border-emerald-500 bg-emerald-950/50 text-emerald-100"
                        : "border-slate-800 bg-slate-950 text-slate-300 hover:border-slate-700"
                    }`}
                  >
                    <span className="text-slate-500 mr-2">
                      L{traceData.line_numbers?.[idx] ?? idx + 1} [{traceData.symbols?.[idx]}]:
                    </span>
                    {line}
                  </div>
                );
              })}
            </div>
          )}
        </aside>
      </div>

      {/* Formal Definition Panel */}
      {automaton && (
        <section className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3 text-xs">
          <h3 className="text-sm font-semibold text-slate-200">
            Formal Definition ({automaton.type?.toUpperCase()})
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono">
            <div><span className="text-slate-400">Q:</span> {`{${automaton.states.slice(0, 20).join(", ")}${automaton.states.length > 20 ? ", ..." : ""}}`} ({automaton.states.length})</div>
            <div><span className="text-slate-400">Σ:</span> {`{${automaton.alphabet.slice(0, 20).join(", ")}${automaton.alphabet.length > 20 ? ", ..." : ""}}`}</div>
            <div><span className="text-slate-400">q₀:</span> {automaton.start_state}</div>
            <div><span className="text-slate-400">F:</span> {`{${automaton.accepting_states.join(", ")}}`}</div>
          </div>

          {automaton.states.length <= 40 && (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-1.5 pr-3">δ</th>
                    {automaton.alphabet.map((sym) => (
                      <th key={sym} className="py-1.5 px-2">{sym}</th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {automaton.states.map((st) => (
                    <tr key={st} className={currentStates.includes(st) ? "bg-emerald-950/40 text-emerald-200" : ""}>
                      <td className="py-1.5 pr-3 font-bold">
                        {st === automaton.start_state ? "→ " : ""}
                        {automaton.accepting_states.includes(st) ? `*${st}` : st}
                      </td>
                      {automaton.alphabet.map((sym) => {
                        const val = automaton.transitions?.[st]?.[sym];
                        const display = Array.isArray(val) ? `{${val.join(",")}}` : (val || "∅");
                        return <td key={sym} className="py-1.5 px-2">{display}</td>;
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
