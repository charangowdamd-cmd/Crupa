import { useEffect, useState } from "react";
import {
  createRule,
  deleteRule,
  listRules,
  simulateRule,
  updateRule,
  exportRules,
  getRuleAudit,
  importRules,
  testRuleFixtures,
} from "../services/api";
import SeverityBadge from "../components/SeverityBadge";
import { EmptyState, ErrorState, LoadingState } from "../components/StateViews";

const EMPTY_FORM = {
  id: "",
  name: "",
  description: "",
  type: "regex",
  scope: "line",
  severity: "High",
  enabled: true,
  pattern: "",
  tags: "",
  references: "",
  false_positive_note: "",
  definitionJson: '{\n  "pattern": "admin",\n  "ignore_case": true\n}',
};

export default function RulesManagerPage() {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [formError, setFormError] = useState("");
  const [editingId, setEditingId] = useState(null);
  const [form, setForm] = useState(EMPTY_FORM);

  const [testRuleId, setTestRuleId] = useState("R1");
  const [testSymbols, setTestSymbols] = useState("FFFS");
  const [testResult, setTestResult] = useState(null);
  const [testError, setTestError] = useState("");
  const [audit, setAudit] = useState([]);
  const [fixtureLines, setFixtureLines] = useState("");
  const [fixtureResult, setFixtureResult] = useState(null);
  const [fixtureError, setFixtureError] = useState("");

  async function load() {
    setLoading(true);
    setError("");
    try {
      const list = await listRules();
      setRules(list);
      setAudit(await getRuleAudit());
      if (list.length > 0 && !list.some((r) => r.id === testRuleId)) {
        setTestRuleId(list[0].id);
      }
    } catch (err) {
      setError(err.message || "Failed to load rules");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleToggle(rule) {
    try {
      await updateRule(rule.id, {
        name: rule.name,
        description: rule.description,
        type: rule.type,
        scope: rule.scope,
        severity: rule.severity,
        enabled: !rule.enabled,
        definition: rule.definition,
        tags: rule.tags || [],
        references: rule.references || [],
        false_positive_note: rule.false_positive_note || "",
      });
      await load();
    } catch (err) {
      setError(err.message || "Failed to toggle rule");
    }
  }

  function startEdit(rule) {
    setEditingId(rule.id);
    setFormError("");
    setForm({
      id: rule.id,
      name: rule.name,
      description: rule.description || "",
      type: rule.type,
      scope: rule.scope,
      severity: rule.severity,
      enabled: rule.enabled,
      tags: (rule.tags || []).join(", "),
      references: (rule.references || []).join("\n"),
      false_positive_note: rule.false_positive_note || "",
      pattern: rule.definition?.pattern || "",
      definitionJson: JSON.stringify(rule.definition, null, 2),
    });
  }

  async function handleSave(e) {
    e.preventDefault();
    setFormError("");
    let defn;
    try {
      if (form.type === "regex" && form.pattern.trim() !== "") {
        defn = { pattern: form.pattern, ignore_case: true };
      } else {
        defn = JSON.parse(form.definitionJson);
      }
    } catch {
      setFormError("Definition must be valid JSON.");
      return;
    }

    try {
      if (editingId) {
        await updateRule(editingId, {
          name: form.name,
          description: form.description,
          type: form.type,
          scope: form.scope,
          severity: form.severity,
          enabled: form.enabled,
          definition: defn,
          tags: form.tags.split(",").map((value) => value.trim()).filter(Boolean),
          references: form.references.split(/\r?\n/).map((value) => value.trim()).filter(Boolean),
          false_positive_note: form.false_positive_note,
        });
      } else {
        await createRule({
          id: form.id.trim(),
          name: form.name,
          description: form.description,
          type: form.type,
          scope: form.scope,
          severity: form.severity,
          enabled: form.enabled,
          definition: defn,
          tags: form.tags.split(",").map((value) => value.trim()).filter(Boolean),
          references: form.references.split(/\r?\n/).map((value) => value.trim()).filter(Boolean),
          false_positive_note: form.false_positive_note,
        });
      }
      setEditingId(null);
      setForm(EMPTY_FORM);
      await load();
    } catch (err) {
      setFormError(err.message || "Rule validation failed");
    }
  }

  async function handleDelete(ruleId) {
    if (!window.confirm(`Delete rule ${ruleId}?`)) return;
    try {
      await deleteRule(ruleId);
      await load();
    } catch (err) {
      setError(err.message || "Failed to delete rule");
    }
  }

  async function handleTestRule(e) {
    e.preventDefault();
    setTestError("");
    setTestResult(null);
    try {
      const res = await simulateRule(testRuleId, testSymbols);
      setTestResult(res);
    } catch (err) {
      setTestError(err.message || "Simulation failed");
    }
  }

  async function handleExport() {
    const data = await exportRules();
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    const a = document.createElement("a"); a.href = url; a.download = "crupa-rules.json"; a.click(); URL.revokeObjectURL(url);
  }
  async function handleImport(event) {
    const file = event.target.files?.[0]; if (!file) return;
    try { const data = JSON.parse(await file.text()); await importRules(Array.isArray(data) ? data : data.rules); await load(); setFormError(""); }
    catch (err) { setFormError(`Import failed: ${err.message}`); }
    event.target.value = "";
  }
  async function handleFixtureTest(event) {
    event.preventDefault(); setFixtureError(""); setFixtureResult(null);
    try { setFixtureResult(await testRuleFixtures(testRuleId, fixtureLines.split(/\r?\n/).filter((line) => line.trim()))); }
    catch (err) { setFixtureError(err.message); }
  }

  if (loading) return <LoadingState message="Loading rules..." />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  return (
    <div className="space-y-6">
      <h2 className="text-xl font-bold text-white">Rules Manager</h2>

      <section className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
        <strong className="text-sm text-white">Rule portability</strong>
        <button className="rounded bg-sky-600 px-3 py-2 text-xs text-white" onClick={handleExport} type="button">Export JSON</button>
        <label className="rounded border border-slate-700 px-3 py-2 text-xs text-slate-200">Import JSON<input className="sr-only" type="file" accept="application/json,.json" onChange={handleImport} /></label>
        <span className="text-xs text-slate-400">Changes are recorded in the local audit history.</span>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-4">
          {rules.length === 0 ? (
            <EmptyState title="No rules configured" />
          ) : (
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 divide-y divide-slate-800">
              {rules.map((r) => (
                <div key={r.id} className="p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-bold text-white">{r.id}</span>
                      <span className="text-sm font-semibold text-slate-100">{r.name}</span>
                      <SeverityBadge severity={r.severity} />
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-mono text-slate-300">
                        {r.type} / {r.scope}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400">{r.description}</p>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <button
                      type="button"
                      onClick={() => handleToggle(r)}
                      className={`rounded px-2.5 py-1 font-medium border ${
                        r.enabled
                          ? "border-emerald-700 bg-emerald-950/60 text-emerald-300"
                          : "border-slate-700 bg-slate-800 text-slate-400"
                      }`}
                    >
                      {r.enabled ? "Enabled" : "Disabled"}
                    </button>
                    <button
                      type="button"
                      onClick={() => startEdit(r)}
                      className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200 hover:bg-slate-700"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(r.id)}
                      className="rounded border border-red-800/70 bg-red-950/40 px-2.5 py-1 text-red-300 hover:bg-red-900/50"
                    >
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Test rule box */}
          <form
            onSubmit={handleTestRule}
            className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3 text-xs"
          >
            <h3 className="text-sm font-semibold text-white">Test Rule Against Symbol String</h3>
            <div className="flex flex-wrap gap-2">
              <select
                value={testRuleId}
                onChange={(e) => setTestRuleId(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              >
                {rules.map((r) => (
                  <option key={r.id} value={r.id}>{r.id} — {r.name}</option>
                ))}
              </select>
              <input
                type="text"
                value={testSymbols}
                onChange={(e) => setTestSymbols(e.target.value)}
                placeholder="FFFS"
                className="flex-1 min-w-40 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
              <button type="submit" className="rounded bg-sky-600 px-4 py-1.5 font-medium text-white hover:bg-sky-500">
                Test
              </button>
            </div>
            {testError && <div className="text-red-300">{testError}</div>}
            {testResult && (
              <div className="rounded bg-slate-950 border border-slate-800 p-2.5 font-mono text-slate-200">
                Result: <strong className={testResult.accepted ? "text-emerald-400" : "text-amber-300"}>
                  {testResult.accepted ? "ACCEPTED" : "REJECTED"}
                </strong>{" "}
                · Trace: {testResult.trace.map((t) => (Array.isArray(t) ? `{${t.join(",")}}` : t)).join(" → ")}
              </div>
            )}
          </form>
          <form onSubmit={handleFixtureTest} className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">Test rule with log fixtures</h3>
            <textarea aria-label="Fixture log lines" rows={3} value={fixtureLines} onChange={(event) => setFixtureLines(event.target.value)} placeholder="Paste one log event per line" className="w-full rounded border border-slate-700 bg-slate-950 p-2 text-slate-100" />
            <button type="submit" className="rounded bg-sky-600 px-3 py-2 text-white">Run fixture</button>
            {fixtureError && <p role="alert" className="text-red-300">{fixtureError}</p>}
            {fixtureResult && <p role="status">{fixtureResult.matched ? `Matched ${fixtureResult.alerts.length} alert(s)` : `No match · ${fixtureResult.malformed_lines} malformed`}</p>}
          </form>
          <section className="rounded-lg border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">Rule change history</h3>
            {audit.length ? <ul className="space-y-2 text-xs text-slate-300">{audit.slice(0, 10).map((entry) => <li key={entry.id}>{entry.action} · <code>{entry.rule_id}</code> · {new Date(entry.changed_at).toLocaleString()}</li>)}</ul> : <p className="text-xs text-slate-400">No rule changes recorded yet.</p>}
          </section>
        </div>

        {/* Create / Edit Form */}
        <form
          onSubmit={handleSave}
          className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3 text-xs h-fit"
        >
          <h3 className="text-sm font-semibold text-white">
            {editingId ? `Edit Rule ${editingId}` : "Create New Rule"}
          </h3>

          {formError && (
            <div className="rounded border border-red-800 bg-red-950/60 p-2 text-red-200" role="alert">
              {formError}
            </div>
          )}

          {!editingId && (
            <div>
              <label className="block text-slate-400 mb-1">Rule ID</label>
              <input
                required
                value={form.id}
                onChange={(e) => setForm({ ...form, id: e.target.value })}
                placeholder="e.g. R7"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
            </div>
          )}

          <div>
            <label className="block text-slate-400 mb-1">Name</label>
            <input
              required
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
            />
          </div>

          <div className="grid grid-cols-3 gap-2">
            <div>
              <label className="block text-slate-400 mb-1">Type</label>
              <select
                value={form.type}
                onChange={(e) => {
                  const t = e.target.value;
                  setForm({ ...form, type: t, scope: t === "regex" ? "line" : "sequence" });
                }}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100"
              >
                <option value="regex">regex</option>
                <option value="dfa">dfa</option>
                <option value="nfa">nfa</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Scope</label>
              <select
                value={form.scope}
                onChange={(e) => setForm({ ...form, scope: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100"
              >
                <option value="line">line</option>
                <option value="sequence">sequence</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Severity</label>
              <select
                value={form.severity}
                onChange={(e) => setForm({ ...form, severity: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100"
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
          </div>

          {form.type === "regex" ? (
            <div>
              <label className="block text-slate-400 mb-1">Regex Pattern</label>
              <input
                value={form.pattern}
                onChange={(e) => setForm({ ...form, pattern: e.target.value })}
                placeholder="e.g. (select\s+\*|passwd)"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>
          ) : (
            <div>
              <label className="block text-slate-400 mb-1">Definition JSON</label>
              <textarea
                rows={6}
                value={form.definitionJson}
                onChange={(e) => setForm({ ...form, definitionJson: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-slate-100"
              />
            </div>
          )}

          <div>
            <label className="block text-slate-400 mb-1">MITRE tags (comma separated)</label>
            <input value={form.tags} onChange={(event) => setForm({ ...form, tags: event.target.value })} className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100" placeholder="T1110, T1078" />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">References (one URL per line)</label>
            <textarea rows={2} value={form.references} onChange={(event) => setForm({ ...form, references: event.target.value })} className="w-full rounded border border-slate-700 bg-slate-950 p-2 text-slate-100" />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">False positive note</label>
            <textarea rows={2} value={form.false_positive_note} onChange={(event) => setForm({ ...form, false_positive_note: event.target.value })} className="w-full rounded border border-slate-700 bg-slate-950 p-2 text-slate-100" />
          </div>

          <div className="flex gap-2">
            <button
              type="submit"
              className="flex-1 rounded bg-sky-600 px-3 py-2 font-medium text-white hover:bg-sky-500"
            >
              {editingId ? "Save Changes" : "Create Rule"}
            </button>
            {editingId && (
              <button
                type="button"
                onClick={() => { setEditingId(null); setForm(EMPTY_FORM); setFormError(""); }}
                className="rounded border border-slate-700 px-3 py-2 text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
            )}
          </div>
        </form>
      </div>
    </div>
  );
}
