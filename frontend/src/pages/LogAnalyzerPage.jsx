import { Suspense, lazy, useState } from "react";
import { Link } from "react-router-dom";
import { scanPastedText, uploadScanFile } from "../services/api";
import Stepper from "../components/reactbits/Stepper";

const LineWaves = lazy(() => import("../components/reactbits/LineWaves"));

const MAX_BYTES = 10 * 1024 * 1024;
const PIPELINE_STEPS = ["Upload", "Parse", "Tokenise", "Detect", "Results"];

export default function LogAnalyzerPage() {
  const [file, setFile] = useState(null);
  const [pastedText, setPastedText] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [summary, setSummary] = useState(null);
  const [step, setStep] = useState(1);

  function handleFileChange(e) {
    setError("");
    setSummary(null);
    setStep(1);
    const picked = e.target.files?.[0] || null;
    if (!picked) {
      setFile(null);
      return;
    }
    const lower = picked.name.toLowerCase();
    if (!lower.endsWith(".log") && !lower.endsWith(".txt")) {
      setFile(null);
      setError("Only .log and .txt files are allowed.");
      return;
    }
    if (picked.size > MAX_BYTES) {
      setFile(null);
      setError("File exceeds the 10 MB size limit.");
      return;
    }
    if (picked.size === 0) {
      setFile(null);
      setError("Selected file is empty.");
      return;
    }
    setFile(picked);
  }

  async function runWithStepper(scanFn) {
    setLoading(true);
    setError("");
    setSummary(null);
    setStep(2); // Parse
    const tToken = setTimeout(() => setStep((s) => (s < 3 ? 3 : s)), 120);
    const tDetect = setTimeout(() => setStep((s) => (s < 4 ? 4 : s)), 240);
    try {
      const res = await scanFn();
      clearTimeout(tToken);
      clearTimeout(tDetect);
      setSummary(res);
      setStep(5); // Results
    } catch (err) {
      clearTimeout(tToken);
      clearTimeout(tDetect);
      setError(err.message || "Scan failed");
      setStep(1);
    } finally {
      setLoading(false);
    }
  }

  function handleFileSubmit(e) {
    e.preventDefault();
    if (!file) {
      setError("Please select a valid .log or .txt file.");
      return;
    }
    runWithStepper(() => uploadScanFile(file));
  }

  function handlePasteSubmit(e) {
    e.preventDefault();
    if (!pastedText.trim()) {
      setError("Paste some log lines before running the scan.");
      return;
    }
    runWithStepper(() => scanPastedText(pastedText, "pasted_log.txt"));
  }

  return (
    <div className="space-y-6">
      <div className="relative overflow-hidden rounded-xl border border-slate-800 bg-slate-900/90 p-5">
        <Suspense fallback={null}>
          <LineWaves className="absolute inset-0 z-0 opacity-30" />
        </Suspense>
        <div className="relative z-10">
          <h2 className="text-xl font-bold text-white">Log Analyzer</h2>
          <p className="mt-1 text-xs text-slate-300">
            Upload a .log/.txt file (max 10 MB) or paste log lines directly through the automata pipeline.
          </p>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-800/70 bg-red-950/50 p-3 text-sm text-red-200" role="alert">
          {error}
        </div>
      )}

      <Stepper
        steps={PIPELINE_STEPS}
        currentStep={step}
        canAdvance={Boolean(summary)}
        onStepChange={(target) => {
          if (target === 1) {
            setStep(1);
          } else if (target === 5 && summary) {
            setStep(5);
          }
        }}
      >
        {step === 1 && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <form
              onSubmit={handleFileSubmit}
              className="rounded-lg border border-slate-800 bg-slate-950/70 p-5 space-y-4"
            >
              <h3 className="text-sm font-semibold text-white">Upload Log File</h3>
              <div>
                <label htmlFor="log-file-input" className="block text-xs text-slate-400 mb-2">
                  Accepted formats: .log, .txt (up to 10 MB)
                </label>
                <input
                  id="log-file-input"
                  type="file"
                  accept=".log,.txt"
                  onChange={handleFileChange}
                  className="block w-full text-xs text-slate-300 file:mr-3 file:rounded file:border-0 file:bg-slate-800 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-sky-300 hover:file:bg-slate-700"
                />
              </div>
              {file && (
                <div className="text-xs text-slate-300">
                  Selected: <span className="font-mono">{file.name}</span> ({file.size} bytes)
                </div>
              )}
              <button
                type="submit"
                disabled={loading}
                className="rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 active:bg-sky-700 disabled:opacity-50"
              >
                {loading ? "Scanning..." : "Upload & Scan"}
              </button>
            </form>

            <form
              onSubmit={handlePasteSubmit}
              className="rounded-lg border border-slate-800 bg-slate-950/70 p-5 space-y-4"
            >
              <h3 className="text-sm font-semibold text-white">Paste Log Text</h3>
              <div>
                <label htmlFor="paste-log-input" className="sr-only">
                  Paste log lines
                </label>
                <textarea
                  id="paste-log-input"
                  rows={6}
                  value={pastedText}
                  onChange={(e) => setPastedText(e.target.value)}
                  placeholder="[2026-12-01 10:00:01] 192.168.1.10 - User login failed"
                  className="w-full rounded-md border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="rounded-md bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 active:bg-emerald-700 disabled:opacity-50"
              >
                {loading ? "Scanning..." : "Scan Pasted Text"}
              </button>
            </form>
          </div>
        )}

        {step >= 2 && step <= 4 && (
          <div className="py-8 text-center text-sm text-sky-300" role="status">
            Running pipeline stage: <strong>{PIPELINE_STEPS[step - 1]}</strong>...
          </div>
        )}

        {step === 5 && summary && (
          <section className="rounded-lg border border-emerald-800/60 bg-emerald-950/20 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-emerald-300">
                Scan #{summary.scan_id} Complete ({summary.filename})
              </h3>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  New Scan
                </button>
                <Link
                  to={`/results?scanId=${summary.scan_id}`}
                  className="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
                >
                  Open Detection Results →
                </Link>
              </div>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="rounded bg-slate-900 p-3">
                <div className="text-slate-400">Total Lines</div>
                <div className="mt-1 text-lg font-bold text-white">{summary.total_lines}</div>
              </div>
              <div className="rounded bg-slate-900 p-3">
                <div className="text-slate-400">Malformed Lines</div>
                <div className="mt-1 text-lg font-bold text-white">{summary.malformed_lines}</div>
              </div>
              <div className="rounded bg-slate-900 p-3">
                <div className="text-slate-400">Suspicious Events</div>
                <div className="mt-1 text-lg font-bold text-white">{summary.suspicious_events}</div>
              </div>
              <div className="rounded bg-slate-900 p-3">
                <div className="text-slate-400">Duration</div>
                <div className="mt-1 text-lg font-bold text-white">{summary.duration_ms} ms</div>
              </div>
            </div>
          </section>
        )}
      </Stepper>
    </div>
  );
}
