import { Suspense, lazy, useEffect, useState } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { LoadingState } from "./components/StateViews";
import { getAuthStatus, verifyApiToken } from "./services/api";

const OverviewPage = lazy(() => import("./pages/OverviewPage"));
const LogAnalyzerPage = lazy(() => import("./pages/LogAnalyzerPage"));
const DetectionResultsPage = lazy(() => import("./pages/DetectionResultsPage"));
const AutomataLabPage = lazy(() => import("./pages/AutomataLabPage"));
const RulesManagerPage = lazy(() => import("./pages/RulesManagerPage"));
const HistoryComparisonPage = lazy(() => import("./pages/HistoryComparisonPage"));
const SettingsPage = lazy(() => import("./pages/SettingsPage"));

export default function App() {
  return (
    <AuthGate>
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route
            path="/"
            element={
              <Suspense fallback={<LoadingState message="Loading Overview..." />}>
                <OverviewPage />
              </Suspense>
            }
          />
          <Route
            path="/analyze"
            element={
              <Suspense fallback={<LoadingState message="Loading Log Analyzer..." />}>
                <LogAnalyzerPage />
              </Suspense>
            }
          />
          <Route
            path="/results"
            element={
              <Suspense fallback={<LoadingState message="Loading Detection Results..." />}>
                <DetectionResultsPage />
              </Suspense>
            }
          />
          <Route
            path="/lab"
            element={
              <Suspense fallback={<LoadingState message="Loading Automata Lab..." />}>
                <AutomataLabPage />
              </Suspense>
            }
          />
          <Route
            path="/rules"
            element={
              <Suspense fallback={<LoadingState message="Loading Rules Manager..." />}>
                <RulesManagerPage />
              </Suspense>
            }
          />
          <Route
            path="/history"
            element={
              <Suspense fallback={<LoadingState message="Loading History & Comparison..." />}>
                <HistoryComparisonPage />
              </Suspense>
            }
          />
          <Route path="/settings" element={<Suspense fallback={<LoadingState message="Loading settings..." />}><SettingsPage /></Suspense>} />
        </Route>
      </Routes>
    </BrowserRouter>
    </AuthGate>
  );
}

function AuthGate({ children }) {
  const [required, setRequired] = useState(null);
  const [token, setToken] = useState(sessionStorage.getItem("crupa-api-token") || "");
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    getAuthStatus().then(async (data) => {
      setRequired(data.required);
      const saved = sessionStorage.getItem("crupa-api-token");
      if (!data.required) setAuthorized(true);
      else if (saved) {
        try { await verifyApiToken(saved); setToken(saved); setAuthorized(true); }
        catch { sessionStorage.removeItem("crupa-api-token"); setToken(""); }
      }
    }).catch(() => { setRequired(false); setAuthorized(true); });
  }, []);
  if (required === null) return <LoadingState message="Connecting to CRUPA…" />;
  if (!required || authorized) return children;
  async function submit(event) {
    event.preventDefault(); setError("");
    try { await verifyApiToken(token); sessionStorage.setItem("crupa-api-token", token); setAuthorized(true); }
    catch (err) { setError(err.message); }
  }
  return <main className="auth-screen"><form className="auth-card" onSubmit={submit}><div className="brand-name">CRUPA</div><p>Enter your API access token to open this workspace.</p><input aria-label="API token" type="password" autoComplete="current-password" value={token} onChange={(event) => setToken(event.target.value)} required /><button className="button button-primary" type="submit">Unlock workspace</button>{error && <p role="alert">{error}</p>}</form></main>;
}
