import { Suspense, lazy } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { LoadingState } from "./components/StateViews";

const OverviewPage = lazy(() => import("./pages/OverviewPage"));
const LogAnalyzerPage = lazy(() => import("./pages/LogAnalyzerPage"));
const DetectionResultsPage = lazy(() => import("./pages/DetectionResultsPage"));
const AutomataLabPage = lazy(() => import("./pages/AutomataLabPage"));
const RulesManagerPage = lazy(() => import("./pages/RulesManagerPage"));
const HistoryComparisonPage = lazy(() => import("./pages/HistoryComparisonPage"));
const SettingsPage = lazy(() => import("./pages/SettingsPage"));

export default function App() {
  return (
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
  );
}
