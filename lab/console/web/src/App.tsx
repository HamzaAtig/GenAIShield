import { useEffect, useState } from "react";
import { Route, Routes } from "react-router-dom";
import { get, hasToken } from "./lib/api";
import { usePrefs } from "./lib/prefs";
import { GuideProvider } from "./lib/guide";
import { StackProvider } from "./lib/stack";
import type { LaunchState } from "./lib/types";
import Sidebar from "./components/Sidebar";
import { Notice, PageHeader } from "./components/ui";
import Overview from "./pages/Overview";
import Launch from "./pages/Launch";
import History from "./pages/History";
import RunReport, { LatestRun } from "./pages/RunReport";
import References from "./pages/References";
import Catalogue from "./pages/Catalogue";
import Modes from "./pages/Modes";
import Targets from "./pages/Targets";

function Locked() {
  const { t } = usePrefs();
  return (
    <div className="max-w-xl mx-auto mt-24 px-6">
      <PageHeader title={t("locked.title")} />
      <Notice tone="human">
        <p>{t("locked.body")}</p>
        <pre className="mt-2 font-mono text-xs">{t("locked.command")}</pre>
      </Notice>
    </div>
  );
}

export default function App() {
  const [open, setOpen] = useState(hasToken());
  const [running, setRunning] = useState(false);
  const [demo, setDemo] = useState(false);
  const { t } = usePrefs();

  useEffect(() => {
    const lock = () => setOpen(false);
    window.addEventListener("lab-console-locked", lock);
    return () => window.removeEventListener("lab-console-locked", lock);
  }, []);

  // The menu shows that a test is running, on every page.
  useEffect(() => {
    if (!open) return;
    const read = () => get<LaunchState>("/api/launch").then((s) => { setRunning(s.run.state === "running"); setDemo(Boolean(s.lab.demo)); }).catch(() => undefined);
    read();
    const timer = setInterval(read, 10000);
    return () => clearInterval(timer);
  }, [open]);

  if (!open) return <Locked />;
  return (
    <GuideProvider>
      <StackProvider>
      <div className="flex min-h-screen">
        <Sidebar running={running} />
        <main className="flex-1 min-w-0 px-6 py-5">
          <div className="max-w-6xl mx-auto">
            {demo && <div className="mb-4"><Notice tone="warn">{t("demo.banner")}</Notice></div>}
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/launch" element={<Launch onState={setRunning} />} />
              <Route path="/history" element={<History />} />
              <Route path="/runs/latest" element={<LatestRun />} />
              <Route path="/runs/:id" element={<RunReport />} />
              <Route path="/targets" element={<Targets />} />
              <Route path="/catalogue" element={<Catalogue />} />
              <Route path="/modes" element={<Modes />} />
              <Route path="/references" element={<References />} />
              <Route path="*" element={<Overview />} />
            </Routes>
          </div>
        </main>
      </div>
      </StackProvider>
    </GuideProvider>
  );
}
