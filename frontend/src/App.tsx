import { useCallback, useEffect, useState } from "react";
import { Layout, PAGE_HASH_MAP, type PageKey } from "./components/Layout";
import { useAuth } from "./features/auth/AuthContext";
import { ApiSecurityPage } from "./pages/ApiSecurityPage";
import { AssetsPage } from "./pages/AssetsPage";
import { ConfigurationsPage } from "./pages/ConfigurationsPage";
import { DependenciesPage } from "./pages/DependenciesPage";
import { FindingsPage } from "./pages/FindingsPage";
import { FirmwarePage } from "./pages/FirmwarePage";
import { LoginPage } from "./pages/LoginPage";
import { NetworkPage } from "./pages/NetworkPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ProjectAuditPage } from "./pages/ProjectAuditPage";
import { RemediationPage } from "./pages/RemediationPage";
import { ReportsPage } from "./pages/ReportsPage";
import { ScansPage } from "./pages/ScansPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SourceCodePage } from "./pages/SourceCodePage";
import { TrafficPage } from "./pages/TrafficPage";
import { api } from "./services/api";
import type { EnvironmentResponse } from "./types/api";

function resolvePageFromHash(hash: string): PageKey {
  const clean = hash.trim().toLowerCase();
  for (const [key, val] of Object.entries(PAGE_HASH_MAP) as Array<[PageKey, string]>) {
    if (val === clean) return key;
  }
  return "overview";
}

export function App() {
  const { token, user, loading } = useAuth();
  const [page, setPage] = useState<PageKey>(() => resolvePageFromHash(window.location.hash));
  const [environments, setEnvironments] = useState<EnvironmentResponse[]>([]);
  const [selectedEnvId, setSelectedEnvId] = useState<string>("");
  const [pendingAuditDir, setPendingAuditDir] = useState<string>("");
  const [focusFindingId, setFocusFindingId] = useState<string>("");
  const [focusAssetId, setFocusAssetId] = useState<string>("");

  const navigate = useCallback((nextPage: PageKey) => {
    setPage(nextPage);
    const nextHash = PAGE_HASH_MAP[nextPage];
    if (window.location.hash !== nextHash) {
      window.history.pushState(null, "", nextHash);
    }
  }, []);

  useEffect(() => {
    const onHash = () => setPage(resolvePageFromHash(window.location.hash));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const loadEnvironments = useCallback(
    async (selectId?: string) => {
      if (!token) return;
      try {
        const list = await api.environments.list(token);
        setEnvironments(list);
        if (selectId && list.some((e) => e.id === selectId)) {
          setSelectedEnvId(selectId);
        } else if (list.length > 0 && !list.some((e) => e.id === selectedEnvId)) {
          setSelectedEnvId(list[0].id);
        } else if (list.length === 0) {
          setSelectedEnvId("");
        }
      } catch {
        // Handled per-page if backend is unavailable
      }
    },
    [token, selectedEnvId],
  );

  useEffect(() => {
    if (token && user) {
      void loadEnvironments();
    }
  }, [token, user, loadEnvironments]);

  if (loading) {
    return (
      <div className="login-shell">
        <div className="card login-card">
          <p>Checking local authentication session...</p>
        </div>
      </div>
    );
  }

  if (!token || !user) {
    return <LoginPage />;
  }

  const renderPage = () => {
    switch (page) {
      case "overview":
        return (
          <OverviewPage
            token={token}
            envId={selectedEnvId}
            onNavigate={navigate}
            onQuickProjectAudit={(dirPath) => {
              setPendingAuditDir(dirPath);
              navigate("project-audit");
            }}
            onOpenAsset={(assetId) => {
              setFocusAssetId(assetId);
              navigate("assets");
            }}
            onOpenFinding={(findingId) => {
              setFocusFindingId(findingId);
              navigate("findings");
            }}
          />
        );
      case "project-audit":
        return (
          <ProjectAuditPage
            token={token}
            envId={selectedEnvId}
            initialDirectory={pendingAuditDir}
            onConsumeInitialDirectory={() => setPendingAuditDir("")}
            onAuditCompleted={loadEnvironments}
            onNavigate={navigate}
          />
        );
      case "assets":
        return (
          <AssetsPage
            token={token}
            envId={selectedEnvId}
            initialAssetId={focusAssetId}
          />
        );
      case "scans":
        return <ScansPage token={token} envId={selectedEnvId} />;
      case "code":
        return <SourceCodePage token={token} envId={selectedEnvId} />;
      case "dependencies":
        return <DependenciesPage token={token} envId={selectedEnvId} />;
      case "firmware":
        return <FirmwarePage token={token} envId={selectedEnvId} />;
      case "network":
        return <NetworkPage token={token} envId={selectedEnvId} />;
      case "traffic":
        return <TrafficPage token={token} envId={selectedEnvId} />;
      case "api":
        return <ApiSecurityPage token={token} envId={selectedEnvId} />;
      case "configs":
        return <ConfigurationsPage token={token} envId={selectedEnvId} />;
      case "findings":
        return (
          <FindingsPage
            token={token}
            envId={selectedEnvId}
            initialFindingId={focusFindingId}
          />
        );
      case "remediation":
        return <RemediationPage token={token} envId={selectedEnvId} />;
      case "reports":
        return <ReportsPage token={token} envId={selectedEnvId} />;
      case "settings":
        return (
          <SettingsPage
            token={token}
            envId={selectedEnvId}
            environments={environments}
            onEnvironmentsChanged={loadEnvironments}
          />
        );
    }
  };

  return (
    <Layout
      activePage={page}
      onNavigate={navigate}
      environments={environments}
      selectedEnvId={selectedEnvId}
      onSelectEnv={setSelectedEnvId}
    >
      {renderPage()}
    </Layout>
  );
}
