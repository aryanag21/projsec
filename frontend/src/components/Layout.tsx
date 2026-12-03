import { useEffect, useState, type ReactNode } from "react";
import { useAuth } from "../features/auth/AuthContext";
import type { EnvironmentResponse } from "../types/api";

export type PageKey =
  | "overview"
  | "project-audit"
  | "assets"
  | "scans"
  | "code"
  | "dependencies"
  | "firmware"
  | "network"
  | "traffic"
  | "api"
  | "configs"
  | "findings"
  | "remediation"
  | "reports"
  | "settings";

export const PAGE_HASH_MAP: Record<PageKey, string> = {
  overview: "#overview",
  "project-audit": "#audit",
  assets: "#assets",
  scans: "#scans",
  code: "#code",
  dependencies: "#deps",
  firmware: "#firmware",
  network: "#network",
  traffic: "#pcap",
  api: "#api",
  configs: "#drift",
  findings: "#findings",
  remediation: "#fix",
  reports: "#reports",
  settings: "#settings",
};

interface NavSection {
  section: string;
  items: Array<{ key: PageKey; label: string }>;
}

const NAV_SECTIONS: NavSection[] = [
  {
    section: "Command",
    items: [
      { key: "overview", label: "Overview" },
      { key: "project-audit", label: "Audit project" },
      { key: "assets", label: "Assets & graph" },
      { key: "scans", label: "Scans" },
    ],
  },
  {
    section: "Assessment domains",
    items: [
      { key: "code", label: "Source code & secrets" },
      { key: "dependencies", label: "Dependencies & SBOM" },
      { key: "firmware", label: "Firmware analysis" },
      { key: "network", label: "Network & ports" },
      { key: "traffic", label: "Traffic & PCAP" },
      { key: "api", label: "API & web security" },
      { key: "configs", label: "Configurations & drift" },
    ],
  },
  {
    section: "Triage & governance",
    items: [
      { key: "findings", label: "Unified findings" },
      { key: "remediation", label: "Remediation & verify" },
      { key: "reports", label: "Reports" },
      { key: "settings", label: "Settings & prerequisites" },
    ],
  },
];

interface LayoutProps {
  activePage: PageKey;
  onNavigate: (page: PageKey) => void;
  environments: EnvironmentResponse[];
  selectedEnvId: string;
  onSelectEnv: (envId: string) => void;
  children: ReactNode;
}

const THEME_KEY = "secplatform_theme";

export function Layout({
  activePage,
  onNavigate,
  environments,
  selectedEnvId,
  onSelectEnv,
  children,
}: LayoutProps) {
  const { user, logout } = useAuth();
  const [theme, setTheme] = useState<"light" | "dark">(() => {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") return saved;
    if (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches
    ) {
      return "dark";
    }
    return "light";
  });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  return (
    <div className="app">
      <aside className="side">
        <div className="brand">
          <b>SecPlatform Local</b>
          <span>Local-first security auditor</span>
        </div>
        <nav className="nav" aria-label="Main">
          {NAV_SECTIONS.map((group) => (
            <div key={group.section}>
              <div className="grp">{group.section}</div>
              {group.items.map((item) => {
                const active = activePage === item.key;
                return (
                  <a
                    key={item.key}
                    href={PAGE_HASH_MAP[item.key]}
                    aria-current={active ? "page" : undefined}
                    onClick={(e) => {
                      e.preventDefault();
                      onNavigate(item.key);
                    }}
                  >
                    {item.label}
                  </a>
                );
              })}
            </div>
          ))}
        </nav>
      </aside>

      <main className="main">
        <div className="top">
          <div className="env">
            <label htmlFor="env-select">Environment</label>
            <select
              id="env-select"
              value={selectedEnvId}
              onChange={(e) => onSelectEnv(e.target.value)}
            >
              {environments.length === 0 && <option value="">No environments yet</option>}
              {environments.map((env) => (
                <option key={env.id} value={env.id}>
                  {env.name} ({env.os_platform})
                </option>
              ))}
            </select>
          </div>
          <div className="sp" />
          <div className="who">
            <b>{user?.username.toUpperCase()}</b> · {user?.role === "admin" ? "Admin" : "Analyst"}
          </div>
          <button
            id="theme"
            type="button"
            className="btn"
            onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? "Light theme" : "Dark theme"}
          </button>
          <button type="button" className="btn" onClick={logout}>
            Sign out
          </button>
        </div>

        {children}
      </main>
    </div>
  );
}
