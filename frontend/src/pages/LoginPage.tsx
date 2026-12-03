import { useEffect, useState } from "react";
import { useAuth } from "../features/auth/AuthContext";

const THEME_KEY = "secplatform_theme";

export function LoginPage() {
  const { bootstrapRequired, bootstrapAdmin, login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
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

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (bootstrapRequired) {
        await bootstrapAdmin(username.trim(), password);
      } else {
        await login(username.trim(), password);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-shell">
      <div className="card login-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 8,
          }}
        >
          <strong>SecPlatform Local</strong>
          <button
            type="button"
            className="btn"
            onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? "Light theme" : "Dark theme"}
          </button>
        </div>
        <h1 style={{ fontSize: 26, marginTop: 8 }}>
          Local-first security auditing platform
        </h1>
        <p className="page-subtitle" style={{ marginBottom: 16 }}>
          {bootstrapRequired
            ? "First-boot setup: create the initial local administrator account (12+ char password)."
            : "Sign in to access local security assessments, scope controls, and audit logs."}
        </p>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)}>
          <div className="form-row">
            <div className="field" style={{ width: "100%", marginBottom: 6 }}>
              <label htmlFor="login-username">Username</label>
              <input
                id="login-username"
                autoComplete="username"
                required
                minLength={3}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div className="field" style={{ width: "100%", marginBottom: 10 }}>
              <label htmlFor="login-password">Password</label>
              <input
                id="login-password"
                type="password"
                autoComplete={bootstrapRequired ? "new-password" : "current-password"}
                required
                minLength={bootstrapRequired ? 12 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          </div>
          <button type="submit" className="btn primary" style={{ width: "100%" }} disabled={busy}>
            {busy
              ? "Working..."
              : bootstrapRequired
                ? "Create administrator & sign in"
                : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
}
