import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { api } from "../../services/api";
import type { UserResponse } from "../../types/api";

interface AuthContextValue {
  token: string | null;
  user: UserResponse | null;
  loading: boolean;
  bootstrapRequired: boolean;
  refreshBootstrap: () => Promise<void>;
  login: (username: string, password: string) => Promise<void>;
  bootstrapAdmin: (username: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);
const TOKEN_STORAGE_KEY = "secplatform_jwt";

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(() =>
    sessionStorage.getItem(TOKEN_STORAGE_KEY),
  );
  const [user, setUser] = useState<UserResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [bootstrapRequired, setBootstrapRequired] = useState<boolean>(false);

  const refreshBootstrap = useCallback(async () => {
    try {
      const status = await api.auth.bootstrapStatus();
      setBootstrapRequired(status.bootstrap_required);
    } catch {
      setBootstrapRequired(false);
    }
  }, []);

  const logout = useCallback(() => {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    setToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    let active = true;
    async function init() {
      setLoading(true);
      await refreshBootstrap();
      if (token) {
        try {
          const me = await api.auth.me(token);
          if (active) setUser(me);
        } catch {
          if (active) logout();
        }
      }
      if (active) setLoading(false);
    }
    void init();
    return () => {
      active = false;
    };
  }, [token, refreshBootstrap, logout]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await api.auth.login(username, password);
    sessionStorage.setItem(TOKEN_STORAGE_KEY, res.access_token);
    setToken(res.access_token);
    const me = await api.auth.me(res.access_token);
    setUser(me);
    setBootstrapRequired(false);
  }, []);

  const bootstrapAdmin = useCallback(
    async (username: string, password: string) => {
      await api.auth.bootstrap(username, password);
      await login(username, password);
    },
    [login],
  );

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        loading,
        bootstrapRequired,
        refreshBootstrap,
        login,
        bootstrapAdmin,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
