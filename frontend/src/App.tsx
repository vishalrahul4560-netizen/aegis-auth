import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, KeyRound, Lock, LogOut, Moon, RefreshCw, ScrollText, Shield, ShieldAlert, Sun } from "lucide-react";
import AuthView from "./components/AuthView";
import AuditRbacTab from "./components/AuditRbacTab";
import Logo from "./components/Logo";
import OAuthTab from "./components/OAuthTab";
import SecuritySessionsTab from "./components/SecuritySessionsTab";
import ZeroTrustTab from "./components/ZeroTrustTab";
import { apiFetch, configureAuthBridge } from "./lib/api";
import { decodeJwtParts } from "./lib/pkce";

type Tab = "overview" | "oauth" | "security" | "zerotrust" | "audit";

const VALID_TABS: Tab[] = ["overview", "oauth", "security", "zerotrust", "audit"];

function parseHashRoute(): { view: "login" | "console"; tab: Tab } {
  const raw = window.location.hash.replace(/^#\/?/, "").toLowerCase();
  if (!raw || raw === "login") return { view: "login", tab: "overview" };
  if (VALID_TABS.includes(raw as Tab)) return { view: "console", tab: raw as Tab };
  return { view: "console", tab: "overview" };
}

export default function App() {
  const [theme, setTheme] = useState<"dark" | "light">("light");
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem("aegis_access"));
  const [refreshToken, setRefreshToken] = useState<string | null>(() => sessionStorage.getItem("aegis_refresh"));
  const [prevRefresh, setPrevRefresh] = useState<string | null>(null);
  const [user, setUser] = useState<any>(null);
  const [view, setView] = useState<"login" | "console">(() => {
    const saved = sessionStorage.getItem("aegis_access");
    if (!saved) return "login";
    const initial = parseHashRoute();
    return window.location.hash ? initial.view : "console";
  });
  const [tab, setTab] = useState<Tab>(() => parseHashRoute().tab);
  const [jwks, setJwks] = useState<any>(null);
  const [anomalyBanner, setAnomalyBanner] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");
  const [statusErr, setStatusErr] = useState("");

  const handleClearSession = useCallback(() => {
    sessionStorage.removeItem("aegis_access");
    sessionStorage.removeItem("aegis_refresh");
    setToken(null);
    setRefreshToken(null);
    setPrevRefresh(null);
    setUser(null);
    setAnomalyBanner(false);
    setView("login");
    setTab("overview");
    window.history.replaceState(null, "", "#/login");
  }, []);

  useEffect(() => {
    configureAuthBridge({
      getRefreshToken: () => sessionStorage.getItem("aegis_refresh"),
      onTokensUpdated: (newAccess, newRefresh) => {
        sessionStorage.setItem("aegis_access", newAccess);
        sessionStorage.setItem("aegis_refresh", newRefresh);
        setToken(newAccess);
        setRefreshToken(newRefresh);
      },
      onAuthExpired: () => {
        handleClearSession();
      },
    });
  }, [handleClearSession]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    if (!token) {
      if (window.location.hash !== "#/login") {
        window.history.replaceState(null, "", "#/login");
      }
    } else if (!window.location.hash) {
      window.history.replaceState(null, "", `#/${tab}`);
    }

    const syncFromHash = () => {
      const route = parseHashRoute();
      if (!sessionStorage.getItem("aegis_access")) {
        setView("login");
        setTab("overview");
        return;
      }
      setView(route.view);
      setTab(route.tab);
    };

    window.addEventListener("popstate", syncFromHash);
    window.addEventListener("hashchange", syncFromHash);
    return () => {
      window.removeEventListener("popstate", syncFromHash);
      window.removeEventListener("hashchange", syncFromHash);
    };
  }, [token, tab]);

  const loadUser = useCallback(async (accessToken: string) => {
    try {
      const [me, jwkData] = await Promise.all([
        apiFetch("/auth/me", { token: accessToken }),
        apiFetch("/.well-known/jwks.json"),
      ]);
      setUser(me);
      setJwks(jwkData);
    } catch {
      handleClearSession();
    }
  }, [handleClearSession]);

  useEffect(() => {
    if (token) loadUser(token);
  }, [token, loadUser]);

  function navigateTab(nextTab: Tab) {
    setTab(nextTab);
    setView("console");
    const target = `#/${nextTab}`;
    if (window.location.hash !== target) {
      window.history.pushState(null, "", target);
    }
  }

  function handleAuthenticated(access: string, refresh: string, anomaly: boolean) {
    sessionStorage.setItem("aegis_access", access);
    sessionStorage.setItem("aegis_refresh", refresh);
    setToken(access);
    setRefreshToken(refresh);
    setPrevRefresh(null);
    setAnomalyBanner(anomaly);
    setTab("overview");
    setView("console");
    window.history.pushState(null, "", "#/overview");
  }

  function handleTokenUpdated(newAccessToken: string) {
    sessionStorage.setItem("aegis_access", newAccessToken);
    setToken(newAccessToken);
  }

  async function handleLogout() {
    try {
      await apiFetch("/auth/logout", {
        method: "POST",
        body: JSON.stringify({ refresh_token: refreshToken }),
      });
    } catch {
      // ignore
    }
    handleClearSession();
  }

  async function rotateRefreshToken() {
    setStatusErr("");
    setStatusMsg("");
    try {
      const old = refreshToken;
      const res = await apiFetch("/auth/refresh", {
        method: "POST",
        body: JSON.stringify({ refresh_token: refreshToken }),
      });
      setPrevRefresh(old);
      sessionStorage.setItem("aegis_access", res.access_token);
      sessionStorage.setItem("aegis_refresh", res.refresh_token);
      setToken(res.access_token);
      setRefreshToken(res.refresh_token);
      setStatusMsg("Refresh token rotated. Old token is invalidated — click 'Test Replay Attack' to verify family kill.");
    } catch (e: any) {
      setStatusErr(e.message);
    }
  }

  async function simulateReplayAttack() {
    if (!prevRefresh) {
      setStatusErr("Click 'Rotate Refresh Token' once first so there is a revoked token to replay.");
      return;
    }
    setStatusErr("");
    setStatusMsg("");
    try {
      await apiFetch("/auth/refresh", {
        method: "POST",
        body: JSON.stringify({ refresh_token: prevRefresh }),
      });
    } catch (e: any) {
      setStatusErr(`Blocked (401): ${e.message}`);
    }
  }

  if (!token || view === "login") {
    return (
      <AuthView
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const decoded = decodeJwtParts(token);
  const displayEmail = user?.email || decoded?.payload?.email;
  const displayRole = user?.role || decoded?.payload?.role;

  return (
    <div className="min-h-screen flex flex-col">
      <header
        className="flex items-center justify-between px-5 py-3"
        style={{ borderBottom: "1px solid var(--border)", backgroundColor: "var(--surface)" }}
      >
        <div className="flex items-center gap-3">
          <Logo size={24} />
          {displayEmail && (
            <span className="text-xs px-2 py-0.5 rounded" style={{ backgroundColor: "var(--surface-2)", color: "var(--muted)" }}>
              {displayEmail} ({displayRole})
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
            className="btn-ghost inline-flex items-center gap-1.5"
          >
            {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
            <span>{theme === "dark" ? "Light" : "Dark"}</span>
          </button>
          <button onClick={handleLogout} className="btn-ghost inline-flex items-center gap-1.5">
            <LogOut size={14} /> Sign out
          </button>
        </div>
      </header>

      {anomalyBanner && (
        <div
          className="px-5 py-2.5 text-xs flex items-center gap-2"
          style={{ backgroundColor: "var(--surface-2)", borderBottom: "1px solid var(--danger)", color: "var(--danger)" }}
        >
          <AlertTriangle size={14} />
          Impossible travel detected on this sign-in and recorded in the audit log. Check the Security tab for details.
        </div>
      )}

      <div className="flex-1 flex flex-col md:flex-row">
        <aside
          className="md:w-56 p-3 space-y-1 shrink-0"
          style={{ borderRight: "1px solid var(--border)", backgroundColor: "var(--surface)" }}
        >
          {[
            { id: "overview", label: "Tokens & JWKS", icon: KeyRound },
            { id: "oauth", label: "OAuth 2.1 & PKCE", icon: Lock },
            { id: "security", label: "MFA, Passkeys & Geo", icon: Shield },
            { id: "zerotrust", label: "Zero-Trust Lab", icon: ShieldAlert },
            { id: "audit", label: "Audit Logs & RBAC", icon: ScrollText },
          ].map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => navigateTab(item.id as Tab)}
                className="w-full flex items-center gap-2.5 px-3 py-2 rounded text-left text-[13px] cursor-pointer"
                style={{
                  backgroundColor: active ? "var(--surface-2)" : "transparent",
                  color: active ? "var(--text)" : "var(--muted)",
                  fontWeight: active ? 600 : 400,
                }}
              >
                <Icon size={15} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </aside>

        <main className="flex-1 p-6 max-w-5xl w-full">
          {tab === "overview" && (
            <div className="space-y-5">
              <div>
                <h2 className="text-xl font-semibold">Tokens &amp; JWKS</h2>
                <p className="text-[13px] mt-0.5" style={{ color: "var(--muted)" }}>
                  Inspect your current RS256 access token, test refresh rotation, and view the live public key.
                </p>
              </div>

              <div className="panel p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm font-semibold">Refresh Token Rotation &amp; Reuse Detection</div>
                  <div className="flex gap-2">
                    <button onClick={rotateRefreshToken} className="btn-primary inline-flex items-center gap-1.5">
                      <RefreshCw size={13} /> Rotate Refresh Token
                    </button>
                    <button onClick={simulateReplayAttack} className="btn-danger">
                      Test Replay Attack
                    </button>
                  </div>
                </div>
                {statusMsg && <div className="text-[13px] p-2.5 rounded" style={{ border: "1px solid var(--ok)", color: "var(--ok)" }}>{statusMsg}</div>}
                {statusErr && <div className="text-[13px] p-2.5 rounded" style={{ border: "1px solid var(--danger)", color: "var(--danger)" }}>{statusErr}</div>}
              </div>

              <div className="grid lg:grid-cols-2 gap-5">
                <div className="panel p-4 space-y-2">
                  <div className="text-sm font-semibold">Decoded RS256 Access Token</div>
                  <pre className="panel-sub p-3 text-xs overflow-auto max-h-72">
                    {JSON.stringify(decoded, null, 2)}
                  </pre>
                </div>

                <div className="panel p-4 space-y-2">
                  <div className="text-sm font-semibold">/.well-known/jwks.json</div>
                  <pre className="panel-sub p-3 text-xs overflow-auto max-h-72">
                    {JSON.stringify(jwks, null, 2)}
                  </pre>
                </div>
              </div>
            </div>
          )}

          {tab === "oauth" && <OAuthTab token={token} />}
          {tab === "security" && (
            <SecuritySessionsTab
              token={token}
              mfaEnabled={Boolean(user?.mfa_enabled)}
              onUserUpdated={() => loadUser(token)}
            />
          )}
          {tab === "zerotrust" && (
            <ZeroTrustTab token={token} onTokenUpdated={handleTokenUpdated} />
          )}
          {tab === "audit" && <AuditRbacTab token={token} />}
        </main>
      </div>
    </div>
  );
}