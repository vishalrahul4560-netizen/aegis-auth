import { useEffect, useState } from "react";
import { AlertCircle, Eye, EyeOff, Fingerprint, Loader2, MapPin, Moon, Sun } from "lucide-react";
import { apiFetch, warmupBackend } from "../lib/api";
import { getPasskeyAssertion } from "../lib/webauthn";
import Logo from "./Logo";

const GEO_PRESETS = [
  { label: "Localhost (Default)", city: "Localhost", lat: "", lon: "" },
  { label: "Chennai, India", city: "Chennai", lat: "13.0827", lon: "80.2707" },
  { label: "Bengaluru, India", city: "Bengaluru", lat: "12.9716", lon: "77.5946" },
  { label: "Mumbai, India", city: "Mumbai", lat: "19.0760", lon: "72.8777" },
  { label: "New Delhi, India", city: "New Delhi", lat: "28.6139", lon: "77.2090" },
  { label: "Singapore, SG", city: "Singapore", lat: "1.3521", lon: "103.8198" },
  { label: "Dubai, UAE", city: "Dubai", lat: "25.2048", lon: "55.2708" },
  { label: "Tokyo, Japan", city: "Tokyo", lat: "35.6762", lon: "139.6503" },
  { label: "Seoul, South Korea", city: "Seoul", lat: "37.5665", lon: "126.9780" },
  { label: "Sydney, Australia", city: "Sydney", lat: "-33.8688", lon: "151.2093" },
  { label: "London, UK", city: "London", lat: "51.5072", lon: "-0.1276" },
  { label: "Frankfurt, Germany", city: "Frankfurt", lat: "50.1109", lon: "8.6821" },
  { label: "Paris, France", city: "Paris", lat: "48.8566", lon: "2.3522" },
  { label: "Amsterdam, Netherlands", city: "Amsterdam", lat: "52.3676", lon: "4.9041" },
  { label: "New York, USA", city: "New York", lat: "40.7128", lon: "-74.0060" },
  { label: "San Francisco, USA", city: "San Francisco", lat: "37.7749", lon: "-122.4194" },
  { label: "Toronto, Canada", city: "Toronto", lat: "43.6532", lon: "-79.3832" },
  { label: "São Paulo, Brazil", city: "São Paulo", lat: "-23.5505", lon: "-46.6333" },
  { label: "Johannesburg, South Africa", city: "Johannesburg", lat: "-26.2041", lon: "28.0473" },
];

type Props = {
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onAuthenticated: (accessToken: string, refreshToken: string, anomaly: boolean) => void;
};

export default function AuthView({ theme, onToggleTheme, onAuthenticated }: Props) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [geoIdx, setGeoIdx] = useState(1);
  const [showGeo, setShowGeo] = useState(false);
  const [busy, setBusy] = useState(false);
  const [wakingServer, setWakingServer] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let active = true;
    let settled = false;

    const timer = setTimeout(() => {
      if (active && !settled) setWakingServer(true);
    }, 1800);

    warmupBackend().finally(() => {
      settled = true;
      clearTimeout(timer);
      if (active) setWakingServer(false);
    });

    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, []);

  const geoHeaders = () => {
    const g = GEO_PRESETS[geoIdx];
    const h: Record<string, string> = { "X-Geo-City": g.city };
    if (g.lat && g.lon) {
      h["X-Geo-Lat"] = g.lat;
      h["X-Geo-Lon"] = g.lon;
    }
    return h;
  };

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setNotice("");
    setBusy(true);
    try {
      if (mode === "register") {
        await apiFetch("/auth/register", {
          method: "POST",
          body: JSON.stringify({
            email,
            full_name: fullName,
            password,
            org_name: orgName || undefined,
          }),
        });
        setMode("login");
        setShowPassword(false);
        setNotice("Account created. Sign in below.");
      } else {
        const res = await apiFetch("/auth/login", {
          method: "POST",
          extraHeaders: geoHeaders(),
          body: JSON.stringify({
            email,
            password,
            mfa_code: mfaRequired && mfaCode ? mfaCode : undefined,
          }),
        });
        onAuthenticated(res.access_token, res.refresh_token, Boolean(res.anomaly_detected));
      }
    } catch (err: any) {
      if (err.message === "MFA_REQUIRED") {
        setMfaRequired(true);
        setNotice("Enter your 6-digit authenticator code or recovery code.");
      } else {
        setError(err.message || "Authentication failed");
      }
    } finally {
      setBusy(false);
    }
  }

  async function handlePasskeyLogin() {
    if (!email.trim()) {
      setError("Type your email in the Email address field above first, then click Passkey.");
      return;
    }
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const options = await apiFetch("/security/passkeys/login/begin", {
        method: "POST",
        body: JSON.stringify({ email }),
      });
      const credential = await getPasskeyAssertion(options);
      const res = await apiFetch("/security/passkeys/login/complete", {
        method: "POST",
        extraHeaders: geoHeaders(),
        body: JSON.stringify({ email, credential }),
      });
      onAuthenticated(res.access_token, res.refresh_token, Boolean(res.anomaly_detected));
    } catch (err: any) {
      setError(err.message || "Passkey sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleDemoLogin() {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const res = await apiFetch("/auth/demo", { method: "POST" });
      onAuthenticated(res.access_token, res.refresh_token, false);
    } catch (err: any) {
      setError(err.message || "Demo sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen flex flex-col justify-center items-center px-4 py-6 relative">
      <button
        onClick={onToggleTheme}
        className="btn-ghost inline-flex items-center gap-1.5 absolute top-4 right-4"
      >
        {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
        <span>{theme === "dark" ? "Light" : "Dark"}</span>
      </button>

      <main className="w-full max-w-[360px] space-y-4">
        <div className="flex flex-col items-center text-center gap-2">
          <Logo size={36} showText={false} />
          <h1 className="text-[20px] font-semibold">
            {mode === "login" ? "Sign in to AegisAuth" : "Create your AegisAuth account"}
          </h1>
        </div>

        <div className="panel p-5">
          {wakingServer && (
            <div
              className="mb-3.5 text-[12.5px] p-2.5 rounded flex items-start gap-2"
              style={{
                backgroundColor: "rgba(9, 105, 218, 0.08)",
                border: "1px solid rgba(9, 105, 218, 0.35)",
                color: "var(--accent)",
              }}
            >
              <Loader2 size={15} className="shrink-0 mt-0.5 animate-spin" />
              <span>Waking up free-tier server (~30s on first visit)...</span>
            </div>
          )}

          {error && (
            <div
              className="mb-3.5 text-[12.5px] p-2.5 rounded flex items-start gap-2"
              style={{
                backgroundColor: "rgba(207, 34, 46, 0.08)",
                border: "1px solid rgba(207, 34, 46, 0.35)",
                color: "var(--danger)",
              }}
            >
              <AlertCircle size={15} className="shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {notice && (
            <div
              className="mb-3.5 text-[12.5px] p-2.5 rounded"
              style={{
                backgroundColor: "rgba(26, 127, 55, 0.08)",
                border: "1px solid rgba(26, 127, 55, 0.35)",
                color: "var(--ok)",
              }}
            >
              {notice}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-3">
            {mode === "register" && (
              <>
                <div>
                  <label htmlFor="full-name" className="block text-[13px] font-medium mb-1">
                    Full name
                  </label>
                  <input
                    id="full-name"
                    type="text"
                    className="field"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Your full name"
                    required
                  />
                </div>
                <div>
                  <label htmlFor="org-name" className="block text-[13px] font-medium mb-1">
                    Organization <span style={{ color: "var(--muted)", fontWeight: 400 }}>(optional)</span>
                  </label>
                  <input
                    id="org-name"
                    type="text"
                    className="field"
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="Acme Corp"
                  />
                </div>
              </>
            )}

            <div>
              <label htmlFor="email-input" className="block text-[13px] font-medium mb-1">
                Email address
              </label>
              <input
                id="email-input"
                type="email"
                autoComplete="email"
                className="field"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (error) setError("");
                }}
                placeholder="name@company.com"
                required
              />
            </div>

            <div>
              <label htmlFor="password-input" className="block text-[13px] font-medium mb-1">
                Password
              </label>
              <div className="relative">
                <input
                  id="password-input"
                  type={showPassword ? "text" : "password"}
                  autoComplete={mode === "login" ? "current-password" : "new-password"}
                  className="field"
                  style={{ paddingRight: "36px" }}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  minLength={8}
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer flex items-center"
                  style={{ color: "var(--muted)", background: "none", border: "none", padding: 0 }}
                >
                  {showPassword ? <Eye size={16} /> : <EyeOff size={16} />}
                </button>
              </div>
            </div>

            {mfaRequired && mode === "login" && (
              <div>
                <label htmlFor="mfa-input" className="block text-[13px] font-medium mb-1" style={{ color: "var(--warn)" }}>
                  2FA / Recovery code
                </label>
                <input
                  id="mfa-input"
                  className="field font-mono"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="123456"
                  required
                />
              </div>
            )}

            <button type="submit" disabled={busy} className="btn-primary w-full mt-1">
              {busy
                ? wakingServer
                  ? "Waking server..."
                  : "Please wait..."
                : mode === "login"
                  ? "Sign in"
                  : "Create account"}
            </button>
          </form>

          {mode === "login" && (
            <div className="mt-3.5 pt-3.5 space-y-2" style={{ borderTop: "1px solid var(--border)" }}>
              <button
                type="button"
                disabled={busy}
                onClick={handlePasskeyLogin}
                className="btn-ghost w-full flex items-center justify-center gap-2"
              >
                <Fingerprint size={15} />
                <span>Sign in with a passkey</span>
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleDemoLogin}
                className="btn-ghost w-full"
                style={{ color: "var(--muted)" }}
              >
                Continue as Guest Demo
              </button>

              <div className="pt-1">
                <button
                  type="button"
                  onClick={() => setShowGeo((v) => !v)}
                  className="text-xs inline-flex items-center gap-1 cursor-pointer"
                  style={{ color: "var(--muted)", background: "none", border: "none", padding: 0 }}
                >
                  <MapPin size={12} />
                  <span>Geo-velocity test: {GEO_PRESETS[geoIdx].label}</span>
                </button>
                {showGeo && (
                  <select
                    className="field mt-1.5 text-xs"
                    value={geoIdx}
                    onChange={(e) => setGeoIdx(Number(e.target.value))}
                  >
                    {GEO_PRESETS.map((g, i) => (
                      <option key={g.label} value={i}>
                        {g.label}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            </div>
          )}
        </div>

        <div className="panel p-3 text-center text-[13px]">
          {mode === "login" ? (
            <>
              New to AegisAuth?{" "}
              <button
                type="button"
                onClick={() => {
                  setMode("register");
                  setShowPassword(false);
                  setError("");
                  setNotice("");
                  setMfaRequired(false);
                }}
                className="font-medium cursor-pointer hover:underline"
                style={{ color: "var(--accent)", background: "none", border: "none" }}
              >
                Create an account
              </button>
            </>
          ) : (
            <>
              Already have an account?{" "}
              <button
                type="button"
                onClick={() => {
                  setMode("login");
                  setShowPassword(false);
                  setError("");
                  setNotice("");
                }}
                className="font-medium cursor-pointer hover:underline"
                style={{ color: "var(--accent)", background: "none", border: "none" }}
              >
                Sign in
              </button>
            </>
          )}
        </div>
      </main>
    </div>
  );
}