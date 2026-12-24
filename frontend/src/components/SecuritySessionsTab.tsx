import { useEffect, useState } from "react";
import { AlertTriangle, Fingerprint, KeyRound, Trash2 } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { apiFetch } from "../lib/api";
import { createPasskeyCredential } from "../lib/webauthn";

type Props = {
  token: string;
  mfaEnabled: boolean;
  onUserUpdated: () => void;
};

export default function SecuritySessionsTab({ token, mfaEnabled, onUserUpdated }: Props) {
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [otpCode, setOtpCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [disableCode, setDisableCode] = useState("");

  const [passkeys, setPasskeys] = useState<any[]>([]);
  const [deviceName, setDeviceName] = useState("Windows Hello Laptop");
  const [sessions, setSessions] = useState<any[]>([]);
  const [anomalies, setAnomalies] = useState<any[]>([]);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function refreshAll() {
    try {
      const [pk, sess, anom] = await Promise.all([
        apiFetch<any[]>("/security/passkeys", { token }),
        apiFetch<any[]>("/security/sessions", { token }),
        apiFetch<any[]>("/security/anomalies", { token }),
      ]);
      setPasskeys(pk);
      setSessions(sess);
      setAnomalies(anom);
    } catch (e: any) {
      setErr(e.message);
    }
  }

  useEffect(() => {
    refreshAll();
  }, [token]);

  async function startMfaSetup() {
    setErr(""); setMsg("");
    try {
      const data = await apiFetch("/security/mfa/setup", { method: "POST", token });
      setMfaSetup(data);
    } catch (e: any) { setErr(e.message); }
  }

  async function verifyMfa(e: React.FormEvent) {
    e.preventDefault();
    setErr(""); setMsg("");
    try {
      const res = await apiFetch("/security/mfa/verify", {
        method: "POST",
        token,
        body: JSON.stringify({ code: otpCode }),
      });
      setRecoveryCodes(res.recovery_codes || []);
      setMfaSetup(null);
      setOtpCode("");
      setMsg("TOTP 2FA enabled. Save your 8 one-time recovery codes below.");
      onUserUpdated();
    } catch (e: any) { setErr(e.message); }
  }

  async function disableMfa(e: React.FormEvent) {
    e.preventDefault();
    setErr(""); setMsg("");
    try {
      await apiFetch("/security/mfa/disable", {
        method: "POST",
        token,
        body: JSON.stringify({ code: disableCode }),
      });
      setDisableCode("");
      setRecoveryCodes([]);
      setMsg("MFA disabled.");
      onUserUpdated();
    } catch (e: any) { setErr(e.message); }
  }

  async function registerPasskey() {
    setErr(""); setMsg("");
    try {
      const opts = await apiFetch("/security/passkeys/register/begin", { method: "POST", token });
      const credential = await createPasskeyCredential(opts);
      await apiFetch("/security/passkeys/register/complete", {
        method: "POST",
        token,
        body: JSON.stringify({ credential, device_name: deviceName }),
      });
      setMsg("Passkey registered via WebAuthn FIDO2.");
      refreshAll();
    } catch (e: any) { setErr(e.message); }
  }

  async function revokeOne(id: string) {
    await apiFetch(`/security/sessions/${id}`, { method: "DELETE", token });
    setMsg("Session family revoked.");
    refreshAll();
  }

  async function revokeAll() {
    await apiFetch("/security/sessions/revoke-all", { method: "POST", token });
    setMsg("All refresh sessions revoked across devices.");
    refreshAll();
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-normal">MFA, Passkeys &amp; Session Security</h2>
        <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
          Configure TOTP authenticators, register WebAuthn passkeys, revoke active devices, and monitor geo-velocity anomalies.
        </p>
      </div>

      {err && <div className="text-xs p-3 rounded" style={{ border: "1px solid var(--danger)", color: "var(--danger)" }}>{err}</div>}
      {msg && <div className="text-xs p-3 rounded" style={{ border: "1px solid var(--ok)", color: "var(--ok)" }}>{msg}</div>}

      <div className="grid lg:grid-cols-2 gap-6">
        {/* TOTP 2FA */}
        <div className="panel p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <KeyRound size={15} /> Two-Factor Authentication (TOTP)
            </div>
            <span className="text-xs font-mono" style={{ color: mfaEnabled ? "var(--ok)" : "var(--muted)" }}>
              {mfaEnabled ? "ENABLED" : "OFF"}
            </span>
          </div>

          {!mfaEnabled && !mfaSetup && (
            <button onClick={startMfaSetup} className="btn-primary">Setup Authenticator App</button>
          )}

          {mfaSetup && (
            <div className="space-y-3">
              <div className="bg-white p-3 inline-block rounded">
                <QRCodeSVG value={mfaSetup.otpauth_uri} size={148} />
              </div>
              <div className="text-xs">
                <span style={{ color: "var(--muted)" }}>Manual Base32 Secret: </span>
                <code className="select-all">{mfaSetup.secret}</code>
              </div>
              <form onSubmit={verifyMfa} className="flex gap-2">
                <input
                  className="field font-mono"
                  placeholder="Enter 6-digit code"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  required
                />
                <button type="submit" className="btn-primary">Verify</button>
              </form>
            </div>
          )}

          {mfaEnabled && (
            <form onSubmit={disableMfa} className="flex gap-2">
              <input
                className="field font-mono"
                placeholder="Current 6-digit TOTP to disable"
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                required
              />
              <button type="submit" className="btn-danger">Disable MFA</button>
            </form>
          )}

          {recoveryCodes.length > 0 && (
            <div className="panel-sub p-3 space-y-2">
              <div className="text-xs" style={{ color: "var(--warn)" }}>One-time Recovery Codes (store safely):</div>
              <div className="grid grid-cols-2 gap-1.5 font-mono text-xs">
                {recoveryCodes.map((c) => <div key={c}>{c}</div>)}
              </div>
            </div>
          )}
        </div>

        {/* WebAuthn Passkeys */}
        <div className="panel p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Fingerprint size={15} /> WebAuthn Passkeys (FIDO2)
          </div>
          <div className="flex gap-2">
            <input
              className="field"
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              placeholder="Device label"
            />
            <button onClick={registerPasskey} className="btn-primary whitespace-nowrap">Add Passkey</button>
          </div>
          <div className="space-y-2 text-xs">
            {passkeys.length === 0 ? (
              <p style={{ color: "var(--muted)" }}>No passkeys registered yet. Works with Windows Hello, TouchID, or Chrome virtual authenticator.</p>
            ) : (
              passkeys.map((p) => (
                <div key={p.id} className="panel-sub p-2.5 flex justify-between">
                  <span className="font-medium">{p.device_name}</span>
                  <span className="font-mono" style={{ color: "var(--muted)" }}>sign_count: {p.sign_count}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Active Sessions */}
      <div className="panel p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div className="text-sm font-semibold">Active Refresh Sessions ({sessions.length})</div>
          {sessions.length > 0 && (
            <button onClick={revokeAll} className="btn-danger">Revoke all sessions</button>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--muted)" }}>
                <th className="py-2 pr-3">Session Family</th>
                <th className="py-2 pr-3">IP</th>
                <th className="py-2 pr-3">User Agent</th>
                <th className="py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="py-2.5 pr-3 font-mono">{s.family_id.slice(0, 12)}...</td>
                  <td className="py-2.5 pr-3 font-mono">{s.ip_address || "-"}</td>
                  <td className="py-2.5 pr-3 max-w-xs truncate" style={{ color: "var(--muted)" }}>{s.user_agent || "-"}</td>
                  <td className="py-2.5 text-right">
                    <button onClick={() => revokeOne(s.id)} className="btn-danger inline-flex items-center gap-1">
                      <Trash2 size={12} /> Revoke
                    </button>
                  </td>
                </tr>
              ))}
              {sessions.length === 0 && (
                <tr><td colSpan={4} className="py-4" style={{ color: "var(--muted)" }}>No active refresh sessions.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Impossible-Travel Anomaly Feed */}
      <div className="panel p-5 space-y-3">
        <div className="text-sm font-semibold">Login Geo-Velocity &amp; Impossible-Travel Detection</div>
        <p className="text-xs" style={{ color: "var(--muted)" }}>
          Flags consecutive logins exceeding 900 km/h using Haversine great-circle distance. Sign out and log back in from London to trigger live.
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--muted)" }}>
                <th className="py-2 pr-3">City</th>
                <th className="py-2 pr-3">Coordinates</th>
                <th className="py-2 pr-3">Computed Speed</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody>
              {anomalies.map((a) => (
                <tr key={a.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="py-2 pr-3 font-medium">{a.city}</td>
                  <td className="py-2 pr-3 font-mono" style={{ color: "var(--muted)" }}>
                    {a.lat != null ? `${a.lat}, ${a.lon}` : "-"}
                  </td>
                  <td className="py-2 pr-3 font-mono">{a.speed_kmh != null ? `${a.speed_kmh} km/h` : "Baseline"}</td>
                  <td className="py-2">
                    {a.is_anomaly ? (
                      <span className="inline-flex items-center gap-1 font-mono" style={{ color: "var(--danger)" }}>
                        <AlertTriangle size={12} /> IMPOSSIBLE TRAVEL
                      </span>
                    ) : (
                      <span className="font-mono" style={{ color: "var(--ok)" }}>NORMAL</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}