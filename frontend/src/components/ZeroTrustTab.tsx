import { useEffect, useState } from "react";
import { AlertTriangle, Ban, Check, Clock, Copy, KeyRound, RefreshCw, ShieldAlert } from "lucide-react";
import { apiFetch } from "../lib/api";
import { decodeJwtParts } from "../lib/pkce";

type Props = {
  token: string;
  onTokenUpdated: (newAccessToken: string) => void;
};

export default function ZeroTrustTab({ token, onTokenUpdated }: Props) {
  // 1. Multi-Key JWKS Ring state
  const [keys, setKeys] = useState<any[]>([]);
  const [keyBusy, setKeyBusy] = useState(false);

  // 2. Canary Honeypot state
  const [canaries, setCanaries] = useState<any[]>([]);
  const [canaryLabel, setCanaryLabel] = useState("Prod .env Decoy AWS/API Key");
  const [lastDecoy, setLastDecoy] = useState<string>("");
  const [probeInput, setProbeInput] = useState<string>("");
  const [breachAlert, setBreachAlert] = useState<any>(null);

  // 3. JIT Admin Elevation state
  const [jitReason, setJitReason] = useState("Emergency production JWKS key rotation");
  const [jitDuration, setJitDuration] = useState(15);
  const [jitResult, setJitResult] = useState<any>(null);
  const [jitHistory, setJitHistory] = useState<any[]>([]);

  const [copiedText, setCopiedText] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function loadAll() {
    try {
      const [kRes, cRes, jRes] = await Promise.all([
        apiFetch<{ keys: any[] }>("/advanced/keys", { token }),
        apiFetch<any[]>("/advanced/canaries", { token }),
        apiFetch<any[]>("/advanced/jit/history", { token }),
      ]);
      setKeys(kRes.keys || []);
      setCanaries(cRes || []);
      setJitHistory(jRes || []);
    } catch (e: any) {
      setErr(e.message || "Failed to load Zero-Trust telemetry");
    }
  }

  useEffect(() => {
    loadAll();
  }, [token]);

  function copyValue(val: string) {
    navigator.clipboard.writeText(val);
    setCopiedText(val);
    setTimeout(() => setCopiedText(""), 1600);
  }

  async function handleRotateKey() {
    setErr("");
    setMsg("");
    setKeyBusy(true);
    try {
      const res = await apiFetch("/advanced/keys/rotate", { method: "POST", token });
      setKeys(res.keys || []);
      setMsg(
        `Zero-downtime rotation complete. New active key: ${res.rotated.kid}. Previous key stays in verify-only mode.`
      );
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setKeyBusy(false);
    }
  }

  async function handlePanicKill(kid: string) {
    setErr("");
    setMsg("");
    setKeyBusy(true);
    try {
      const res = await apiFetch(`/advanced/keys/${kid}/revoke`, { method: "POST", token });
      setKeys(res.keys || []);
      if (res.fresh_access_token) {
        onTokenUpdated(res.fresh_access_token);
      }
      setMsg(
        `Panic Kill-Switch executed on key ${kid}. Every token signed by ${kid} is now instantly rejected across all services. Active key switched to ${res.active_kid}.`
      );
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setKeyBusy(false);
    }
  }

  async function handleCreateCanary(e: React.FormEvent) {
    e.preventDefault();
    setErr("");
    setMsg("");
    setBreachAlert(null);
    try {
      const res = await apiFetch("/advanced/canaries", {
        method: "POST",
        token,
        body: JSON.stringify({ label: canaryLabel }),
      });
      setLastDecoy(res.decoy_token);
      setProbeInput(res.decoy_token);
      setMsg("Canary honeypot token generated. Copy and plant it, or test the trap below.");
      await loadAll();
    } catch (e: any) {
      setErr(e.message);
    }
  }

  async function handleSimulateAttackerProbe() {
    if (!probeInput.trim()) {
      setErr("Generate or paste a decoy canary token first.");
      return;
    }
    setErr("");
    setMsg("");
    try {
      const res = await apiFetch("/advanced/canaries/probe", {
        method: "POST",
        body: JSON.stringify({ token: probeInput.trim() }),
      });
      setBreachAlert(res);
      await loadAll();
    } catch (e: any) {
      setErr(e.message);
    }
  }

  async function handleJitElevate(e: React.FormEvent) {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      const res = await apiFetch("/advanced/jit/elevate", {
        method: "POST",
        token,
        body: JSON.stringify({
          reason: jitReason,
          duration_minutes: jitDuration,
        }),
      });
      setJitResult(res);
      setMsg(`Temporary super_admin elevation granted for ${jitDuration} minutes and logged to audit chain.`);
      await loadAll();
    } catch (e: any) {
      setErr(e.message);
    }
  }

  async function handleRevokeJit(id: string) {
    setErr("");
    setMsg("");
    try {
      await apiFetch(`/advanced/jit/${id}/revoke`, { method: "POST", token });
      setMsg("JIT elevation revoked.");
      await loadAll();
    } catch (e: any) {
      setErr(e.message);
    }
  }

  const decodedJit = jitResult?.elevated_access_token
    ? decodeJwtParts(jitResult.elevated_access_token)
    : null;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold">Zero-Trust Lab</h2>
        <p className="text-[13px] mt-0.5" style={{ color: "var(--muted)" }}>
          Native security capabilities missing in standard auth providers: zero-downtime key kill-switch,
          canary honeypot deception, and just-in-time admin elevation.
        </p>
      </div>

      {err && (
        <div
          className="text-[13px] p-3 rounded"
          style={{
            backgroundColor: "rgba(207, 34, 46, 0.08)",
            border: "1px solid rgba(207, 34, 46, 0.35)",
            color: "var(--danger)",
          }}
        >
          {err}
        </div>
      )}
      {msg && (
        <div
          className="text-[13px] p-3 rounded"
          style={{
            backgroundColor: "rgba(26, 127, 55, 0.08)",
            border: "1px solid rgba(26, 127, 55, 0.35)",
            color: "var(--ok)",
          }}
        >
          {msg}
        </div>
      )}

      {/* 1. Multi-Key JWKS Ring & Panic Kill-Switch */}
      <section className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-sm font-semibold flex items-center gap-2">
              <KeyRound size={15} /> Multi-Key JWKS Rotation &amp; Panic Kill-Switch
            </div>
            <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
              Rotate RSA-2048 signing keys with zero downtime, or instantly revoke a compromised key ID globally.
            </p>
          </div>
          <button
            onClick={handleRotateKey}
            disabled={keyBusy}
            className="btn-primary inline-flex items-center gap-1.5"
          >
            <RefreshCw size={13} /> Rotate Signing Key
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--muted)" }}>
                <th className="py-2 pr-3">Key ID (kid)</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Created</th>
                <th className="py-2 text-right">Emergency Action</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={k.kid} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="py-2.5 pr-3 font-mono font-medium">{k.kid}</td>
                  <td className="py-2.5 pr-3 font-mono">
                    {k.status === "active" && <span style={{ color: "var(--ok)" }}>ACTIVE (signing)</span>}
                    {k.status === "verifying" && <span style={{ color: "var(--warn)" }}>VERIFY-ONLY (grace)</span>}
                    {k.status === "revoked" && <span style={{ color: "var(--danger)" }}>REVOKED (killed)</span>}
                  </td>
                  <td className="py-2.5 pr-3 font-mono" style={{ color: "var(--muted)" }}>
                    {new Date(k.created_at).toLocaleTimeString()}
                  </td>
                  <td className="py-2.5 text-right">
                    {k.status !== "revoked" ? (
                      <button
                        disabled={keyBusy}
                        onClick={() => handlePanicKill(k.kid)}
                        className="btn-danger inline-flex items-center gap-1"
                      >
                        <Ban size={12} /> Panic Kill Key
                      </button>
                    ) : (
                      <span className="font-mono" style={{ color: "var(--muted)" }}>Disabled</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 2. Canary / Honeypot Decoy Tokens */}
      <section className="panel p-5 space-y-4">
        <div>
          <div className="text-sm font-semibold flex items-center gap-2">
            <ShieldAlert size={15} /> Canary / Honeypot Decoy Credentials
          </div>
          <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
            Plant realistic fake tokens in repos or .env files. Any attacker touching them triggers an instant breach alert.
          </p>
        </div>

        <form onSubmit={handleCreateCanary} className="flex flex-wrap gap-2">
          <input
            className="field flex-1 min-w-[220px]"
            value={canaryLabel}
            onChange={(e) => setCanaryLabel(e.target.value)}
            placeholder="Where will you plant this decoy?"
            required
          />
          <button type="submit" className="btn-primary whitespace-nowrap">
            Generate Decoy Token
          </button>
        </form>

        {lastDecoy && (
          <div className="panel-sub p-3 space-y-2 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span style={{ color: "var(--warn)" }}>One-time decoy token (stored hashed in DB):</span>
              <button
                type="button"
                onClick={() => copyValue(lastDecoy)}
                className="btn-ghost inline-flex items-center gap-1 py-1 px-2 text-xs"
              >
                {copiedText === lastDecoy ? <Check size={12} /> : <Copy size={12} />}
                <span>{copiedText === lastDecoy ? "Copied" : "Copy"}</span>
              </button>
            </div>
            <div className="font-mono break-all select-all">{lastDecoy}</div>
          </div>
        )}

        <div className="panel-sub p-3.5 space-y-2.5">
          <div className="text-xs font-medium">Simulate Attacker Using Stolen Decoy Token</div>
          <div className="flex flex-wrap gap-2">
            <input
              className="field font-mono flex-1 min-w-[220px] text-xs"
              value={probeInput}
              onChange={(e) => setProbeInput(e.target.value)}
              placeholder="Paste aegis_canary_... token to trip the trap"
            />
            <button type="button" onClick={handleSimulateAttackerProbe} className="btn-danger whitespace-nowrap">
              Trigger Breach Trap
            </button>
          </div>

          {breachAlert && (
            <div
              className="p-3 rounded text-xs space-y-1"
              style={{
                backgroundColor: "rgba(207, 34, 46, 0.08)",
                border: "1px solid rgba(207, 34, 46, 0.4)",
                color: "var(--danger)",
              }}
            >
              <div className="font-semibold flex items-center gap-1.5">
                <AlertTriangle size={14} /> BREACH TRAP TRIPPED: {breachAlert.label}
              </div>
              <div className="font-mono">
                Captured IP: {breachAlert.captured_ip} | Hit #{breachAlert.triggered_count}
              </div>
              <div className="font-mono truncate">User-Agent: {breachAlert.captured_ua}</div>
            </div>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--muted)" }}>
                <th className="py-2 pr-3">Decoy Label</th>
                <th className="py-2 pr-3">Prefix</th>
                <th className="py-2 pr-3">Hits</th>
                <th className="py-2">Last Attacker IP</th>
              </tr>
            </thead>
            <tbody>
              {canaries.map((c) => (
                <tr key={c.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="py-2 pr-3 font-medium">{c.label}</td>
                  <td className="py-2 pr-3 font-mono" style={{ color: "var(--muted)" }}>{c.token_prefix}</td>
                  <td className="py-2 pr-3 font-mono" style={{ color: c.triggered_count > 0 ? "var(--danger)" : "var(--ok)" }}>
                    {c.triggered_count > 0 ? `${c.triggered_count} BREACH` : "0 (armed)"}
                  </td>
                  <td className="py-2 font-mono" style={{ color: "var(--muted)" }}>
                    {c.last_attacker_ip || "-"}
                  </td>
                </tr>
              ))}
              {canaries.length === 0 && (
                <tr>
                  <td colSpan={4} className="py-3" style={{ color: "var(--muted)" }}>
                    No canary traps planted yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3. Just-In-Time (JIT) Privilege Elevation */}
      <section className="panel p-5 space-y-4">
        <div>
          <div className="text-sm font-semibold flex items-center gap-2">
            <Clock size={15} /> Just-In-Time (JIT) Privilege Elevation
          </div>
          <p className="text-xs mt-0.5" style={{ color: "var(--muted)" }}>
            Eliminate permanent standing admins. Request a short-lived elevated super_admin JWT tied to a mandatory audit reason.
          </p>
        </div>

        <form onSubmit={handleJitElevate} className="grid md:grid-cols-3 gap-3 items-end">
          <div className="md:col-span-2">
            <label className="block text-xs font-medium mb-1">Audit Reason (recorded in SHA-256 chain)</label>
            <input
              className="field"
              value={jitReason}
              onChange={(e) => setJitReason(e.target.value)}
              minLength={5}
              required
            />
          </div>
          <div className="flex gap-2">
            <select
              className="field w-28"
              value={jitDuration}
              onChange={(e) => setJitDuration(Number(e.target.value))}
            >
              <option value={5}>5 min</option>
              <option value={15}>15 min</option>
              <option value={30}>30 min</option>
            </select>
            <button type="submit" className="btn-primary whitespace-nowrap">
              Elevate Now
            </button>
          </div>
        </form>

        {decodedJit && jitResult && (
          <div className="panel-sub p-3.5 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium" style={{ color: "var(--ok)" }}>
                Short-lived JIT super_admin JWT issued (expires {new Date(jitResult.expires_at).toLocaleTimeString()})
              </span>
              <button
                type="button"
                onClick={() => {
                  onTokenUpdated(jitResult.elevated_access_token);
                  setMsg("Switched active console session to your temporary JIT super_admin token.");
                }}
                className="btn-ghost py-1 px-2.5 text-xs"
              >
                Activate in Console
              </button>
            </div>
            <pre className="overflow-auto max-h-48">{JSON.stringify(decodedJit.payload, null, 2)}</pre>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--muted)" }}>
                <th className="py-2 pr-3">Reason</th>
                <th className="py-2 pr-3">Role</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {jitHistory.map((j) => (
                <tr key={j.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="py-2 pr-3">{j.reason}</td>
                  <td className="py-2 pr-3 font-mono">{j.elevated_role}</td>
                  <td className="py-2 pr-3 font-mono">
                    {j.active ? (
                      <span style={{ color: "var(--ok)" }}>ACTIVE until {new Date(j.expires_at).toLocaleTimeString()}</span>
                    ) : j.revoked ? (
                      <span style={{ color: "var(--danger)" }}>REVOKED</span>
                    ) : (
                      <span style={{ color: "var(--muted)" }}>EXPIRED</span>
                    )}
                  </td>
                  <td className="py-2 text-right">
                    {j.active && (
                      <button onClick={() => handleRevokeJit(j.id)} className="btn-danger">
                        Revoke Early
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {jitHistory.length === 0 && (
                <tr>
                  <td colSpan={4} className="py-3" style={{ color: "var(--muted)" }}>
                    No JIT elevations requested yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}