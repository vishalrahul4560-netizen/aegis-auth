import { useEffect, useState } from "react";
import { Check, RefreshCw, Shield } from "lucide-react";
import { apiFetch } from "../lib/api";

export default function AuditRbacTab({ token }: { token: string }) {
  const [logs, setLogs] = useState<any[]>([]);
  const [members, setMembers] = useState<any[]>([]);
  const [verifyRes, setVerifyRes] = useState<any>(null);
  const [error, setError] = useState("");

  async function load() {
    try {
      const [l, m] = await Promise.all([
        apiFetch<any[]>("/security/audit-logs", { token }),
        apiFetch<any[]>("/security/org/members", { token }),
      ]);
      setLogs(l);
      setMembers(m);
    } catch (e: any) {
      setError(e.message);
    }
  }

  useEffect(() => {
    load();
  }, [token]);

  async function verifyChain() {
    setError("");
    try {
      const res = await apiFetch("/security/audit-logs/verify", { token });
      setVerifyRes(res);
    } catch (e: any) {
      setError(e.message);
    }
  }

  async function changeRole(userId: string, role: string) {
    setError("");
    try {
      await apiFetch(`/security/org/members/${userId}/role`, {
        method: "PATCH",
        token,
        body: JSON.stringify({ role, permissions: role === "owner" ? ["*"] : ["read:clients"] }),
      });
      load();
    } catch (e: any) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-normal">Tamper-Evident Audit Ledger &amp; Org RBAC</h2>
        <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
          Every security event is cryptographically chained via SHA-256 to its predecessor.
        </p>
      </div>

      {error && <div className="text-xs p-3 rounded" style={{ border: "1px solid var(--danger)", color: "var(--danger)" }}>{error}</div>}

      <div className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Shield size={15} /> Audit Trail ({logs.length} recent entries)
          </div>
          <div className="flex gap-2">
            <button onClick={load} className="btn-ghost flex items-center gap-1.5">
              <RefreshCw size={13} /> Refresh
            </button>
            <button onClick={verifyChain} className="btn-primary flex items-center gap-1.5">
              <Check size={14} /> Verify SHA-256 Chain Integrity
            </button>
          </div>
        </div>

        {verifyRes && (
          <div
            className="p-3 text-xs font-mono rounded"
            style={{
              border: `1px solid ${verifyRes.valid ? "var(--ok)" : "var(--danger)"}`,
              color: verifyRes.valid ? "var(--ok)" : "var(--danger)",
            }}
          >
            {verifyRes.valid
              ? `CHAIN VERIFIED: All ${verifyRes.checked_entries} chained audit entries match recomputed SHA-256 hashes.`
              : `TAMPERING DETECTED at chain_index #${verifyRes.broken_at_index}!`}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--muted)" }}>
                <th className="py-2 pr-3">#</th>
                <th className="py-2 pr-3">Event</th>
                <th className="py-2 pr-3">IP</th>
                <th className="py-2 pr-3">Entry Hash (SHA-256)</th>
                <th className="py-2">Metadata</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((l) => (
                <tr key={l.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="py-2 pr-3 font-mono" style={{ color: "var(--muted)" }}>{l.chain_index ?? "-"}</td>
                  <td className="py-2 pr-3 font-mono">{l.event_type}</td>
                  <td className="py-2 pr-3 font-mono" style={{ color: "var(--muted)" }}>{l.ip_address || "-"}</td>
                  <td className="py-2 pr-3 font-mono" style={{ color: "var(--muted)" }}>
                    {l.entry_hash ? `${l.entry_hash.slice(0, 18)}...` : "legacy"}
                  </td>
                  <td className="py-2 font-mono max-w-xs truncate" style={{ color: "var(--muted)" }}>
                    {JSON.stringify(l.meta || {})}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel p-5 space-y-3">
        <div className="text-sm font-semibold">Organization Members &amp; Role-Based Access Control</div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--muted)" }}>
                <th className="py-2 pr-3">Member</th>
                <th className="py-2 pr-3">Email</th>
                <th className="py-2 pr-3">MFA</th>
                <th className="py-2">Role</th>
              </tr>
            </thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.user_id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="py-2.5 pr-3 font-medium">{m.full_name}</td>
                  <td className="py-2.5 pr-3 font-mono" style={{ color: "var(--muted)" }}>{m.email}</td>
                  <td className="py-2.5 pr-3 font-mono" style={{ color: m.mfa_enabled ? "var(--ok)" : "var(--muted)" }}>
                    {m.mfa_enabled ? "ON" : "OFF"}
                  </td>
                  <td className="py-2.5">
                    <select
                      className="field font-mono max-w-[140px]"
                      value={m.role}
                      onChange={(e) => changeRole(m.user_id, e.target.value)}
                    >
                      <option value="owner">owner</option>
                      <option value="admin">admin</option>
                      <option value="developer">developer</option>
                      <option value="member">member</option>
                    </select>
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