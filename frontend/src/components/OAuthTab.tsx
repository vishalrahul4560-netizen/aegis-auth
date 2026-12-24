import { useEffect, useState } from "react";
import { Play, Plus } from "lucide-react";
import { apiFetch } from "../lib/api";
import { decodeJwtParts, generatePkcePair } from "../lib/pkce";

type ClientItem = {
  id: string;
  client_id: string;
  client_secret?: string | null;
  name: string;
  redirect_uris: string[];
  allowed_scopes: string[];
  is_public: boolean;
};

export default function OAuthTab({ token }: { token: string }) {
  const [clients, setClients] = useState<ClientItem[]>([]);
  const [name, setName] = useState("API Workbench");
  const [redirectUri, setRedirectUri] = useState("http://localhost:5173/callback");
  const [isPublic, setIsPublic] = useState(true);
  const [createdSecret, setCreatedSecret] = useState<{ client_id: string; secret: string } | null>(null);
  const [error, setError] = useState("");

  // Interactive PKCE Flow Visualizer state
  const [selectedClientId, setSelectedClientId] = useState("");
  const [flowSecret, setFlowSecret] = useState("");
  const [verifier, setVerifier] = useState("");
  const [challenge, setChallenge] = useState("");
  const [authCode, setAuthCode] = useState("");
  const [exchangeRes, setExchangeRes] = useState<any>(null);
  const [introspectRes, setIntrospectRes] = useState<any>(null);
  const [flowLog, setFlowLog] = useState<string[]>([]);

  async function loadClients() {
    try {
      const list = await apiFetch<ClientItem[]>("/oauth/clients", { token });
      setClients(list);
      if (list.length > 0 && !selectedClientId) {
        setSelectedClientId(list[0].client_id);
      }
    } catch (e: any) {
      setError(e.message);
    }
  }

  useEffect(() => {
    loadClients();
  }, [token]);

  async function handleCreateClient(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const created = await apiFetch<ClientItem>("/oauth/clients", {
        method: "POST",
        token,
        body: JSON.stringify({
          name,
          redirect_uris: [redirectUri.trim()],
          is_public: isPublic,
        }),
      });
      if (created.client_secret) {
        setCreatedSecret({ client_id: created.client_id, secret: created.client_secret });
        setFlowSecret(created.client_secret);
      } else {
        setCreatedSecret(null);
        setFlowSecret("");
      }
      setSelectedClientId(created.client_id);
      await loadClients();
    } catch (e: any) {
      setError(e.message);
    }
  }

  const pushLog = (msg: string) => setFlowLog((prev) => [...prev, msg]);

  async function runInteractivePkceFlow() {
    setError("");
    setExchangeRes(null);
    setIntrospectRes(null);
    setAuthCode("");
    setFlowLog([]);

    const client = clients.find((c) => c.client_id === selectedClientId);
    if (!client) {
      setError("Register and select an OAuth client first.");
      return;
    }

    try {
      const pair = await generatePkcePair();
      setVerifier(pair.verifier);
      setChallenge(pair.challenge);
      pushLog("1. Generated 256-bit random code_verifier & SHA-256 code_challenge (S256).");

      const uri = client.redirect_uris[0];
      const q = new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: uri,
        code_challenge: pair.challenge,
        code_challenge_method: "S256",
      });
      await apiFetch(`/oauth/authorize/validate?${q.toString()}`);
      pushLog("2. GET /oauth/authorize/validate passed client_id, redirect_uri & PKCE check.");

      const approved = await apiFetch("/oauth/authorize/approve", {
        method: "POST",
        token,
        body: JSON.stringify({
          client_id: client.client_id,
          redirect_uri: uri,
          code_challenge: pair.challenge,
          code_challenge_method: "S256",
          state: "demo_state_01",
          nonce: "demo_nonce_01",
        }),
      });
      setAuthCode(approved.code);
      pushLog(`3. POST /oauth/authorize/approve issued single-use Redis auth code (TTL 120s).`);

      const tokens = await apiFetch("/oauth/token", {
        method: "POST",
        body: JSON.stringify({
          grant_type: "authorization_code",
          code: approved.code,
          redirect_uri: uri,
          client_id: client.client_id,
          code_verifier: pair.verifier,
          client_secret: client.is_public ? undefined : flowSecret || undefined,
        }),
      });
      setExchangeRes(tokens);
      pushLog("4. POST /oauth/token verified PKCE SHA-256 digest & popped auth code via atomic GETDEL.");

      const intro = await apiFetch("/oauth/introspect", {
        method: "POST",
        body: JSON.stringify({ token: tokens.access_token }),
      });
      setIntrospectRes(intro);
      pushLog("5. POST /oauth/introspect confirmed token active=true with azp=" + intro.azp);
    } catch (e: any) {
      setError(e.message);
      pushLog("ERROR: " + e.message);
    }
  }

  const decodedId = exchangeRes?.id_token ? decodeJwtParts(exchangeRes.id_token) : null;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-normal">OAuth 2.1 Clients &amp; PKCE Visualizer</h2>
        <p className="text-xs mt-1" style={{ color: "var(--muted)" }}>
          Register relying-party applications and trace a live OAuth 2.1 Authorization Code + PKCE S256 exchange.
        </p>
      </div>

      {error && (
        <div className="text-xs p-3 rounded" style={{ border: "1px solid var(--danger)", color: "var(--danger)" }}>
          {error}
        </div>
      )}

      <div className="grid lg:grid-cols-2 gap-6">
        <form onSubmit={handleCreateClient} className="panel p-5 space-y-3.5">
          <div className="text-sm font-semibold">Register OAuth Application</div>
          <div>
            <label className="block text-xs mb-1" style={{ color: "var(--muted)" }}>Application name</label>
            <input className="field" value={name} onChange={(e) => setName(e.target.value)} required />
          </div>
          <div>
            <label className="block text-xs mb-1" style={{ color: "var(--muted)" }}>Redirect URI</label>
            <input className="field font-mono" value={redirectUri} onChange={(e) => setRedirectUri(e.target.value)} required />
          </div>
          <label className="flex items-center gap-2 text-xs cursor-pointer">
            <input type="checkbox" checked={isPublic} onChange={(e) => setIsPublic(e.target.checked)} />
            <span>Public SPA / Mobile client (PKCE only, no client_secret)</span>
          </label>
          <button type="submit" className="btn-primary flex items-center gap-1.5">
            <Plus size={14} /> Register client
          </button>

          {createdSecret && (
            <div className="panel-sub p-3 text-xs space-y-1">
              <div style={{ color: "var(--warn)" }}>One-time client_secret (save now, hashed with Argon2id in DB):</div>
              <div className="font-mono break-all">{createdSecret.secret}</div>
            </div>
          )}
        </form>

        <div className="panel p-5 space-y-3">
          <div className="text-sm font-semibold">Registered Clients ({clients.length})</div>
          {clients.length === 0 ? (
            <p className="text-xs" style={{ color: "var(--muted)" }}>No OAuth clients registered yet.</p>
          ) : (
            <div className="space-y-2.5 max-h-64 overflow-auto">
              {clients.map((c) => (
                <div key={c.id} className="panel-sub p-3 text-xs space-y-1">
                  <div className="flex justify-between items-center">
                    <span className="font-semibold">{c.name}</span>
                    <span className="font-mono" style={{ color: "var(--muted)" }}>
                      {c.is_public ? "PUBLIC (PKCE)" : "CONFIDENTIAL"}
                    </span>
                  </div>
                  <div className="font-mono" style={{ color: "var(--muted)" }}>client_id: {c.client_id}</div>
                  <div className="font-mono truncate" style={{ color: "var(--muted)" }}>
                    redirect: {c.redirect_uris.join(", ")}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-sm font-semibold">Interactive OAuth 2.1 + PKCE S256 Flow Trace</div>
            <div className="text-xs" style={{ color: "var(--muted)" }}>
              Runs real cryptographic SHA-256 verification against your FastAPI + Upstash Redis backend.
            </div>
          </div>
          <button onClick={runInteractivePkceFlow} className="btn-primary flex items-center gap-1.5">
            <Play size={14} /> Run Live PKCE Flow
          </button>
        </div>

        <div className="grid md:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs mb-1" style={{ color: "var(--muted)" }}>Target OAuth Client</label>
            <select className="field font-mono" value={selectedClientId} onChange={(e) => setSelectedClientId(e.target.value)}>
              <option value="">-- Select client --</option>
              {clients.map((c) => (
                <option key={c.client_id} value={c.client_id}>
                  {c.name} ({c.client_id})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs mb-1" style={{ color: "var(--muted)" }}>
              Client Secret (only required for Confidential clients)
            </label>
            <input
              className="field font-mono"
              value={flowSecret}
              onChange={(e) => setFlowSecret(e.target.value)}
              placeholder="Leave empty for Public PKCE clients"
            />
          </div>
        </div>

        {flowLog.length > 0 && (
          <div className="panel-sub p-3.5 text-xs font-mono space-y-1.5">
            {flowLog.map((line, idx) => (
              <div key={idx} style={{ color: line.startsWith("ERROR") ? "var(--danger)" : "var(--ok)" }}>
                {line}
              </div>
            ))}
          </div>
        )}

        {verifier && (
          <div className="grid md:grid-cols-3 gap-3 text-xs">
            <div className="panel-sub p-3">
              <div style={{ color: "var(--muted)" }}>code_verifier (secret)</div>
              <div className="font-mono break-all mt-1">{verifier}</div>
            </div>
            <div className="panel-sub p-3">
              <div style={{ color: "var(--muted)" }}>code_challenge = BASE64URL(SHA256)</div>
              <div className="font-mono break-all mt-1">{challenge}</div>
            </div>
            <div className="panel-sub p-3">
              <div style={{ color: "var(--muted)" }}>One-time authorization code</div>
              <div className="font-mono break-all mt-1">{authCode || "-"}</div>
            </div>
          </div>
        )}

        {decodedId && (
          <div className="grid md:grid-cols-2 gap-3 text-xs">
            <div className="panel-sub p-3">
              <div className="mb-1.5" style={{ color: "var(--muted)" }}>Decoded OIDC id_token payload</div>
              <pre className="overflow-auto">{JSON.stringify(decodedId.payload, null, 2)}</pre>
            </div>
            <div className="panel-sub p-3">
              <div className="mb-1.5" style={{ color: "var(--muted)" }}>POST /oauth/introspect response (RFC 7662)</div>
              <pre className="overflow-auto">{JSON.stringify(introspectRes, null, 2)}</pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}