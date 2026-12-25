export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

type AuthBridge = {
  getRefreshToken: () => string | null;
  onTokensUpdated: (accessToken: string, refreshToken: string) => void;
  onAuthExpired: () => void;
};

let authBridge: AuthBridge | null = null;
let inflightRefresh: Promise<string | null> | null = null;

export function configureAuthBridge(bridge: AuthBridge) {
  authBridge = bridge;
}

export async function fetchWithRetry(
  input: RequestInfo | URL,
  init?: RequestInit,
  retries = 4
): Promise<Response> {
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(input, init);
      if ([502, 503, 504].includes(res.status) && attempt < retries) {
        await new Promise((r) => setTimeout(r, 4000));
        continue;
      }
      return res;
    } catch {
      if (attempt === retries) {
        throw new Error(
          "Server is waking up from idle sleep. Please wait a few seconds and try again."
        );
      }
      await new Promise((r) => setTimeout(r, 4000));
    }
  }
  throw new Error("Server is temporarily unavailable. Please try again.");
}

async function refreshAccessToken(): Promise<string | null> {
  if (inflightRefresh) return inflightRefresh;

  inflightRefresh = (async () => {
    try {
      const refreshToken = authBridge?.getRefreshToken();
      const res = await fetchWithRetry(
        `${API_BASE}/auth/refresh`,
        {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(refreshToken ? { refresh_token: refreshToken } : {}),
        },
        2
      );
      if (!res.ok) {
        authBridge?.onAuthExpired();
        return null;
      }
      const data = await res.json();
      if (!data.access_token || !data.refresh_token) {
        authBridge?.onAuthExpired();
        return null;
      }
      authBridge?.onTokensUpdated(data.access_token, data.refresh_token);
      return data.access_token as string;
    } catch {
      return null;
    } finally {
      inflightRefresh = null;
    }
  })();

  return inflightRefresh;
}

export async function apiFetch<T = any>(
  path: string,
  options: RequestInit & {
    token?: string | null;
    extraHeaders?: Record<string, string>;
    _retried?: boolean;
  } = {}
): Promise<T> {
  const { token, extraHeaders, headers, _retried, ...rest } = options;
  const res = await fetchWithRetry(`${API_BASE}${path}`, {
    ...rest,
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(extraHeaders || {}),
      ...(headers || {}),
    },
  });

  const isAuthEndpoint =
    path.startsWith("/auth/login") ||
    path.startsWith("/auth/refresh") ||
    path.startsWith("/auth/register") ||
    path.startsWith("/security/passkeys/login");

  if (res.status === 401 && token && !isAuthEndpoint && !_retried) {
    const newAccessToken = await refreshAccessToken();
    if (newAccessToken) {
      return apiFetch<T>(path, {
        ...options,
        token: newAccessToken,
        _retried: true,
      });
    }
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data as T;
}

export async function warmupBackend(): Promise<boolean> {
  try {
    const res = await fetchWithRetry(`${API_BASE}/health`, { method: "GET" }, 6);
    return res.ok;
  } catch {
    return false;
  }
}