export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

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

export async function apiFetch<T = any>(
  path: string,
  options: RequestInit & { token?: string | null; extraHeaders?: Record<string, string> } = {}
): Promise<T> {
  const { token, extraHeaders, headers, ...rest } = options;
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