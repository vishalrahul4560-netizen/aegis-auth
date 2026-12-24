export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export async function apiFetch<T = any>(
  path: string,
  options: RequestInit & { token?: string | null; extraHeaders?: Record<string, string> } = {}
): Promise<T> {
  const { token, extraHeaders, headers, ...rest } = options;
  const res = await fetch(`${API_BASE}${path}`, {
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