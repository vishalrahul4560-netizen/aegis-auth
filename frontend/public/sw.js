self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  // Always hit network directly so auth tokens, passkeys, and audit logs stay fresh
  if (event.request.method !== "GET") return;
  event.respondWith(fetch(event.request));
});