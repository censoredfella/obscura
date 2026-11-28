// Push-only service worker. Deliberately NO fetch handler and NO cache, so it
// can never serve stale code. Its only job is to show the weekly reminder.
self.addEventListener("install", (e) => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  let data = { type: "reminder" };
  try { if (e.data) data = e.data.json(); } catch (_) {}
  const title = "Obscura";
  const body = data.type === "reminder"
    ? "Open Obscura deze week om te voorkomen dat alles wordt gewist."
    : "Nieuwe inhoud — open de app";
  e.waitUntil(self.registration.showNotification(title, {
    body,
    icon: "icon-192.png",
    badge: "icon-192.png",
    tag: "obscura-reminder",
    renotify: false,
  }));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const c of list) { if ("focus" in c) return c.focus(); }
      return self.clients.openWindow("./");
    })
  );
});