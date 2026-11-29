// Push-only service worker. Deliberately NO fetch handler and NO cache, so it
// can never serve stale code. Its jobs: the weekly reminder and incoming calls.
self.addEventListener("install", (e) => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  let data = { type: "reminder" };
  try { if (e.data) data = e.data.json(); } catch (_) {}

  if (data.type === "call") {
    // Geen inhoud: de relay kent geen namen. De app toont zelf wie er belt
    // zodra je opneemt of de melding opent.
    e.waitUntil(self.registration.showNotification("Inkomend gesprek", {
      body: "Iemand uit je contacten belt. Open Obscura om op te nemen.",
      icon: "icon-192.png",
      badge: "icon-192.png",
      tag: "obscura-call",
      renotify: true,
      requireInteraction: true,
      silent: false,
      vibrate: [400, 200, 400, 200, 400, 800, 400, 200, 400],
      data: { type: "call" },
    }));
    return;
  }

  if (data.type === "message") {
    // Geen afzender en geen tekst: de relay kent die niet, en de app ontsleutelt
    // het bericht pas als je hem opent.
    e.waitUntil(self.registration.showNotification("Nieuw bericht", {
      body: "Open Obscura om het te lezen.",
      icon: "icon-192.png",
      badge: "icon-192.png",
      tag: "obscura-message",
      renotify: false,
      data: { type: "message" },
    }));
    return;
  }

  if (data.type === "test") {
    e.waitUntil(self.registration.showNotification("Testmelding", {
      body: "Push werkt op dit toestel: gesprekken en verzoeken komen ook aan als Obscura dicht is.",
      icon: "icon-192.png",
      badge: "icon-192.png",
      tag: "obscura-test",
      renotify: true,
      data: { type: "test" },
    }));
    return;
  }

  if (data.type === "request") {
    e.waitUntil(self.registration.showNotification("Nieuwe contactaanvraag", {
      body: "Iemand heeft je toegevoegd. Open Obscura om te accepteren.",
      icon: "icon-192.png",
      badge: "icon-192.png",
      tag: "obscura-request",
      renotify: true,
      data: { type: "request" },
    }));
    return;
  }

  const body = data.type === "reminder"
    ? "Open Obscura deze week om te voorkomen dat alles wordt gewist."
    : "Nieuwe inhoud — open de app";
  e.waitUntil(self.registration.showNotification("Obscura", {
    body,
    icon: "icon-192.png",
    badge: "icon-192.png",
    tag: "obscura-reminder",
    renotify: false,
  }));
});

self.addEventListener("notificationclick", (e) => {
  const isCall = e.notification?.data?.type === "call";
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      // Bestaand venster: naar voren halen. De app peilt de relay meteen bij
      // zichtbaarheid en toont dan het inkomend-scherm.
      for (const c of list) {
        if ("focus" in c) {
          c.postMessage({ type: isCall ? "call" : "open" });
          return c.focus();
        }
      }
      return self.clients.openWindow("./");
    })
  );
});
