const CACHE = "freedom-remote-v961-20270101";
const root = new URL(self.registration.scope);
const files = ["./", "remote.js", "manifest.json", "icon-180.png", "icon-192.png", "icon-512.png"];
const assets = files.map(f => new URL(f, root).href);
self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    for (const url of assets) {
      const res = await fetch(url, {cache: "reload", redirect: "error"});
      if (!res.ok || (url === root.href && !(await res.clone().text()).includes('id="inpDevId"'))) {
        throw new Error("Incomplete application");
      }
      await cache.put(url, res);
    }
    await self.skipWaiting();
  })());
});
self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    for(const key of await caches.keys()){
      if(key.startsWith("freedom-remote-") && key !== CACHE) await caches.delete(key);
    }
    await self.clients.claim();
  })());
});
self.addEventListener("fetch", event => {
  if(event.request.method !== "GET") return;
  const url = new URL(event.request.url);
  if(url.origin !== root.origin || url.search) return;
  const path = url.href === new URL("index.html",root).href ? root.href : url.href;
  if(assets.includes(path)) {
    event.respondWith((async () => {
      try {
        const fresh = await fetch(event.request);
        if (fresh && fresh.ok) {
          const cache = await caches.open(CACHE);
          cache.put(path, fresh.clone());
          return fresh;
        }
      } catch (_) {}
      const cache = await caches.open(CACHE);
      return (await cache.match(path)) || fetch(event.request);
    })());
  }
});
