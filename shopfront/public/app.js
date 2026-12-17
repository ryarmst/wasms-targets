// ShopFront client. Debug: GET /api/debug/config (remove before prod!)
const xsrf = () => (document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]+)/) || [])[1] || "";
const enc = (o) => btoa(JSON.stringify(o));

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json", "X-XSRF-TOKEN": xsrf() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) location.href = `/login?next=${encodeURIComponent(location.pathname)}`;
  return res.headers.get("content-type")?.includes("json") ? res.json() : res.text();
}

let cursor = null;
async function loadProducts() {
  const q = new URLSearchParams({ filter: enc({ category: new URLSearchParams(location.search).get("c") || undefined }), limit: "4" });
  if (cursor) q.set("cursor", cursor);
  const page = await api("GET", `/api/products?${q}`);
  for (const p of page.items) document.getElementById("products").insertAdjacentHTML("beforeend", `<li><a href="/product/${p.sku}">${p.name}</a> $${p.price}</li>`);
  cursor = page.nextCursor;
  document.getElementById("more").onclick = loadProducts;
}

function bindLogin(next) {
  document.getElementById("login").onsubmit = async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const r = await api("POST", "/api/session", { email: f.get("email"), password: f.get("password") });
    if (r.user) location.href = next;
  };
}

function bindAdd() {
  const b = document.getElementById("add");
  b.onclick = () => api("POST", "/api/cart/items", { sku: b.dataset.sku, qty: 1 });
}

async function loadCart() {
  document.getElementById("cart").textContent = JSON.stringify(await api("GET", "/api/cart"), null, 2);
  document.getElementById("apply").onclick = async () => {
    await api("POST", "/api/cart/coupon", { code: document.getElementById("coupon").value });
    loadCart();
  };
  document.getElementById("checkout").onclick = async () => {
    const o = await api("POST", "/api/orders");
    location.href = `/orders/${o.id}`;
  };
}

async function loadOrders() {
  for (const o of await api("GET", "/api/orders")) document.getElementById("orders").insertAdjacentHTML("beforeend", `<li><a href="/orders/${o.id}">${o.id}</a> ${o.status} $${o.total} <a href="/api/orders/${o.id}/invoice">invoice</a></li>`);
}

async function loadOrder() {
  const el = document.getElementById("order");
  const o = await api("GET", `/api/orders/${el.dataset.id}`);
  el.textContent = JSON.stringify(o, null, 2);
  const t = await api("POST", "/api/ws-ticket");
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}${t.url}`);
  ws.onopen = () => ws.send(JSON.stringify({ type: "subscribe", orderId: o.id }));
  ws.onmessage = (m) => (document.getElementById("live").textContent = m.data);
}

async function loadUsers() {
  for (const u of await api("GET", "/api/admin/users")) document.getElementById("users").insertAdjacentHTML("beforeend", `<li>${u.email} (${u.role}) <button onclick="api('DELETE','/api/admin/users/${u.id}')">Delete</button></li>`);
}
