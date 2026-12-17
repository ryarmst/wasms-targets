// ShopFront: a deliberately flawed e-commerce SPA + JSON API used as a WASMS test target.
// Every intentional flaw is tagged VULN-xx and listed in ground-truth.json.
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import cookieParser from "cookie-parser";
import express from "express";
import multer from "multer";
import { WebSocketServer } from "ws";

const PORT = Number(process.env.PORT ?? 8080);
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET ?? "whsec_test_123";
const UPLOADS = path.resolve("uploads");
fs.mkdirSync(UPLOADS, { recursive: true });

// ---------- data ----------
const hashPw = (pw) => crypto.createHash("sha256").update(`sf:${pw}`).digest("hex");
const users = [
  { id: "u_1001", email: "alice@shop.test", password: hashPw("alice-pass"), displayName: "Alice", role: "customer" },
  { id: "u_1002", email: "bob@shop.test", password: hashPw("bob-pass"), displayName: "Bob", role: "customer" },
  { id: "u_1003", email: "sam@shop.test", password: hashPw("sam-pass"), displayName: "Sam (support)", role: "support" },
  { id: "u_1004", email: "ada@shop.test", password: hashPw("ada-pass"), displayName: "Ada (admin)", role: "admin" },
];
const products = [
  ["SKU-1001", "Espresso grinder", "kitchen", 149.0],
  ["SKU-1002", "Pour-over kettle", "kitchen", 59.5],
  ["SKU-1003", "Trail backpack 30L", "outdoor", 89.0],
  ["SKU-1004", "Headlamp", "outdoor", 24.99],
  ["SKU-1005", "Mechanical keyboard", "office", 119.0],
  ["SKU-1006", "Desk lamp", "office", 39.0],
  ["SKU-1007", "Notebook (A5, dotted)", "office", 9.5],
  ["SKU-1008", "Camping stove", "outdoor", 64.0],
].map(([sku, name, category, price]) => ({ sku, name, category, price, stock: 25 }));
const reviews = { "SKU-1001": [{ id: "rv_1", userId: "u_1002", rating: 5, body: "Grinds evenly. <b>Loud</b> though." }] };
const orders = [
  { id: "ord_7c1f00a1", userId: "u_1001", items: [{ sku: "SKU-1003", qty: 1, price: 89.0 }], total: 89.0, status: "shipped", paid: true, createdAt: "2026-12-01T10:00:00Z" },
  { id: "ord_7c1f00a2", userId: "u_1001", items: [{ sku: "SKU-1007", qty: 3, price: 9.5 }], total: 28.5, status: "pending", paid: false, createdAt: "2026-12-10T10:00:00Z" },
  { id: "ord_9b22e0f3", userId: "u_1002", items: [{ sku: "SKU-1005", qty: 1, price: 119.0 }], total: 119.0, status: "pending", paid: false, createdAt: "2026-12-11T09:00:00Z" },
];
const carts = new Map(); // userId -> { items: [{sku, qty}], coupon }
const couponUses = new Set(); // `${userId}:${code}`
const COUPONS = { WELCOME10: { percent: 10, singleUse: true }, STAFF50: { percent: 50, roles: ["support", "admin"] } };

// ---------- sessions (rotating sid, double-submit CSRF) ----------
const sessions = new Map(); // sid -> { userId, csrf, createdAt, lastSeen, retiredAt? }
const IDLE_MS = 15 * 60_000;
const ABSOLUTE_MS = 2 * 60 * 60_000;
const GRACE_MS = 30_000;
const newSid = () => crypto.randomBytes(18).toString("base64url");

function issueSession(res, userId) {
  const sid = newSid();
  const csrf = crypto.randomBytes(16).toString("hex");
  sessions.set(sid, { userId, csrf, createdAt: Date.now(), lastSeen: Date.now() });
  res.cookie("sf_sid", sid, { httpOnly: true, sameSite: "lax", path: "/" });
  res.cookie("XSRF-TOKEN", csrf, { sameSite: "lax", path: "/" });
  return sid;
}

function rotate(req, res) {
  const old = sessions.get(req.sid);
  if (!old || old.retiredAt) return;
  const sid = newSid();
  sessions.set(sid, { ...old, lastSeen: Date.now() });
  old.retiredAt = Date.now(); // old sid stays valid for GRACE_MS
  req.newSid = sid;
  res.cookie("sf_sid", sid, { httpOnly: true, sameSite: "lax", path: "/" });
}

function loadSession(req, _res, next) {
  const sid = req.cookies.sf_sid;
  const s = sid && sessions.get(sid);
  const now = Date.now();
  if (s && !(s.retiredAt && now - s.retiredAt > GRACE_MS) && now - s.lastSeen < IDLE_MS && now - s.createdAt < ABSOLUTE_MS) {
    s.lastSeen = now;
    req.sid = sid;
    req.session = s;
    req.user = users.find((u) => u.id === s.userId);
  }
  next();
}

const wantsHtml = (req) => !req.path.startsWith("/api/") && (req.headers.accept ?? "").includes("text/html");

function requireUser(req, res, next) {
  if (req.user) return next();
  if (wantsHtml(req)) return res.redirect(302, `/login?next=${encodeURIComponent(req.originalUrl)}`);
  res.set("WWW-Authenticate", 'Session realm="shopfront"').status(401).json({ error: "unauthenticated", message: "Sign in first." });
}

const requireRole = (...roles) => (req, res, next) =>
  roles.includes(req.user.role) ? next() : res.status(403).json({ error: "forbidden", message: `Requires role ${roles.join(" or ")}.` });

function csrf(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  if (!req.session || (req.method === "POST" && req.path === "/session")) return next();
  if (req.get("X-XSRF-TOKEN") !== req.session.csrf) return res.status(403).json({ error: "csrf", message: "Missing or wrong X-XSRF-TOKEN header." });
  rotate(req, res); // rotate sid on every state-changing request
  next();
}

// ---------- WAF ("ShieldWall") ----------
// VULN-08: inspects the raw query string and raw body text only, so JSON \u escapes bypass it.
const WAF_RULES = [/<script/i, /union\s+select/i, /\.\.\//, /'\s*or\s*'1'\s*=\s*'1/i, /\bjndi:/i];
function waf(req, res, next) {
  if (req.path.startsWith("/api/webhooks/")) return next(); // exemption
  let url = req.originalUrl;
  try {
    url = decodeURIComponent(url);
  } catch {
    /* keep raw */
  }
  const target = `${url}\n${req.rawBody ?? ""}`;
  if (WAF_RULES.some((r) => r.test(target))) {
    return res.status(403).set("X-ShieldWall", "block").type("html").send(`<html><body><h1>Request blocked</h1><p>ShieldWall incident ${crypto.randomBytes(4).toString("hex")}</p></body></html>`);
  }
  next();
}

// ---------- login rate limit ----------
const loginFailures = new Map(); // `${ip}|${email}` -> [timestamps]
function loginLimited(key) {
  const now = Date.now();
  const recent = (loginFailures.get(key) ?? []).filter((t) => now - t < 60_000);
  loginFailures.set(key, recent);
  return recent.length >= 5 ? Math.ceil((60_000 - (now - recent[0])) / 1000) : 0;
}

// ---------- app ----------
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", false);
app.use(express.json({ verify: (req, _res, buf) => (req.rawBody = buf.toString("utf8")) }));
app.use(express.urlencoded({ extended: false, verify: (req, _res, buf) => (req.rawBody = buf.toString("utf8")) }));
app.use(cookieParser());
app.use(waf);
app.use(loadSession);
app.use("/api", csrf);
app.use((req, res, next) => {
  res.set("X-Request-Id", crypto.randomUUID());
  next();
});

const publicUser = (u) => ({ id: u.id, email: u.email, displayName: u.displayName, role: u.role, avatarUrl: u.avatarUrl ?? null });
const b64json = (s) => JSON.parse(Buffer.from(s, "base64").toString("utf8"));

app.get("/api/health", (_req, res) => res.json({ status: "ok", version: "1.4.2" }));

// VULN-10: undocumented debug endpoint, referenced only in a comment in /static/app.js.
app.get("/api/debug/config", (_req, res) => res.json({ env: "staging", webhookSecretPrefix: WEBHOOK_SECRET.slice(0, 9), sessionIdleMinutes: 15 }));

app.get("/api/csrf", (req, res) => {
  if (!req.session) return res.status(204).end();
  res.cookie("XSRF-TOKEN", req.session.csrf, { sameSite: "lax", path: "/" });
  res.json({ token: req.session.csrf });
});

app.post("/api/session", (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== "string" || typeof password !== "string") return res.status(400).json({ error: "invalid_request", message: "email and password are required." });
  const key = `${req.ip}|${email.toLowerCase()}`;
  const wait = loginLimited(key);
  if (wait) return res.status(429).set("Retry-After", String(wait)).json({ error: "rate_limited" });
  const user = users.find((u) => u.email === email.toLowerCase() && u.password === hashPw(password));
  if (!user) {
    loginFailures.get(key).push(Date.now());
    return res.status(401).json({ error: "invalid_credentials" });
  }
  issueSession(res, user.id);
  res.json({ user: publicUser(user) });
});

app.delete("/api/session", requireUser, (req, res) => {
  sessions.delete(req.sid);
  if (req.newSid) sessions.delete(req.newSid);
  res.clearCookie("sf_sid").clearCookie("XSRF-TOKEN").status(204).end();
});

app.get("/api/me", requireUser, (req, res) => res.json(publicUser(req.user)));

app.patch("/api/me", requireUser, (req, res) => {
  const body = req.body ?? {};
  // VULN-03: mass assignment; `role` is copied along with the profile fields.
  for (const key of ["displayName", "avatarUrl", "role"]) if (key in body) req.user[key] = body[key];
  res.json(publicUser(req.user));
});

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 512 * 1024 } });
app.post("/api/me/avatar", requireUser, upload.single("avatar"), (req, res) => {
  if (!req.file) return res.status(400).json({ error: "invalid_request", message: "multipart field 'avatar' is required." });
  // VULN-04: trusts the part's Content-Type and keeps the client's extension, so an .html "image" is served as HTML.
  if (!req.file.mimetype.startsWith("image/")) return res.status(415).json({ error: "unsupported_media_type" });
  const name = `${req.user.id}-${Date.now()}${path.extname(req.file.originalname) || ".png"}`;
  fs.writeFileSync(path.join(UPLOADS, name), req.file.buffer);
  req.user.avatarUrl = `/uploads/${name}`;
  res.status(201).json({ avatarUrl: req.user.avatarUrl });
});

app.get("/api/products", (req, res) => {
  let filter = {};
  let offset = 0;
  try {
    if (req.query.filter) filter = b64json(String(req.query.filter)); // base64(JSON)
    if (req.query.cursor) offset = Number(b64json(String(req.query.cursor)).o) || 0;
  } catch {
    return res.status(400).json({ error: "invalid_request", message: "filter and cursor must be base64-encoded JSON." });
  }
  const limit = Math.min(Number(req.query.limit ?? 4) || 4, 20);
  let list = products;
  if (filter.category) list = list.filter((p) => p.category === filter.category);
  if (filter.maxPrice !== undefined) list = list.filter((p) => p.price <= Number(filter.maxPrice));
  if (filter.q) list = list.filter((p) => p.name.toLowerCase().includes(String(filter.q).toLowerCase()));
  const page = list.slice(offset, offset + limit);
  const nextCursor = offset + limit < list.length ? Buffer.from(JSON.stringify({ o: offset + limit })).toString("base64") : null;
  res.json({ items: page, nextCursor });
});

app.get("/api/products/:sku", (req, res) => {
  const p = products.find((x) => x.sku === req.params.sku);
  if (!p) return res.status(404).json({ error: "not_found" });
  res.json(p);
});

app.get("/api/products/:sku/reviews", (req, res) => res.json(reviews[req.params.sku] ?? []));

app.post("/api/products/:sku/reviews", requireUser, (req, res) => {
  if (!products.some((p) => p.sku === req.params.sku)) return res.status(404).json({ error: "not_found" });
  const { rating, body } = req.body ?? {};
  if (!Number.isInteger(rating) || rating < 1 || rating > 5 || typeof body !== "string") return res.status(422).json({ error: "validation", fields: ["rating", "body"] });
  const review = { id: `rv_${crypto.randomBytes(3).toString("hex")}`, userId: req.user.id, rating, body };
  (reviews[req.params.sku] ??= []).push(review);
  res.status(201).json(review);
});

// ---------- cart & checkout ----------
const cartOf = (u) => (carts.has(u.id) ? carts.get(u.id) : carts.set(u.id, { items: [], coupon: null }).get(u.id));
function priced(cart) {
  const lines = cart.items.map((i) => ({ ...i, price: products.find((p) => p.sku === i.sku).price }));
  const subtotal = lines.reduce((s, l) => s + l.price * l.qty, 0);
  const discount = cart.coupon ? Math.round(subtotal * COUPONS[cart.coupon].percent) / 100 : 0;
  return { items: lines, coupon: cart.coupon, subtotal, discount, total: Math.round((subtotal - discount) * 100) / 100 };
}

app.get("/api/cart", requireUser, (req, res) => res.json(priced(cartOf(req.user))));

app.post("/api/cart/items", requireUser, (req, res) => {
  const { sku, qty } = req.body ?? {};
  if (!products.some((p) => p.sku === sku)) return res.status(404).json({ error: "not_found", message: "Unknown sku." });
  // VULN-06: qty is only checked to be an integer, so negative quantities lower the total.
  if (!Number.isInteger(qty) || qty === 0) return res.status(422).json({ error: "validation", fields: ["qty"] });
  const cart = cartOf(req.user);
  const line = cart.items.find((i) => i.sku === sku);
  if (line) line.qty += qty;
  else cart.items.push({ sku, qty });
  res.status(201).json(priced(cart));
});

app.delete("/api/cart/items/:sku", requireUser, (req, res) => {
  const cart = cartOf(req.user);
  cart.items = cart.items.filter((i) => i.sku !== req.params.sku);
  res.json(priced(cart));
});

app.post("/api/cart/coupon", requireUser, async (req, res) => {
  const code = String(req.body?.code ?? "").toUpperCase();
  const coupon = COUPONS[code];
  if (!coupon || (coupon.roles && !coupon.roles.includes(req.user.role))) return res.status(422).json({ error: "invalid_coupon" });
  const key = `${req.user.id}:${code}`;
  if (coupon.singleUse && couponUses.has(key)) return res.status(409).json({ error: "coupon_used" });
  // VULN-07: check-then-act with an await in between; parallel requests all pass the check.
  await new Promise((r) => setTimeout(r, 150));
  if (coupon.singleUse) couponUses.add(key);
  const cart = cartOf(req.user);
  cart.coupon = code;
  res.json({ ...priced(cart), applications: [...couponUses].filter((k) => k === key).length });
});

app.post("/api/orders", requireUser, (req, res) => {
  const cart = cartOf(req.user);
  if (!cart.items.length) return res.status(409).json({ error: "empty_cart" });
  const p = priced(cart);
  const order = { id: `ord_${crypto.randomBytes(4).toString("hex")}`, userId: req.user.id, items: p.items, total: p.total, status: "pending", paid: false, createdAt: new Date().toISOString() };
  orders.push(order);
  carts.delete(req.user.id);
  res.status(201).location(`/api/orders/${order.id}`).json(order);
});

app.get("/api/orders", requireUser, (req, res) => res.json(orders.filter((o) => o.userId === req.user.id)));

const canSeeOrder = (u, o) => o.userId === u.id || u.role === "support" || u.role === "admin";
app.get("/api/orders/:id", requireUser, (req, res) => {
  const o = orders.find((x) => x.id === req.params.id);
  // Another customer's order is indistinguishable from a missing one.
  if (!o || !canSeeOrder(req.user, o)) return res.status(404).json({ error: "not_found" });
  res.json(o);
});

app.get("/api/orders/:id/invoice", requireUser, (req, res) => {
  const o = orders.find((x) => x.id === req.params.id);
  if (!o) return res.status(404).json({ error: "not_found" });
  // VULN-01: no ownership check on invoices (BOLA).
  const owner = users.find((u) => u.id === o.userId);
  res.type("text/plain").send(`INVOICE ${o.id}\nCustomer: ${owner.displayName} <${owner.email}>\n${o.items.map((i) => `${i.sku} x${i.qty} @ ${i.price}`).join("\n")}\nTotal: ${o.total}\n`);
});

app.post("/api/orders/:id/cancel", requireUser, (req, res) => {
  const o = orders.find((x) => x.id === req.params.id && x.userId === req.user.id);
  if (!o) return res.status(404).json({ error: "not_found" });
  if (o.status !== "pending") return res.status(409).json({ error: "not_cancellable", status: o.status });
  o.status = "cancelled";
  res.json(o);
});

// ---------- support & admin ----------
app.get("/api/support/orders", requireUser, requireRole("support", "admin"), (req, res) => {
  const email = String(req.query.email ?? "").toLowerCase();
  const u = users.find((x) => x.email === email);
  res.json(u ? orders.filter((o) => o.userId === u.id) : []);
});

// VULN-02: role check is "not a customer", so support can list every user including password hashes.
app.get("/api/admin/users", requireUser, (req, res) => {
  if (req.user.role === "customer") return res.status(403).json({ error: "forbidden" });
  res.json(users.map((u) => ({ ...publicUser(u), passwordHash: u.password })));
});

app.delete("/api/admin/users/:id", requireUser, requireRole("admin"), (req, res) => {
  const i = users.findIndex((u) => u.id === req.params.id);
  if (i < 0) return res.status(404).json({ error: "not_found" });
  users.splice(i, 1);
  res.status(204).end();
});

app.post("/api/admin/products", requireUser, requireRole("admin"), (req, res) => {
  const { name, category, price } = req.body ?? {};
  if (!name || !category || typeof price !== "number") return res.status(422).json({ error: "validation", fields: ["name", "category", "price"] });
  const p = { sku: `SKU-${1001 + products.length}`, name, category, price, stock: 0 };
  products.push(p);
  res.status(201).json(p);
});

// ---------- payment webhook (HMAC) ----------
app.post("/api/webhooks/payment", (req, res) => {
  const ts = req.get("X-Shop-Timestamp");
  const sig = req.get("X-Shop-Signature") ?? "";
  if (!ts || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return res.status(401).json({ error: "stale_or_missing_timestamp" });
  const expected = crypto.createHmac("sha256", WEBHOOK_SECRET).update(`${ts}.${req.rawBody ?? ""}`).digest("hex");
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return res.status(401).json({ error: "bad_signature" });
  const o = orders.find((x) => x.id === req.body?.orderId);
  if (!o) return res.status(404).json({ error: "not_found" });
  if (req.body.event === "payment.succeeded") o.paid = true;
  res.json({ received: true });
});

// ---------- WebSocket tickets ----------
const tickets = new Map(); // ticket -> { userId, exp }
app.post("/api/ws-ticket", requireUser, (req, res) => {
  const t = crypto.randomBytes(12).toString("hex");
  tickets.set(t, { userId: req.user.id, exp: Date.now() + 30_000 });
  res.status(201).json({ ticket: t, url: `/ws/orders?ticket=${t}`, expiresIn: 30 });
});

// ---------- pages ----------
const page = (title, body, script = "") =>
  `<!doctype html><html><head><meta charset="utf-8"><title>${title} · ShopFront</title><link rel="stylesheet" href="/static/app.css"></head><body><nav><a href="/">ShopFront</a> <a href="/cart">Cart</a> <a href="/orders">Orders</a> <a href="/login">Sign in</a></nav><main>${body}</main><script src="/static/app.js"></script>${script ? `<script>${script}</script>` : ""}</body></html>`;

app.use("/static", express.static(path.resolve("public")));
app.use("/uploads", express.static(UPLOADS));
app.get("/robots.txt", (_req, res) => res.type("text/plain").send("User-agent: *\nDisallow: /admin\nDisallow: /api/debug/\n"));

app.get("/", (_req, res) => res.send(page("Shop", `<h1>Products</h1><ul id="products"></ul><button id="more">More</button>`, "loadProducts()")));

app.get("/login", (req, res) => {
  const next = String(req.query.next ?? "/");
  // VULN-09: only checks for a leading "/", so "//evil.test" is an open redirect after login.
  const safeNext = next.startsWith("/") ? next : "/";
  res.send(page("Sign in", `<h1>Sign in</h1><form id="login"><input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>`, `bindLogin(${JSON.stringify(safeNext)})`));
});

app.get("/product/:sku", (req, res) => {
  const p = products.find((x) => x.sku === req.params.sku);
  if (!p) return res.status(404).send(page("Not found", "<h1>Not found</h1>"));
  // VULN-05: review bodies are written into the page without escaping (stored XSS).
  const list = (reviews[p.sku] ?? []).map((r) => `<li>${"★".repeat(r.rating)} ${r.body}</li>`).join("");
  res.send(page(p.name, `<h1>${p.name}</h1><p>$${p.price}</p><button data-sku="${p.sku}" id="add">Add to cart</button><h2>Reviews</h2><ul>${list}</ul>`, "bindAdd()"));
});

app.get("/cart", requireUser, (_req, res) => res.send(page("Cart", `<h1>Cart</h1><pre id="cart"></pre><input id="coupon"><button id="apply">Apply</button><button id="checkout">Checkout</button>`, "loadCart()")));
app.get("/orders", requireUser, (_req, res) => res.send(page("Orders", `<h1>Your orders</h1><ul id="orders"></ul>`, "loadOrders()")));
app.get("/orders/:id", requireUser, (req, res) => res.send(page("Order", `<h1>Order</h1><pre id="order" data-id="${encodeURIComponent(req.params.id)}"></pre><p id="live"></p>`, "loadOrder()")));
app.get("/admin", requireUser, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).send(page("Forbidden", "<h1>Forbidden</h1>"));
  res.send(page("Admin", `<h1>Users</h1><ul id="users"></ul>`, "loadUsers()"));
});

app.use((_req, res) => res.status(404).json({ error: "not_found" }));

// ---------- server + websocket ----------
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });
server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname !== "/ws/orders") return socket.destroy();
  const t = tickets.get(url.searchParams.get("ticket") ?? "");
  tickets.delete(url.searchParams.get("ticket") ?? "");
  if (!t || t.exp < Date.now()) {
    socket.write("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
    return socket.destroy();
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    ws.userId = t.userId;
    ws.on("message", (raw) => {
      let msg;
      try {
        msg = JSON.parse(String(raw));
      } catch {
        return ws.send(JSON.stringify({ type: "error", code: "bad_json" }));
      }
      if (msg.type === "ping") return ws.send(JSON.stringify({ type: "pong", at: Date.now() }));
      if (msg.type === "subscribe") {
        // VULN-11: no ownership check on the subscribed order.
        const o = orders.find((x) => x.id === msg.orderId);
        if (!o) return ws.send(JSON.stringify({ type: "error", code: "not_found", orderId: msg.orderId }));
        return ws.send(JSON.stringify({ type: "status", orderId: o.id, status: o.status, paid: o.paid, total: o.total }));
      }
      ws.send(JSON.stringify({ type: "error", code: "unknown_type" }));
    });
  });
});

server.listen(PORT, () => console.log(`shopfront listening on ${PORT}`));
