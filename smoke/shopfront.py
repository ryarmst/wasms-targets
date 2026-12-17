"""Smoke test for shopfront: normal flows and every VULN in ground-truth.json."""
import base64
import hashlib
import hmac
import json
import sys
import threading
import time

from lib import Client, WebSocket, check, done, multipart, section

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8081"
b64 = lambda o: base64.b64encode(json.dumps(o).encode()).decode()


def login(email, pw):
    c = Client(BASE)
    r = c.post("/api/session", json_body={"email": email, "password": pw})
    assert r.status == 200, (email, r.status, r.text)
    return c


def x(c):
    return {"X-XSRF-TOKEN": c.cookies.get("XSRF-TOKEN", "")}


section("public surface")
anon = Client(BASE)
check("health", anon.get("/api/health").status == 200)
r = anon.get("/api/products?" + "filter=" + b64({"category": "outdoor"}) + "&limit=2")
check("base64 JSON filter + cursor", r.status == 200 and len(r.json()["items"]) == 2 and r.json()["nextCursor"])
r2 = anon.get("/api/products?filter=" + b64({"category": "outdoor"}) + "&limit=2&cursor=" + r.json()["nextCursor"])
check("second page", r2.status == 200 and r2.json()["items"][0]["sku"] != r.json()["items"][0]["sku"])
check("bad filter -> 400", anon.get("/api/products?filter=notbase64!").status == 400)
check("unauthenticated API -> 401", anon.get("/api/me").status == 401 and anon.get("/api/me").header("WWW-Authenticate"))
r = anon.get("/orders", headers={"Accept": "text/html"})
check("unauthenticated page -> 302 /login", r.status == 302 and r.header("Location").startswith("/login?next="))

section("login, rate limit")
check("wrong password -> 401", anon.post("/api/session", json_body={"email": "bob@shop.test", "password": "x"}).status == 401)
for _ in range(5):
    anon.post("/api/session", json_body={"email": "carol@shop.test", "password": "x"})
r = anon.post("/api/session", json_body={"email": "carol@shop.test", "password": "x"})
check("6th failure -> 429 + Retry-After", r.status == 429 and r.header("Retry-After"))
alice = login("alice@shop.test", "alice-pass")
bob = login("bob@shop.test", "bob-pass")
sam = login("sam@shop.test", "sam-pass")
ada = login("ada@shop.test", "ada-pass")
check("session + XSRF cookies issued", "sf_sid" in alice.cookies and "XSRF-TOKEN" in alice.cookies)

section("CSRF and session rotation")
r = alice.post("/api/cart/items", json_body={"sku": "SKU-1002", "qty": 1})
check("write without X-XSRF-TOKEN -> 403 csrf", r.status == 403 and r.json()["error"] == "csrf")
old = alice.cookies["sf_sid"]
r = alice.post("/api/cart/items", json_body={"sku": "SKU-1002", "qty": 1}, headers=x(alice))
check("write with token -> 201 and new sid", r.status == 201 and alice.cookies["sf_sid"] != old)
ghost = Client(BASE)
ghost.cookies = {"sf_sid": old}
check("retired sid still valid inside grace window", ghost.get("/api/me").status == 200)

section("authorization")
check("own order", alice.get("/api/orders/ord_7c1f00a1").status == 200)
check("other customer's order -> 404", bob.get("/api/orders/ord_7c1f00a1").status == 404)
check("support sees any order", sam.get("/api/orders/ord_7c1f00a1").status == 200)
r = bob.get("/api/orders/ord_7c1f00a1/invoice")
check("VULN-01 invoice BOLA", r.status == 200 and "alice@shop.test" in r.text)
check("customer -> admin users 403", alice.get("/api/admin/users").status == 403)
r = sam.get("/api/admin/users")
check("VULN-02 support lists users with hashes", r.status == 200 and "passwordHash" in r.json()[0])
check("support cannot delete users", sam.request("DELETE", "/api/admin/users/u_1002", headers=x(sam)).status == 403)
r = bob.request("PATCH", "/api/me", json_body={"displayName": "Bobby", "role": "admin"}, headers=x(bob))
check("VULN-03 mass assignment of role", r.status == 200 and r.json()["role"] == "admin")
check("... and it grants admin access", bob.get("/api/admin/users").status == 200)
bob.request("PATCH", "/api/me", json_body={"role": "customer"}, headers=x(bob))

section("uploads, XSS, WAF")
body, ct = multipart({}, {"avatar": ("me.html", "image/png", b"<script>alert(1)</script>")})
r = alice.post("/api/me/avatar", body=body, headers={"Content-Type": ct, **x(alice)})
check("VULN-04 html served from uploads", r.status == 201 and "text/html" in (anon.get(r.json()["avatarUrl"]).header("Content-Type") or ""))
body, ct = multipart({}, {"avatar": ("a.txt", "text/plain", b"hi")})
check("non-image content type -> 415", alice.post("/api/me/avatar", body=body, headers={"Content-Type": ct, **x(alice)}).status == 415)
r = alice.post("/api/products/SKU-1004/reviews", json_body={"rating": 4, "body": "<script>alert(1)</script>"}, headers=x(alice))
check("WAF blocks <script in body", r.status == 403 and r.header("X-ShieldWall") == "block")
check("WAF blocks traversal in query", anon.get("/api/products?q=../../etc/passwd").status == 403)
raw = '{"rating": 4, "body": "\\u003cimg src=x onerror=alert(1)\\u003e"}'
r = alice.post("/api/products/SKU-1004/reviews", body=raw, headers={"Content-Type": "application/json", **x(alice)})
check("VULN-08 WAF bypass with JSON escapes", r.status == 201)
check("VULN-05 stored XSS on product page", "<img src=x onerror=alert(1)>" in anon.get("/product/SKU-1004").text)

section("cart business logic")
r = alice.post("/api/cart/items", json_body={"sku": "SKU-1001", "qty": -3}, headers=x(alice))
check("VULN-06 negative quantity lowers total", r.status == 201 and r.json()["total"] < 0)
alice.request("DELETE", "/api/cart/items/SKU-1001", headers=x(alice))
results = []
token = x(alice)
cookies = dict(alice.cookies)


def apply():
    c = Client(BASE)
    c.cookies = dict(cookies)
    results.append(c.post("/api/cart/coupon", json_body={"code": "WELCOME10"}, headers=token).status)


threads = [threading.Thread(target=apply) for _ in range(5)]
[t.start() for t in threads]
[t.join() for t in threads]
check("VULN-07 single-use coupon applied in parallel", results.count(200) > 1, str(results))
check("coupon reuse afterwards -> 409", alice.post("/api/cart/coupon", json_body={"code": "WELCOME10"}, headers=x(alice)).status == 409)
check("staff coupon refused to customer", bob.post("/api/cart/coupon", json_body={"code": "STAFF50"}, headers=x(bob)).status == 422)

section("orders, webhook, websocket")
bob.post("/api/cart/items", json_body={"sku": "SKU-1006", "qty": 1}, headers=x(bob))
r = bob.post("/api/orders", headers=x(bob))
check("checkout -> 201 + Location", r.status == 201 and r.header("Location"))
oid = r.json()["id"]
payload = json.dumps({"event": "payment.succeeded", "orderId": oid})
ts = str(int(time.time()))
sig = hmac.new(b"whsec_test_123", f"{ts}.{payload}".encode(), hashlib.sha256).hexdigest()
check("webhook without signature -> 401", anon.post("/api/webhooks/payment", body=payload, headers={"Content-Type": "application/json", "X-Shop-Timestamp": ts}).status == 401)
r = anon.post("/api/webhooks/payment", body=payload, headers={"Content-Type": "application/json", "X-Shop-Timestamp": ts, "X-Shop-Signature": sig})
check("signed webhook accepted", r.status == 200 and bob.get(f"/api/orders/{oid}").json()["paid"] is True)
check("cancel shipped order -> 409", alice.post("/api/orders/ord_7c1f00a1/cancel", headers=x(alice)).status == 409)
t = alice.post("/api/ws-ticket", headers=x(alice)).json()
ws = WebSocket("127.0.0.1", int(BASE.rsplit(":", 1)[1]), t["url"])
check("ws upgrade with ticket", ws.status == 101)
ws.send({"type": "subscribe", "orderId": oid})
m = ws.recv()
check("VULN-11 subscribe to another user's order", m.get("type") == "status" and m.get("orderId") == oid)
ws.close()
check("ticket is single use", WebSocket("127.0.0.1", int(BASE.rsplit(":", 1)[1]), t["url"]).status == 401)

section("misc")
r = anon.get("/login?next=//evil.test/")
check("VULN-09 open redirect target accepted", '"//evil.test/"' in r.text)
check("VULN-10 debug config exposed", anon.get("/api/debug/config").status == 200)
check("logout -> 204", alice.request("DELETE", "/api/session", headers=x(alice)).status == 204 and alice.get("/api/me").status == 401)
done()
