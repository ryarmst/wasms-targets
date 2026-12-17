"""Smoke test for ledgerline: SOAP 1.1/1.2 with WS-Security, HMAC-signed REST, and every VULN."""
import base64
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

from lib import Client, check, done, section

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8084"
c = Client(BASE)
KEYS = {"carla": ("AKLL-CARLA-01", "s3cr3t-carla"), "dev": ("AKLL-DEV-02", "s3cr3t-dev"), "tom": ("AKLL-TOM-03", "s3cr3t-tom")}
SOAP_PW = {"carla": "carla-soap-pw", "dev": "dev-soap-pw", "tom": "tom-soap-pw"}
NS11, NS12 = "http://schemas.xmlsoap.org/soap/envelope/", "http://www.w3.org/2003/05/soap-envelope"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
TEXT = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText"


def token(user, mode="digest", nonce=None, created=None, pw=None):
    pw = pw or SOAP_PW[user]
    if mode == "text":
        return f'<wsse:UsernameToken><wsse:Username>{user}</wsse:Username><wsse:Password Type="{TEXT}">{pw}</wsse:Password></wsse:UsernameToken>'
    nonce = nonce or os.urandom(16)
    created = created or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    d = base64.b64encode(hashlib.sha1(nonce + created.encode() + pw.encode()).digest()).decode()
    return (f'<wsse:UsernameToken><wsse:Username>{user}</wsse:Username><wsse:Password Type="{DIGEST}">{d}</wsse:Password>'
            f'<wsse:Nonce>{base64.b64encode(nonce).decode()}</wsse:Nonce><wsu:Created>{created}</wsu:Created></wsse:UsernameToken>')


def soap(op_xml, tok, v12=False):
    ns = NS12 if v12 else NS11
    env = (f'<?xml version="1.0"?><soap:Envelope xmlns:soap="{ns}" xmlns:wsse="{WSSE}" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:ll="urn:ledgerline:accounts:v1">'
           f'<soap:Header>{("<wsse:Security>" + tok + "</wsse:Security>") if tok else ""}</soap:Header><soap:Body>{op_xml}</soap:Body></soap:Envelope>')
    if v12:
        return c.post("/soap12/AccountService", body=env, headers={"Content-Type": 'application/soap+xml; charset=utf-8; action="urn:ledgerline:accounts:v1#X"'})
    return c.post("/soap/AccountService", body=env, headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"urn:ledgerline:accounts:v1#X"'})


def bal(acc, user="tom"):
    return soap(f"<ll:GetBalance><ll:accountId>{acc}</ll:accountId></ll:GetBalance>", token(user))


def signed(method, path, user="carla", body=None, headers=None, ts=None, sign_path=None):
    kid, secret = KEYS[user]
    raw = json.dumps(body).encode() if body is not None else b""
    ts = str(ts or int(time.time()))
    msg = f"{method}\n{sign_path or path.split('?')[0]}\n{ts}\n{hashlib.sha256(raw).hexdigest()}"
    sig = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
    h = {"X-LL-Key": kid, "X-LL-Timestamp": ts, "X-LL-Signature": sig, **({"Content-Type": "application/json"} if body is not None else {}), **(headers or {})}
    return c.request(method, path, body=raw if body is not None else None, headers=h), h


section("SOAP")
r = c.get("/soap/AccountService?wsdl")
check("WSDL served", r.status == 200 and "AccountSoap12" in r.text and "AdminAdjustBalance" in r.text)
r = bal("ACC-1001", "carla")
check("GetBalance (1.1, PasswordDigest)", r.status == 200 and "<ll:balance>2500.00</ll:balance>" in r.text)
r = soap("<ll:GetBalance><ll:accountId>ACC-1001</ll:accountId></ll:GetBalance>", token("carla"), v12=True)
check("GetBalance (1.2)", r.status == 200 and r.header("Content-Type").startswith("application/soap+xml") and "2500.00" in r.text)
r = soap("<ll:GetBalance><ll:accountId>ACC-1001</ll:accountId></ll:GetBalance>", None)
check("1.1 no token -> 500 wsse:FailedAuthentication", r.status == 500 and "<faultcode>wsse:FailedAuthentication</faultcode>" in r.text)
r = soap("<ll:GetBalance><ll:accountId>ACC-1001</ll:accountId></ll:GetBalance>", token("carla", pw="wrong"), v12=True)
check("1.2 bad password -> 400 Sender + wsse subcode", r.status == 400 and "soap:Sender" in r.text and "wsse:FailedAuthentication" in r.text)
r = soap("<ll:GetBalance><ll:accountId>ACC-1001</ll:accountId></ll:GetBalance>", token("carla", created="2026-01-01T00:00:00Z"))
check("stale Created -> wsse:MessageExpired", r.status == 500 and "wsse:MessageExpired" in r.text)
n = os.urandom(16)
t = token("carla", nonce=n)
soap("<ll:GetBalance><ll:accountId>ACC-1001</ll:accountId></ll:GetBalance>", t)
r = soap("<ll:GetBalance><ll:accountId>ACC-1001</ll:accountId></ll:GetBalance>", t)
check("replayed nonce -> wsse:InvalidSecurity", r.status == 500 and "Nonce already used" in r.text)
r = c.post("/soap/AccountService", body="<x/>", headers={"Content-Type": "application/json"})
check("non-envelope -> soap:Client fault", r.status == 500 and "soap:Client" in r.text)
r = c.post("/soap12/AccountService", body=f'<soap:Envelope xmlns:soap="{NS12}"><soap:Body><x/></soap:Body></soap:Envelope>', headers={"Content-Type": "text/xml"})
check("1.2 envelope with text/xml -> 415", r.status == 415)
r = soap("<ll:ListTransactions><ll:accountId>ACC-2001</ll:accountId></ll:ListTransactions>", token("carla"))
check("ListTransactions on other's account -> AccessDenied fault", r.status == 500 and "AccessDenied" in r.text)
r = soap("<ll:ListTransactions><ll:accountId>ACC-1001</ll:accountId></ll:ListTransactions>", token("carla"))
check("ListTransactions own", r.status == 200 and "Coffee Co" in r.text)
r = soap("<ll:GetBalance><ll:accountId>ACC-2001</ll:accountId></ll:GetBalance>", token("carla"))
check("VULN-01 SOAP GetBalance on other's account", r.status == 200 and "<ll:balance>" in r.text)
r = soap("<ll:GetBalance><ll:accountId>ACC-2001</ll:accountId></ll:GetBalance>", token("carla", mode="text"))
check("VULN-05 PasswordText accepted (no nonce, replayable)", r.status == 200)
r = soap("<ll:Transfer><ll:fromAccount>ACC-2001</ll:fromAccount><ll:toAccount>ACC-1001</ll:toAccount><ll:amount>1.00</ll:amount></ll:Transfer>", token("carla"))
check("Transfer from other's account -> AccessDenied", "AccessDenied" in r.text)
before = bal("ACC-2001").text
r = soap("<ll:Transfer><ll:fromAccount>ACC-1001</ll:fromAccount><ll:toAccount>ACC-2001</ll:toAccount><ll:amount>-50.00</ll:amount></ll:Transfer>", token("carla"))
after = bal("ACC-2001").text
check("VULN-02 negative SOAP transfer pulls from the target", r.status == 200 and "<ll:balance>750.00</ll:balance>" in after and "<ll:balance>800.00</ll:balance>" in before)
r = soap("<ll:AdminAdjustBalance><ll:accountId>ACC-1001</ll:accountId><ll:delta>1.00</ll:delta><ll:reason>x</ll:reason></ll:AdminAdjustBalance>", token("carla"))
check("AdminAdjustBalance as customer -> AccessDenied", "AccessDenied" in r.text)
r = soap("<ll:AdminAdjustBalance><ll:accountId>ACC-1001</ll:accountId><ll:delta>1.00</ll:delta><ll:reason>x</ll:reason></ll:AdminAdjustBalance>", token("tom"))
check("VULN-04 teller can adjust balances", r.status == 200 and "AdminAdjustBalanceResponse" in r.text)

section("signed REST")
r = c.get("/api/v2/me")
check("unsigned -> 401 + WWW-Authenticate LL-HMAC", r.status == 401 and "LL-HMAC" in r.header("WWW-Authenticate") and r.json()["error"] == "missing_signature")
r, _ = signed("GET", "/api/v2/me")
check("signed /me", r.status == 200 and r.json()["id"] == "CUST-01" and r.header("X-RateLimit-Limit") == "120")
r, _ = signed("GET", "/api/v2/me", ts=int(time.time()) - 900)
check("stale timestamp -> 401 stale_timestamp", r.status == 401 and r.json()["error"] == "stale_timestamp")
r, h = signed("GET", "/api/v2/me")
h["X-LL-Signature"] = "0" * 64
check("bad signature -> 401", c.get("/api/v2/me", headers=h).json()["error"] == "bad_signature")
r, _ = signed("GET", "/api/v2/accounts")
check("list own accounts", [a["id"] for a in r.json()["data"]] == ["ACC-1001", "ACC-1002"])
check("other's account via REST -> 403", signed("GET", "/api/v2/accounts/ACC-2001")[0].status == 403)
r, _ = signed("GET", "/api/v2/accounts/ACC-1001/transactions?limit=2")
check("transactions paginate with next link", r.status == 200 and len(r.json()["data"]) == 2 and "before=" in r.json().get("next", ""))
r, h = signed("GET", "/api/v2/accounts/ACC-1001/transactions?limit=1")
r2 = c.get("/api/v2/accounts/ACC-1001/transactions?limit=50", headers=h)
check("VULN-06 signature ignores the query string (replay with new params)", r2.status == 200 and len(r2.json()["data"]) > 1)

section("transfers and jobs")
body = {"from": "ACC-1001", "to": "ACC-2001", "amount": "10.00", "memo": "lunch"}
check("transfer without Idempotency-Key -> 400", signed("POST", "/api/v2/transfers", body=body)[0].status == 400)
key = "k-" + os.urandom(4).hex()
r, _ = signed("POST", "/api/v2/transfers", body=body, headers={"Idempotency-Key": key})
check("transfer -> 201 + Location", r.status == 201 and r.header("Location").startswith("/api/v2/transfers/trf_"))
tid = r.json()["id"]
r, _ = signed("POST", "/api/v2/transfers", body=body, headers={"Idempotency-Key": key})
check("same key + body -> replayed", r.status == 201 and r.header("Idempotent-Replayed") == "true" and r.json()["id"] == tid)
r, _ = signed("POST", "/api/v2/transfers", body={**body, "amount": "11.00"}, headers={"Idempotency-Key": key})
check("same key, different body -> 422", r.status == 422)
check("negative REST amount -> 422", signed("POST", "/api/v2/transfers", body={**body, "amount": "-5"}, headers={"Idempotency-Key": "neg"})[0].status == 422)
check("transfer from other's account -> 403", signed("POST", "/api/v2/transfers", body={**body, "from": "ACC-2001"}, headers={"Idempotency-Key": "x1"})[0].status == 403)
check("dev cannot read carla's transfer -> 404", signed("GET", f"/api/v2/transfers/{tid}", user="dev")[0].status == 404)
bal_before = signed("GET", "/api/v2/accounts/ACC-1002")[0].json()["balance"]
results = []
def fire(i):
    results.append(signed("POST", "/api/v2/transfers", body={"from": "ACC-1002", "to": "ACC-2001", "amount": "6000.00"}, headers={"Idempotency-Key": f"race-{os.getpid()}-{i}"})[0].status)
threads = [threading.Thread(target=fire, args=(i,)) for i in range(4)]
[t.start() for t in threads]
[t.join() for t in threads]
final = signed("GET", "/api/v2/accounts/ACC-1002")[0].json()["balance"]
check("VULN-03 parallel transfers overdraw", results.count(201) >= 2 and final.startswith("-"), f"{bal_before} -> {final}, {results}")
r, _ = signed("POST", "/api/v2/statements/exports", user="dev", body={"account": "ACC-2001", "format": "csv"})
check("export -> 202 + Location + Retry-After", r.status == 202 and r.header("Location").startswith("/api/v2/jobs/") and r.header("Retry-After"))
job = r.json()["id"]
check("job pending at first", signed("GET", f"/api/v2/jobs/{job}", user="dev")[0].json()["status"] == "pending")
time.sleep(1.8)
r, _ = signed("GET", f"/api/v2/jobs/{job}", user="dev")
check("job done with download link", r.json()["status"] == "done" and r.json()["download"].endswith("/download"))
check("carla polling dev's job -> 404", signed("GET", f"/api/v2/jobs/{job}")[0].status == 404)
r, _ = signed("GET", f"/api/v2/jobs/{job}/download")
check("VULN-07 carla downloads dev's statement", r.status == 200 and "CUST-02" in r.text)
check("export of other's account -> 403", signed("POST", "/api/v2/statements/exports", body={"account": "ACC-2001", "format": "csv"})[0].status == 403)
done()
