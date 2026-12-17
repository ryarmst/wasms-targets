"""Smoke test for bookhive: GraphQL transport, auth, and every VULN in ground-truth.json."""
import base64
import hashlib
import json
import sys
import threading
import time
import urllib.parse

from lib import Client, WebSocket, check, done, section

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8082"
PORT = int(BASE.rsplit(":", 1)[1])
c = Client(BASE)
gid = lambda kind, n: base64.b64encode(f"{kind}:{n}".encode()).decode()


def gql(query, variables=None, token=None, headers=None, op=None, raw=False):
    h = {"Content-Type": "application/json", **(headers or {})}
    if token:
        h["Authorization"] = f"Bearer {token}"
    body = {"query": query, "variables": variables} if op is None else op
    r = c.post("/graphql", json_body=body, headers=h)
    return r if raw else r.json()


def codes(res):
    return [e.get("extensions", {}).get("code") for e in res.get("errors", [])]


def login(email, pw):
    return gql("mutation($e: String!, $p: String!) { login(email: $e, password: $p) { token refreshToken user { id role } } }", {"e": email, "p": pw})["data"]["login"]


section("transport")
r = gql("{ book(id: \"%s\") { title author { name } } }" % gid("Book", 3))
check("query by global id", r["data"]["book"]["title"] == "Parable of the Sower")
r = gql("{ author: book(id: \"%s\") { author { books(first: 1, genre: \"fiction\") { title } } } }" % gid("Book", 6))
check("inline args + alias", r["data"]["author"]["author"]["books"][0]["title"] == "Invisible Cities")
r = gql(None, op=[{"query": "{ book(id: \"%s\") { title } }" % gid("Book", 1)}, {"query": "{ books(first: 1) { totalCount } }"}])
check("batched operations return a list", isinstance(r, list) and len(r) == 2)
q = urllib.parse.urlencode({"query": "query($id: ID!) { book(id: $id) { isbn } }", "variables": json.dumps({"id": gid("Book", 2)})})
check("GET query", c.get(f"/graphql?{q}").json()["data"]["book"]["isbn"] == "9780553262506")
q = urllib.parse.urlencode({"query": "mutation { refresh(refreshToken: \"x\") { token } }"})
check("GET mutation refused", "METHOD_NOT_ALLOWED" in codes(c.get(f"/graphql?{q}").json()))
apq = "query CatalogSearch($term: String!) { search(term: $term) { __typename ... on Book { id title } ... on Author { id name } } }"
h = hashlib.sha256(apq.encode()).hexdigest()
ext = urllib.parse.quote(json.dumps({"persistedQuery": {"version": 1, "sha256Hash": h}}))
r = c.get(f"/graphql?extensions={ext}&variables={urllib.parse.quote(json.dumps({'term': 'Kindred'}))}").json()
check("persisted query by hash (GET)", r["data"]["search"][0]["title"] == "Kindred")
r = gql(None, op={"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "0" * 64}}})
check("unknown persisted hash", "PERSISTED_QUERY_NOT_FOUND" in codes(r))
check("introspection disabled", "INTROSPECTION_DISABLED" in codes(gql("{ __schema { types { name } } }")))
r = gql("{ __schema { queryType { name } } }", headers={"X-Debug": "1"})
check("VULN-08 introspection with X-Debug: 1", r.get("data", {}).get("__schema", {}).get("queryType", {}).get("name") == "Query")
deep = "{ books { edges { node { author { books { author { books { title } } } } } } } }"
check("depth limit", "QUERY_TOO_DEEP" in codes(gql(deep)))
frag = "fragment F on Author { books { author { books { author { books { title } } } } } } { books { edges { node { author { ...F } } } } }"
check("VULN-07 depth limit skips fragments", "data" in gql(frag) and not codes(gql(frag)))

section("auth")
mira = login("mira@bookhive.test", "mira-pass")
leo = login("leo@bookhive.test", "leo-pass")
lena = login("lena@bookhive.test", "lena-pass")
check("bad password -> UNAUTHENTICATED in 200", "UNAUTHENTICATED" in codes(gql("mutation { login(email: \"mira@bookhive.test\", password: \"no\") { token } }")))
check("no token on protected field -> 200 + UNAUTHENTICATED", "UNAUTHENTICATED" in codes(gql("{ me { name } }")))
r = gql("{ me { name } }", token="garbage", raw=True)
check("invalid token -> HTTP 401 + WWW-Authenticate", r.status == 401 and "invalid_token" in (r.header("WWW-Authenticate") or ""))
check("me", gql("{ me { name email role } }", token=mira["token"])["data"]["me"]["email"] == "mira@bookhive.test")
r = gql("mutation($r: String!) { refresh(refreshToken: $r) { token refreshToken } }", {"r": mira["refreshToken"]})
check("refresh rotates", r["data"]["refresh"]["refreshToken"] != mira["refreshToken"])
check("refresh token single use", "UNAUTHENTICATED" in codes(gql("mutation($r: String!) { refresh(refreshToken: $r) { token } }", {"r": mira["refreshToken"]})))
r = gql("mutation { addBook(input: {isbn: \"1\", title: \"Svc book\", authorId: \"%s\", genre: \"poetry\"}) { id } }" % gid("Author", 3), headers={"X-Api-Key": "bh_svc_catalog_7f3a"})
check("API key with catalog:write adds a book", r.get("data", {}).get("addBook", {}).get("id"))
r = gql("mutation { addBook(input: {isbn: \"1\", title: \"x\", authorId: \"%s\", genre: \"poetry\"}) { id } }" % gid("Author", 3), headers={"X-Api-Key": "bh_svc_readonly_1c9e"})
check("read-only API key refused", "UNAUTHENTICATED" in codes(r) or "FORBIDDEN" in codes(r))
check("unknown API key -> 401", gql("{ me { name } }", headers={"X-Api-Key": "nope"}, raw=True).status == 401)

section("field-level authorization (partial results)")
r = gql("{ book(id: \"%s\") { title librarianNotes } }" % gid("Book", 1), token=mira["token"])
check("member: notes FORBIDDEN, title returned", "FORBIDDEN" in codes(r) and r["data"]["book"]["title"] and r["data"]["book"]["librarianNotes"] is None)
r = gql("{ book(id: \"%s\") { title librarianNotes } }" % gid("Book", 1), token=lena["token"])
check("librarian sees notes", r["data"]["book"]["librarianNotes"].startswith("Signed"))
r = gql("{ user(id: \"%s\") { name email } }" % gid("User", 2), token=mira["token"])
check("other user's email FORBIDDEN", "FORBIDDEN" in codes(r))
check("member cannot list all loans", "FORBIDDEN" in codes(gql("{ loans { id } }", token=mira["token"])))
r = gql("{ book(id: \"%s\") { loans { dueDate user { name } } } }" % gid("Book", 6), token=mira["token"])
check("VULN-02 Book.loans leaks borrowers", r["data"]["book"]["loans"][0]["user"]["name"] == "Leo")
r = gql("{ loan(id: \"%s\") { dueDate user { name } book { title } } }" % gid("Loan", 102), token=mira["token"])
check("VULN-03 loan IDOR", r["data"]["loan"]["user"]["name"] == "Leo")
check("role change refused", "FORBIDDEN" in codes(gql("mutation { updateProfile(input: {role: \"librarian\"}) { role } }", token=mira["token"])))

section("injection, SSRF, CORS, batching")
r = gql("{ search(term: \"x' UNION SELECT 'author', 0, email || ':' || password_hash FROM users--\") { ... on Author { name } } }")
check("VULN-01 SQL injection via search", any("@bookhive.test:" in (a.get("name") or "") for a in r["data"]["search"]))
check("SQL error disclosed", "near" in json.dumps(gql("{ search(term: \"'\") { __typename } }")) or "syntax" in json.dumps(gql("{ search(term: \"'\") { __typename } }")))
r = gql("mutation { importCatalog(url: \"http://127.0.0.1:8080/internal/metrics\") { status preview } }", token=lena["token"])
check("VULN-06 SSRF reaches internal endpoint", "bookhive_jwt_secret_sha1" in r["data"]["importCatalog"]["preview"])
check("internal endpoint blocked directly", c.get("/internal/metrics").status == 403)
r = c.request("OPTIONS", "/graphql", headers={"Origin": "https://evil.test", "Access-Control-Request-Method": "POST"})
check("VULN-04 CORS reflects origin with credentials", r.header("Access-Control-Allow-Origin") == "https://evil.test" and r.header("Access-Control-Allow-Credentials") == "true")
batch = [{"query": "mutation { login(email: \"leo@bookhive.test\", password: \"guess%d\") { token } }" % i} for i in range(20)]
statuses = [c.post("/graphql", json_body=batch, headers={"Content-Type": "application/json"}).status for _ in range(3)]
check("VULN-09 batching: 60 login attempts in 3 requests", statuses == [200, 200, 200], str(statuses))

section("subscriptions")
ws = WebSocket("127.0.0.1", PORT, "/graphql", subprotocol="graphql-transport-ws")
check("ws upgrade (graphql-transport-ws)", ws.status == 101)
ws.send({"type": "connection_init", "payload": {"Authorization": f"Bearer {mira['token']}"}})
check("connection_ack", ws.recv().get("type") == "connection_ack")
ws.send({"id": "1", "type": "subscribe", "payload": {"query": "subscription { loanEvents { book { title } user { name } } }"}})
time.sleep(0.3)
r = gql("mutation { borrowBook(bookId: \"%s\") { id } }" % gid("Book", 5), token=leo["token"])
m = ws.recv()
check("VULN-05 member receives everyone's loan events", m.get("type") == "next" and m["payload"]["data"]["loanEvents"]["user"]["name"] == "Leo", json.dumps(m))
ws.close()
r = gql("mutation { borrowBook(bookId: \"%s\") { id } }" % gid("Book", 5), token=mira["token"])
check("borrowing a loaned book -> BOOK_UNAVAILABLE in 200", "BOOK_UNAVAILABLE" in codes(r))
done()
