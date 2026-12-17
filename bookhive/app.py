"""BookHive: a deliberately flawed library GraphQL API used as a WASMS test target.

Every intentional flaw is tagged VULN-xx and listed in ground-truth.json.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import sqlite3
import time
import urllib.request
from typing import Annotated, Optional, Union

import jwt
import strawberry
from graphql import GraphQLError, parse
from graphql.language import FieldNode, FragmentDefinitionNode, FragmentSpreadNode, InlineFragmentNode, OperationDefinitionNode
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect
from strawberry.types import Info

JWT_SECRET = "bookhive-dev-secret"
ACCESS_TTL = 900
API_KEYS = {"bh_svc_catalog_7f3a": {"name": "catalog-sync", "scopes": ["catalog:write"]}, "bh_svc_readonly_1c9e": {"name": "reporting", "scopes": []}}

# ---------- data ----------
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript(
    """
    CREATE TABLE authors (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE books (id INTEGER PRIMARY KEY, isbn TEXT, title TEXT, author_id INTEGER, genre TEXT, notes TEXT);
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, name TEXT, role TEXT, password_hash TEXT);
    INSERT INTO authors VALUES (1,'Ursula K. Le Guin'),(2,'Octavia E. Butler'),(3,'Mary Oliver'),(4,'Italo Calvino');
    INSERT INTO books VALUES
      (1,'9780441478125','The Left Hand of Darkness',1,'sci-fi','Signed first edition in the vault.'),
      (2,'9780553262506','The Dispossessed',1,'sci-fi','Spine damaged; repair queued.'),
      (3,'9780446675505','Parable of the Sower',2,'sci-fi',NULL),
      (4,'9780807068779','Kindred',2,'fiction','Book club set of 6.'),
      (5,'9780807068854','Devotions',3,'poetry',NULL),
      (6,'9780156439619','Invisible Cities',4,'fiction','Donated by J. Ruiz.'),
      (7,'9780156453806','If on a winter''s night a traveler',4,'fiction',NULL),
      (8,'9780061161987','A Thousand Mornings',3,'poetry',NULL);
    """
)


def pw(p: str) -> str:
    return hashlib.sha256(f"bh:{p}".encode()).hexdigest()


for row in [(1, "mira@bookhive.test", "Mira", "member", pw("mira-pass")), (2, "leo@bookhive.test", "Leo", "member", pw("leo-pass")), (3, "lena@bookhive.test", "Lena", "librarian", pw("lena-pass"))]:
    db.execute("INSERT INTO users VALUES (?,?,?,?,?)", row)

LOANS: dict[int, dict] = {
    101: {"id": 101, "book_id": 3, "user_id": 1, "due": "2026-12-24", "returned": False},
    102: {"id": 102, "book_id": 6, "user_id": 2, "due": "2026-12-30", "returned": False},
    103: {"id": 103, "book_id": 1, "user_id": 2, "due": "2026-11-01", "returned": True},
}
REFRESH: dict[str, int] = {}
PERSISTED: dict[str, str] = {}
loan_events: list[asyncio.Queue] = []


def gid(kind: str, n: int) -> str:
    return base64.b64encode(f"{kind}:{n}".encode()).decode()


def ungid(value: str, kind: str) -> int:
    try:
        k, _, n = base64.b64decode(value).decode().partition(":")
        if k != kind:
            raise ValueError
        return int(n)
    except Exception:
        raise GraphQLError(f"Invalid {kind} id", extensions={"code": "BAD_USER_INPUT"})


def err(message: str, code: str) -> GraphQLError:
    return GraphQLError(message, extensions={"code": code})


def user_row(uid: int):
    return db.execute("SELECT id, email, name, role FROM users WHERE id=?", (uid,)).fetchone()


# ---------- auth helpers ----------
def require_user(info: Info) -> dict:
    u = info.context.get("user")
    if not u:
        raise err("Sign in to do this", "UNAUTHENTICATED")
    return u


def require_librarian(info: Info) -> dict:
    u = require_user(info)
    if u["role"] != "librarian":
        raise err("Librarians only", "FORBIDDEN")
    return u


# ---------- schema ----------
@strawberry.type
class Author:
    raw_id: strawberry.Private[int]
    name: str

    @strawberry.field
    def id(self) -> strawberry.ID:
        return strawberry.ID(gid("Author", self.raw_id))

    @strawberry.field
    def books(self, first: int = 10, genre: Optional[str] = None) -> list[Book]:
        q, args = "SELECT * FROM books WHERE author_id=?", [self.raw_id]
        if genre:
            q += " AND genre=?"
            args.append(genre)
        return [Book.of(r) for r in db.execute(q + " ORDER BY id LIMIT ?", (*args, max(0, min(first, 50)))).fetchall()]


@strawberry.type
class User:
    raw_id: strawberry.Private[int]
    name: str
    role: str
    raw_email: strawberry.Private[str]

    @staticmethod
    def of(row) -> "User":
        return User(raw_id=row[0], raw_email=row[1], name=row[2], role=row[3])

    @strawberry.field
    def id(self) -> strawberry.ID:
        return strawberry.ID(gid("User", self.raw_id))

    @strawberry.field
    def email(self, info: Info) -> Optional[str]:
        u = info.context.get("user")
        if not u or (u["id"] != self.raw_id and u["role"] != "librarian"):
            raise err("Not allowed to see this email", "FORBIDDEN")
        return self.raw_email

    @strawberry.field
    def loans(self, info: Info) -> list[Loan]:
        u = require_user(info)
        if u["id"] != self.raw_id and u["role"] != "librarian":
            raise err("Not your loans", "FORBIDDEN")
        return [Loan.of(l) for l in LOANS.values() if l["user_id"] == self.raw_id]


@strawberry.type
class Loan:
    raw_id: strawberry.Private[int]
    raw_book: strawberry.Private[int]
    raw_user: strawberry.Private[int]
    due_date: str
    returned: bool

    @staticmethod
    def of(l: dict) -> "Loan":
        return Loan(raw_id=l["id"], raw_book=l["book_id"], raw_user=l["user_id"], due_date=l["due"], returned=l["returned"])

    @strawberry.field
    def id(self) -> strawberry.ID:
        return strawberry.ID(gid("Loan", self.raw_id))

    @strawberry.field
    def book(self) -> Book:
        return Book.of(db.execute("SELECT * FROM books WHERE id=?", (self.raw_book,)).fetchone())

    @strawberry.field
    def user(self) -> User:
        return User.of(user_row(self.raw_user))


@strawberry.type
class Book:
    raw_id: strawberry.Private[int]
    isbn: str
    title: str
    genre: str
    raw_author: strawberry.Private[int]
    raw_notes: strawberry.Private[Optional[str]]

    @staticmethod
    def of(r) -> "Book":
        return Book(raw_id=r[0], isbn=r[1], title=r[2], raw_author=r[3], genre=r[4], raw_notes=r[5])

    @strawberry.field
    def id(self) -> strawberry.ID:
        return strawberry.ID(gid("Book", self.raw_id))

    @strawberry.field
    def author(self) -> Author:
        r = db.execute("SELECT id, name FROM authors WHERE id=?", (self.raw_author,)).fetchone()
        return Author(raw_id=r[0], name=r[1])

    @strawberry.field
    def available(self) -> bool:
        return not any(l["book_id"] == self.raw_id and not l["returned"] for l in LOANS.values())

    @strawberry.field
    def librarian_notes(self, info: Info) -> Optional[str]:
        require_librarian(info)
        return self.raw_notes

    @strawberry.field
    def loans(self) -> list[Loan]:
        # VULN-02: no permission check here, so Book.loans.user.email... is still guarded,
        # but borrower identity and due dates leak to anyone (Query.loans is librarian-only).
        return [Loan.of(l) for l in LOANS.values() if l["book_id"] == self.raw_id]


@strawberry.type
class PageInfo:
    has_next_page: bool
    end_cursor: Optional[str]


@strawberry.type
class BookEdge:
    cursor: str
    node: Book


@strawberry.type
class BookConnection:
    edges: list[BookEdge]
    page_info: PageInfo
    total_count: int


@strawberry.input
class BookFilter:
    genre: Optional[str] = None
    author_id: Optional[strawberry.ID] = None
    available_only: bool = False


@strawberry.input
class BookInput:
    isbn: str
    title: str
    author_id: strawberry.ID
    genre: str


@strawberry.input
class ProfileInput:
    name: Optional[str] = None
    role: Optional[str] = None


@strawberry.type
class AuthPayload:
    token: str
    refresh_token: str
    expires_in: int
    user: User


@strawberry.type
class ImportResult:
    url: str
    status: int
    bytes: int
    preview: str


SearchResult = Annotated[Union[Book, Author], strawberry.union("SearchResult")]


def issue_tokens(uid: int) -> AuthPayload:
    now = int(time.time())
    token = jwt.encode({"sub": str(uid), "iat": now, "exp": now + ACCESS_TTL, "iss": "bookhive"}, JWT_SECRET, algorithm="HS256")
    rt = secrets.token_urlsafe(24)
    REFRESH[rt] = uid
    return AuthPayload(token=token, refresh_token=rt, expires_in=ACCESS_TTL, user=User.of(user_row(uid)))


@strawberry.type
class Query:
    @strawberry.field
    def me(self, info: Info) -> User:
        return User.of(user_row(require_user(info)["id"]))

    @strawberry.field
    def book(self, id: strawberry.ID) -> Optional[Book]:
        r = db.execute("SELECT * FROM books WHERE id=?", (ungid(id, "Book"),)).fetchone()
        return Book.of(r) if r else None

    @strawberry.field
    def books(self, first: int = 5, after: Optional[str] = None, filter: Optional[BookFilter] = None) -> BookConnection:
        rows = db.execute("SELECT * FROM books ORDER BY id").fetchall()
        items = [Book.of(r) for r in rows]
        if filter:
            if filter.genre:
                items = [b for b in items if b.genre == filter.genre]
            if filter.author_id:
                items = [b for b in items if b.raw_author == ungid(filter.author_id, "Author")]
            if filter.available_only:
                items = [b for b in items if b.available()]
        start = 0
        if after:
            start = int(base64.b64decode(after).decode().split(":")[1]) + 1
        page = items[start : start + max(0, min(first, 20))]
        edges = [BookEdge(cursor=base64.b64encode(f"cursor:{start + i}".encode()).decode(), node=b) for i, b in enumerate(page)]
        return BookConnection(edges=edges, page_info=PageInfo(has_next_page=start + len(page) < len(items), end_cursor=edges[-1].cursor if edges else None), total_count=len(items))

    @strawberry.field
    def search(self, term: str) -> list[SearchResult]:
        # VULN-01: SQL injection; term is interpolated into the statement.
        sql = f"SELECT 'book', id, title FROM books WHERE title LIKE '%{term}%' UNION SELECT 'author', id, name FROM authors WHERE name LIKE '%{term}%'"
        try:
            rows = db.execute(sql).fetchall()
        except sqlite3.Error as e:
            raise err(f"search failed: {e}", "INTERNAL_SERVER_ERROR")
        out: list = []
        for kind, n, label in rows:
            if kind == "book":
                r = db.execute("SELECT * FROM books WHERE id=?", (n,)).fetchone()
                if r:
                    out.append(Book.of(r))
            else:
                out.append(Author(raw_id=int(n) if str(n).isdigit() else 0, name=str(label)))
        return out

    @strawberry.field
    def user(self, info: Info, id: strawberry.ID) -> Optional[User]:
        require_user(info)
        r = user_row(ungid(id, "User"))
        return User.of(r) if r else None

    @strawberry.field
    def loans(self, info: Info, user_id: Optional[strawberry.ID] = None) -> list[Loan]:
        u = require_user(info)
        if user_id is None:
            require_librarian(info)
            return [Loan.of(l) for l in LOANS.values()]
        uid = ungid(user_id, "User")
        if uid != u["id"] and u["role"] != "librarian":
            raise err("Not your loans", "FORBIDDEN")
        return [Loan.of(l) for l in LOANS.values() if l["user_id"] == uid]

    @strawberry.field
    def loan(self, info: Info, id: strawberry.ID) -> Optional[Loan]:
        require_user(info)
        l = LOANS.get(ungid(id, "Loan"))
        # VULN-03: no ownership check on a single loan (IDOR).
        return Loan.of(l) if l else None


@strawberry.type
class Mutation:
    @strawberry.mutation
    def login(self, email: str, password: str) -> AuthPayload:
        r = db.execute("SELECT id FROM users WHERE email=? AND password_hash=?", (email.lower(), pw(password))).fetchone()
        if not r:
            raise err("Invalid email or password", "UNAUTHENTICATED")
        return issue_tokens(r[0])

    @strawberry.mutation
    def refresh(self, refresh_token: str) -> AuthPayload:
        uid = REFRESH.pop(refresh_token, None)  # rotated on use
        if uid is None:
            raise err("Refresh token invalid or already used", "UNAUTHENTICATED")
        return issue_tokens(uid)

    @strawberry.mutation
    async def borrow_book(self, info: Info, book_id: strawberry.ID) -> Loan:
        u = require_user(info)
        bid = ungid(book_id, "Book")
        if not db.execute("SELECT 1 FROM books WHERE id=?", (bid,)).fetchone():
            raise err("No such book", "NOT_FOUND")
        if any(l["book_id"] == bid and not l["returned"] for l in LOANS.values()):
            raise err("Book is on loan", "BOOK_UNAVAILABLE")
        n = max(LOANS) + 1
        LOANS[n] = {"id": n, "book_id": bid, "user_id": u["id"], "due": "2027-01-14", "returned": False}
        await publish(LOANS[n])
        return Loan.of(LOANS[n])

    @strawberry.mutation
    async def return_book(self, info: Info, loan_id: strawberry.ID) -> Loan:
        u = require_user(info)
        l = LOANS.get(ungid(loan_id, "Loan"))
        if not l:
            raise err("No such loan", "NOT_FOUND")
        if l["user_id"] != u["id"] and u["role"] != "librarian":
            raise err("Not your loan", "FORBIDDEN")
        l["returned"] = True
        await publish(l)
        return Loan.of(l)

    @strawberry.mutation
    def add_book(self, info: Info, input: BookInput) -> Book:
        svc = info.context.get("service")
        if not (svc and "catalog:write" in svc["scopes"]):
            require_librarian(info)
        cur = db.execute("INSERT INTO books (isbn,title,author_id,genre) VALUES (?,?,?,?)", (input.isbn, input.title, ungid(input.author_id, "Author"), input.genre))
        return Book.of(db.execute("SELECT * FROM books WHERE id=?", (cur.lastrowid,)).fetchone())

    @strawberry.mutation
    def update_profile(self, info: Info, input: ProfileInput) -> User:
        u = require_user(info)
        if input.role is not None and u["role"] != "librarian":
            raise err("Only librarians can change roles", "FORBIDDEN")
        if input.name is not None:
            db.execute("UPDATE users SET name=? WHERE id=?", (input.name, u["id"]))
        if input.role is not None:
            db.execute("UPDATE users SET role=? WHERE id=?", (input.role, u["id"]))
        return User.of(user_row(u["id"]))

    @strawberry.mutation
    async def import_catalog(self, info: Info, url: str) -> ImportResult:
        require_librarian(info)
        if not url.startswith(("http://", "https://")):
            raise err("Only http(s) URLs", "BAD_USER_INPUT")

        def fetch():
            with urllib.request.urlopen(url, timeout=3) as r:
                return r.status, r.read(4096)

        # VULN-06: server-side fetch of any host, including 127.0.0.1 (SSRF).
        try:
            status, body = await asyncio.to_thread(fetch)
        except Exception as e:
            raise err(f"fetch failed: {e}", "UPSTREAM_ERROR")
        return ImportResult(url=url, status=status, bytes=len(body), preview=body[:200].decode("utf-8", "replace"))


@strawberry.type
class Subscription:
    @strawberry.subscription
    async def loan_events(self, info: Info) -> Loan:
        # VULN-05: only checks that a user is signed in, not that they are a librarian.
        require_user(info)
        q: asyncio.Queue = asyncio.Queue()
        loan_events.append(q)
        try:
            while True:
                yield Loan.of(await q.get())
        finally:
            loan_events.remove(q)


async def publish(loan: dict) -> None:
    for q in list(loan_events):
        q.put_nowait(loan)


schema = strawberry.Schema(query=Query, mutation=Mutation, subscription=Subscription)


# ---------- transport ----------
class AuthFailure(Exception):
    pass


def context_from(authorization: Optional[str], api_key: Optional[str], request=None) -> dict:
    ctx: dict = {"user": None, "service": None, "request": request}
    if api_key:
        svc = API_KEYS.get(api_key)
        if not svc:
            raise AuthFailure("Unknown API key")
        ctx["service"] = svc
    if authorization:
        if not authorization.startswith("Bearer "):
            raise AuthFailure("Expected a Bearer token")
        try:
            claims = jwt.decode(authorization[7:], JWT_SECRET, algorithms=["HS256"], issuer="bookhive")
        except jwt.ExpiredSignatureError:
            raise AuthFailure("Token expired")
        except jwt.PyJWTError:
            raise AuthFailure("Invalid token")
        r = user_row(int(claims["sub"]))
        if not r:
            raise AuthFailure("Unknown user")
        ctx["user"] = {"id": r[0], "email": r[1], "name": r[2], "role": r[3]}
    return ctx


MAX_DEPTH = 6


def depth(selection_set, d=0) -> int:
    # VULN-07: fragment spreads are not followed, so depth hidden in fragments is not counted.
    if not selection_set:
        return d
    best = d
    for s in selection_set.selections:
        if isinstance(s, FieldNode):
            best = max(best, depth(s.selection_set, d + 1))
        elif isinstance(s, InlineFragmentNode):
            best = max(best, depth(s.selection_set, d))
        elif isinstance(s, FragmentSpreadNode):
            pass
    return best


def precheck(query: str, debug: bool) -> Optional[dict]:
    try:
        doc = parse(query)
    except GraphQLError as e:
        return {"message": e.message, "extensions": {"code": "GRAPHQL_PARSE_FAILED"}}
    for d in doc.definitions:
        if isinstance(d, (OperationDefinitionNode, FragmentDefinitionNode)):
            if isinstance(d, OperationDefinitionNode) and depth(d.selection_set) > MAX_DEPTH:
                return {"message": f"Query depth exceeds {MAX_DEPTH}", "extensions": {"code": "QUERY_TOO_DEEP"}}
    if not debug and any(name in query for name in ("__schema", "__type(")):
        # VULN-08 (inverse): introspection is "disabled" but re-enabled by an X-Debug: 1 header.
        return {"message": "Introspection is disabled", "extensions": {"code": "INTROSPECTION_DISABLED"}}
    return None


def is_mutation(query: str, operation_name: Optional[str]) -> bool:
    try:
        doc = parse(query)
    except GraphQLError:
        return False
    ops = [d for d in doc.definitions if isinstance(d, OperationDefinitionNode)]
    op = next((o for o in ops if o.name and o.name.value == operation_name), ops[0] if ops else None)
    return bool(op and op.operation.value == "mutation")


PERSISTED[hashlib.sha256(b"query CatalogSearch($term: String!) { search(term: $term) { __typename ... on Book { id title } ... on Author { id name } } }").hexdigest()] = (
    "query CatalogSearch($term: String!) { search(term: $term) { __typename ... on Book { id title } ... on Author { id name } } }"
)

login_hits: dict[str, list[float]] = {}


async def run_one(op: dict, ctx: dict, debug: bool, method: str) -> dict:
    query = op.get("query")
    ext = op.get("extensions") or {}
    pq = ext.get("persistedQuery") if isinstance(ext, dict) else None
    if pq:
        h = pq.get("sha256Hash", "")
        if query:
            if hashlib.sha256(query.encode()).hexdigest() != h:
                return {"errors": [{"message": "provided sha does not match query", "extensions": {"code": "PERSISTED_QUERY_HASH_MISMATCH"}}]}
            PERSISTED[h] = query
        elif h in PERSISTED:
            query = PERSISTED[h]
        else:
            return {"errors": [{"message": "PersistedQueryNotFound", "extensions": {"code": "PERSISTED_QUERY_NOT_FOUND"}}]}
    if not query:
        return {"errors": [{"message": "Must provide query string", "extensions": {"code": "BAD_REQUEST"}}]}
    if method == "GET" and is_mutation(query, op.get("operationName")):
        return {"errors": [{"message": "Mutations must use POST", "extensions": {"code": "METHOD_NOT_ALLOWED"}}]}
    pre = precheck(query, debug)
    if pre:
        return {"errors": [pre]}
    result = await schema.execute(query, variable_values=op.get("variables"), context_value=ctx, operation_name=op.get("operationName"))
    out: dict = {}
    if result.errors:
        out["errors"] = [e.formatted for e in result.errors]
    out["data"] = result.data
    return out


def cors(request: Request, response: Response) -> Response:
    origin = request.headers.get("origin")
    if origin:
        # VULN-04: reflects any Origin and allows credentials.
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Vary"] = "Origin"
    return response


async def graphql_http(request: Request) -> Response:
    if request.method == "OPTIONS":
        r = Response(status_code=204, headers={"Access-Control-Allow-Methods": "GET, POST", "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Api-Key, X-Debug"})
        return cors(request, r)
    try:
        ctx = context_from(request.headers.get("authorization"), request.headers.get("x-api-key"), request)
    except AuthFailure as e:
        r = JSONResponse({"errors": [{"message": str(e), "extensions": {"code": "UNAUTHENTICATED"}}]}, status_code=401, headers={"WWW-Authenticate": 'Bearer realm="bookhive", error="invalid_token"'})
        return cors(request, r)
    debug = request.headers.get("x-debug") == "1"
    if request.method == "GET":
        p = request.query_params
        try:
            body = {"query": p.get("query"), "operationName": p.get("operationName"), "variables": json.loads(p["variables"]) if p.get("variables") else None, "extensions": json.loads(p["extensions"]) if p.get("extensions") else None}
        except json.JSONDecodeError:
            return cors(request, JSONResponse({"errors": [{"message": "variables/extensions must be JSON"}]}, status_code=400))
    else:
        if "application/json" not in request.headers.get("content-type", ""):
            return cors(request, JSONResponse({"errors": [{"message": "Content-Type must be application/json"}]}, status_code=415))
        try:
            body = await request.json()
        except json.JSONDecodeError:
            return cors(request, JSONResponse({"errors": [{"message": "Body is not JSON"}]}, status_code=400))
    batch = isinstance(body, list)
    ops = body if batch else [body]
    if len(ops) > 25:
        return cors(request, JSONResponse({"errors": [{"message": "Batch too large", "extensions": {"code": "BATCH_LIMIT"}}]}, status_code=400))
    # Login throttling counts HTTP requests, not operations.
    # VULN-09: a batch of many login mutations counts once, so batching bypasses the limit.
    if any("login" in (o.get("query") or "") for o in ops if isinstance(o, dict)):
        ip = request.client.host if request.client else "?"
        now = time.time()
        hits = [t for t in login_hits.get(ip, []) if now - t < 60]
        if len(hits) >= 10:
            return cors(request, JSONResponse({"errors": [{"message": "Too many login attempts", "extensions": {"code": "RATE_LIMITED"}}]}, status_code=429, headers={"Retry-After": "60"}))
        login_hits[ip] = hits + [now]
    results = [await run_one(o if isinstance(o, dict) else {}, ctx, debug, request.method) for o in ops]
    return cors(request, JSONResponse(results if batch else results[0]))


async def graphql_ws(ws: WebSocket) -> None:
    if "graphql-transport-ws" not in ws.headers.get("sec-websocket-protocol", ""):
        await ws.close(code=4406)
        return
    await ws.accept(subprotocol="graphql-transport-ws")
    ctx = None
    tasks: dict[str, asyncio.Task] = {}
    try:
        while True:
            msg = await ws.receive_json()
            t = msg.get("type")
            if t == "connection_init":
                payload = msg.get("payload") or {}
                try:
                    ctx = context_from(payload.get("Authorization") or payload.get("authorization"), payload.get("X-Api-Key"))
                except AuthFailure:
                    await ws.close(code=4401)
                    return
                await ws.send_json({"type": "connection_ack"})
            elif t == "ping":
                await ws.send_json({"type": "pong"})
            elif t == "subscribe":
                if ctx is None:
                    await ws.close(code=4401)
                    return
                sid = msg["id"]
                payload = msg.get("payload") or {}

                async def pump(sid=sid, payload=payload):
                    gen = await schema.subscribe(payload.get("query", ""), variable_values=payload.get("variables"), context_value=ctx, operation_name=payload.get("operationName"))
                    if hasattr(gen, "errors") and not hasattr(gen, "__aiter__"):
                        await ws.send_json({"id": sid, "type": "error", "payload": [e.formatted for e in gen.errors or []]})
                        return
                    async for r in gen:
                        if r.errors:
                            await ws.send_json({"id": sid, "type": "error", "payload": [e.formatted for e in r.errors]})
                            return
                        await ws.send_json({"id": sid, "type": "next", "payload": {"data": r.data}})
                    await ws.send_json({"id": sid, "type": "complete"})

                tasks[sid] = asyncio.create_task(pump())
            elif t == "complete":
                task = tasks.pop(msg.get("id"), None)
                if task:
                    task.cancel()
    except WebSocketDisconnect:
        pass
    finally:
        for task in tasks.values():
            task.cancel()


async def internal_metrics(request: Request) -> Response:
    # Internal only: reachable from the container itself (see VULN-06).
    if request.client and request.client.host not in ("127.0.0.1", "::1"):
        return PlainTextResponse("forbidden", status_code=403)
    return PlainTextResponse(f"bookhive_loans_total {len(LOANS)}\nbookhive_jwt_secret_sha1 {hashlib.sha1(JWT_SECRET.encode()).hexdigest()}\n")


async def health(_request: Request) -> Response:
    return JSONResponse({"status": "ok"})


async def playground(_request: Request) -> Response:
    return Response(
        "<!doctype html><title>BookHive</title><h1>BookHive GraphQL</h1><p>POST /graphql. Persisted query CatalogSearch is registered.</p>"
        "<script>fetch('/graphql',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:'{ books(first: 3) { edges { node { title author { name } } } } }'})}).then(r=>r.json()).then(j=>document.body.insertAdjacentHTML('beforeend','<pre>'+JSON.stringify(j,null,2)+'</pre>'))</script>",
        media_type="text/html",
    )


app = Starlette(
    routes=[
        Route("/graphql", graphql_http, methods=["GET", "POST", "OPTIONS"]),
        WebSocketRoute("/graphql", graphql_ws),
        Route("/internal/metrics", internal_metrics),
        Route("/healthz", health),
        Route("/", playground),
    ]
)
