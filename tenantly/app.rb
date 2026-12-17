# Tenantly: a deliberately flawed multi-tenant project tracker with its own OAuth 2.0 / OpenID Connect
# authorization server, used as a WASMS test target. Every intentional flaw is tagged VULN-xx and
# listed in ground-truth.json.
require "sinatra"
require "json"
require "openssl"
require "base64"
require "securerandom"
require "digest"
require "uri"
require "cgi"

set :bind, "0.0.0.0"
set :port, (ENV["PORT"] || 8080).to_i
set :server, "webrick"
set :protection, false
set :host_authorization, { permitted_hosts: [] }
set :show_exceptions, false
set :raise_errors, false

ISSUER = ENV.fetch("ISSUER", "http://127.0.0.1:8085")
JSONAPI = "application/vnd.api+json"
LOCK = Mutex.new

def pw_hash(pw) = Digest::SHA256.hexdigest("tn:#{pw}")

USERS = {
  "u_olivia" => { "email" => "olivia@acme.test", "name" => "Olivia Chen", "pw" => pw_hash("olivia-pass") },
  "u_marco" => { "email" => "marco@acme.test", "name" => "Marco Rossi", "pw" => pw_hash("marco-pass") },
  "u_greta" => { "email" => "greta@globex.test", "name" => "Greta Holm", "pw" => pw_hash("greta-pass") },
  "u_sam" => { "email" => "sam@both.test", "name" => "Sam Okoro", "pw" => pw_hash("sam-pass") },
}
MEMBERSHIPS = {
  ["u_olivia", "acme"] => "owner", ["u_marco", "acme"] => "member", ["u_sam", "acme"] => "admin",
  ["u_greta", "globex"] => "owner", ["u_sam", "globex"] => "member",
}
TENANTS = {
  "acme" => { "name" => "Acme Corp", "plan" => "pro", "features" => [] },
  "globex" => { "name" => "Globex", "plan" => "beta", "features" => ["automations"] },
}
ALL_SCOPES = %w[openid profile email offline_access projects:read projects:write tasks:read tasks:write members:admin]
CLIENTS = {
  "tenantly-web" => { public: true, first_party: true, name: "Tenantly", redirect_uris: ["#{ISSUER}/app/callback"],
                      scopes: ALL_SCOPES, grants: %w[authorization_code refresh_token] },
  "reportly" => { public: false, secret: "reportly-secret-9d2", first_party: false, name: "Reportly (third party)",
                  redirect_uris: ["https://reportly.example"], scopes: %w[openid email offline_access projects:read tasks:read],
                  grants: %w[authorization_code refresh_token] },
  "ci-bot" => { public: false, secret: "cibot-secret-41f", name: "CI bot", redirect_uris: [], scopes: %w[tasks:read tasks:write],
                grants: %w[client_credentials], tenants: { "acme" => "bot" } },
}

PROJECTS = [
  { "id" => "p_a1", "tenant" => "acme", "name" => "Website relaunch", "status" => "active", "budget" => 120_000, "createdAt" => "2026-09-01T10:00:00Z" },
  { "id" => "p_a2", "tenant" => "acme", "name" => "Q1 audit", "status" => "archived", "budget" => 40_000, "createdAt" => "2026-03-15T09:00:00Z" },
  { "id" => "p_a3", "tenant" => "acme", "name" => "Mobile app", "status" => "active", "budget" => 250_000, "createdAt" => "2026-11-20T08:30:00Z" },
  { "id" => "p_g1", "tenant" => "globex", "name" => "Turbine retrofit", "status" => "active", "budget" => 900_000, "createdAt" => "2026-07-07T07:07:00Z" },
]
TASKS = [
  { "id" => "t_a1", "tenant" => "acme", "project" => "p_a1", "title" => "Pick a CMS", "status" => "done", "assignee" => "u_marco", "version" => 1 },
  { "id" => "t_a2", "tenant" => "acme", "project" => "p_a1", "title" => "Migrate blog posts", "status" => "open", "assignee" => "u_marco", "version" => 1 },
  { "id" => "t_a3", "tenant" => "acme", "project" => "p_a3", "title" => "App store listing", "status" => "open", "assignee" => "u_sam", "version" => 1 },
  { "id" => "t_g1", "tenant" => "globex", "project" => "p_g1", "title" => "Order blades", "status" => "open", "assignee" => "u_greta", "version" => 1 },
]
AUTOMATIONS = [{ "id" => "au_1", "tenant" => "globex", "trigger" => "task.done", "action" => "notify" }]

SESS = {}
CODES = {}
REFRESH = {}
REVOKED_JTI = {}
TOKEN_HITS = Hash.new { |h, k| h[k] = [] }

# ---------- JWT (RS256) ----------
KEY = OpenSSL::PKey::RSA.new(2048)
def b64u(s) = Base64.urlsafe_encode64(s, padding: false)
def b64u_dec(s) = Base64.urlsafe_decode64(s + "=" * ((4 - s.size % 4) % 4))
KID = "tn-#{Digest::SHA256.hexdigest(KEY.public_key.to_der)[0, 10]}"

def jwt_sign(payload, typ: "JWT")
  h = b64u({ alg: "RS256", typ: typ, kid: KID }.to_json)
  p = b64u(payload.to_json)
  "#{h}.#{p}.#{b64u(KEY.sign(OpenSSL::Digest.new("SHA256"), "#{h}.#{p}"))}"
end

def jwt_verify(tok)
  h, p, s = tok.split(".", -1)
  raise "format" unless h && p && s
  header = JSON.parse(b64u_dec(h))
  claims = JSON.parse(b64u_dec(p))
  case header["alg"]
  when "RS256"
    raise "signature" unless KEY.verify(OpenSSL::Digest.new("SHA256"), b64u_dec(s), "#{h}.#{p}")
  when /\Anone\z/i
    # VULN-04: unsigned tokens are accepted ("used by the local dev proxy").
  else
    raise "alg"
  end
  claims
end

# ---------- helpers ----------
helpers do
  def esc(s) = Rack::Utils.escape_html(s.to_s)

  def page(title, body)
    content_type :html
    %(<!doctype html><html><head><meta charset="utf-8"><title>#{esc title} · Tenantly</title>
<style>body{font-family:system-ui;margin:2rem auto;max-width:40rem}label{display:block;margin:.5rem 0}.error{color:#b00}</style></head>
<body>#{body}</body></html>)
  end

  def sess
    @sess ||= begin
      sid = request.cookies["tn_sso"]
      if sid && SESS[sid]
        @sid = sid
      else
        @sid = SecureRandom.hex(16)
        SESS[@sid] = { "csrf" => SecureRandom.hex(16), "txns" => {} }
        sso_cookie(@sid)
      end
      SESS[@sid]
    end
  end

  def sso_cookie(sid) = response.set_cookie("tn_sso", value: sid, path: "/", httponly: true, same_site: :lax)

  def current_user = sess["uid"]

  def csrf_ok? = Rack::Utils.secure_compare(params["csrf"].to_s, sess["csrf"])

  def redirect_with(uri, **q)
    q = q.compact
    redirect uri + (uri.include?("?") ? "&" : "?") + URI.encode_www_form(q)
  end

  # ---- token endpoint ----
  def oauth_error(status, code, desc = nil)
    halt status, { error: code, error_description: desc }.compact.to_json
  end

  def issue_tokens(uid, client_id, scopes, nonce: nil, family: nil)
    now = Time.now.to_i
    at = jwt_sign({ iss: ISSUER, sub: uid, aud: "tenantly-api", client_id: client_id, scope: scopes.join(" "),
                    iat: now, exp: now + 600, jti: SecureRandom.hex(8) }, typ: "at+jwt")
    out = { access_token: at, token_type: "Bearer", expires_in: 600, scope: scopes.join(" ") }
    if scopes.include?("openid") && USERS[uid]
      idt = { iss: ISSUER, sub: uid, aud: client_id, iat: now, exp: now + 600, nonce: nonce }.compact
      idt[:email] = USERS[uid]["email"] if scopes.include?("email")
      idt[:name] = USERS[uid]["name"] if scopes.include?("profile")
      out[:id_token] = jwt_sign(idt)
    end
    if scopes.include?("offline_access")
      rt = "rt_#{SecureRandom.hex(20)}"
      REFRESH[rt] = { "uid" => uid, "client_id" => client_id, "scopes" => scopes, "family" => family || SecureRandom.hex(6), "used" => false, "revoked" => false }
      out[:refresh_token] = rt
    end
    out.to_json
  end

  # ---- resource server ----
  def jerr(status, code, title, pointer: nil, parameter: nil)
    e = { status: status.to_s, code: code, title: title }
    e[:source] = { pointer: pointer } if pointer
    e[:source] = { parameter: parameter } if parameter
    { errors: [e] }.to_json
  end

  def bearer!(scope)
    auth = request.env["HTTP_AUTHORIZATION"].to_s
    unless auth.start_with?("Bearer ")
      headers "WWW-Authenticate" => 'Bearer realm="tenantly-api"'
      halt 401, jerr(401, "unauthorized", "Bearer token required")
    end
    claims = begin
      jwt_verify(auth.delete_prefix("Bearer ").strip)
    rescue StandardError
      nil
    end
    problem = if claims.nil? then "malformed or unsigned token"
              elsif claims["aud"] != "tenantly-api" then "wrong audience"
              elsif claims["exp"].to_i < Time.now.to_i then "token expired"
              elsif REVOKED_JTI[claims["jti"]] then "token revoked"
              end
    if problem
      headers "WWW-Authenticate" => %(Bearer realm="tenantly-api", error="invalid_token", error_description="#{problem}")
      halt 401, jerr(401, "invalid_token", problem)
    end
    unless claims["scope"].to_s.split.include?(scope)
      headers "WWW-Authenticate" => %(Bearer realm="tenantly-api", error="insufficient_scope", scope="#{scope}")
      halt 403, jerr(403, "insufficient_scope", "This call needs the #{scope} scope")
    end
    @claims = claims
  end

  def tenant!(scope)
    bearer!(scope)
    @slug = params[:tenant]
    @tenant = TENANTS[@slug] or halt 404, jerr(404, "not_found", "No such tenant")
    sub = @claims["sub"].to_s
    @role = if sub.start_with?("client:")
              CLIENTS.dig(sub.delete_prefix("client:"), :tenants, @slug)
            else
              MEMBERSHIPS[[sub, @slug]]
            end
    halt 403, jerr(403, "not_a_member", "You are not a member of #{@slug}") unless @role
  end

  def require_role!(*roles)
    halt 403, jerr(403, "forbidden", "Requires role: #{roles.join(" or ")}") unless roles.include?(@role)
  end

  # Tenant used for writes. VULN-05: the bulk-import worker passes X-Tenant, and the API trusts it
  # after the membership check has already been done against the path tenant.
  def write_slug = request.env["HTTP_X_TENANT"] || @slug

  def base = "#{ISSUER}/api/t/#{@slug}"

  def jbody
    ct = request.content_type.to_s
    unless request.media_type == JSONAPI && ct.split(";").drop(1).all? { |p| p.strip.start_with?("ext=", "profile=") }
      halt 415, jerr(415, "unsupported_media_type", "Content-Type must be #{JSONAPI} without parameters")
    end
    doc = JSON.parse(request.body.read)
    halt 400, jerr(400, "invalid_document", "Top-level data object required", pointer: "/data") unless doc.is_a?(Hash) && doc["data"].is_a?(Hash)
    doc["data"]
  rescue JSON::ParserError
    halt 400, jerr(400, "invalid_json", "Body is not JSON")
  end

  def sparse(type, allowed)
    f = params["fields"]
    return nil unless f.is_a?(Hash) && f[type]
    list = f[type].split(",").map(&:strip)
    bad = list - allowed
    halt 400, jerr(400, "invalid_fields", "Unknown field(s): #{bad.join(",")}", parameter: "fields[#{type}]") unless bad.empty?
    list
  end

  def sorted(list, allowed)
    return list unless params["sort"]
    keys = params["sort"].to_s.split(",")
    keys.each do |k|
      halt 400, jerr(400, "invalid_sort", "Cannot sort by #{k.delete_prefix("-")}", parameter: "sort") unless allowed.include?(k.delete_prefix("-"))
    end
    list.sort do |a, b|
      keys.reduce(0) do |acc, k|
        next acc unless acc.zero?
        f = k.delete_prefix("-")
        (a[f] <=> b[f]) * (k.start_with?("-") ? -1 : 1)
      end
    end
  end

  def paginate(list, path)
    pg = params["page"].is_a?(Hash) ? params["page"] : {}
    num = (pg["number"] || 1).to_i
    size = (pg["size"] || 10).to_i
    halt 400, jerr(400, "invalid_page", "page[number] >= 1 and page[size] 1..50", parameter: "page") unless num >= 1 && (1..50).cover?(size)
    link = lambda do |n|
      qs = request.query_string.split("&").reject { |kv| kv.start_with?("page%5B", "page[") }
      "#{ISSUER}#{path}?#{(qs + ["page%5Bnumber%5D=#{n}", "page%5Bsize%5D=#{size}"]).join("&")}"
    end
    links = { self: link.call(num) }
    links[:next] = link.call(num + 1) if num * size < list.size
    links[:prev] = link.call(num - 1) if num > 1
    [list.slice((num - 1) * size, size) || [], links, { total: list.size }]
  end

  def project_res(p, fields)
    visible = %w[name status createdAt] + (%w[owner admin].include?(@role) ? %w[budget] : [])
    # VULN-06: an explicit sparse fieldset is used as-is instead of being intersected with `visible`.
    keys = fields || visible
    { type: "projects", id: p["id"], attributes: keys.to_h { |k| [k, p[k]] },
      relationships: { tasks: { links: { related: "#{base}/projects/#{p["id"]}/tasks" } } },
      links: { self: "#{base}/projects/#{p["id"]}" } }
  end

  def task_res(t, fields = nil)
    keys = fields || %w[title status assignee]
    { type: "tasks", id: t["id"], attributes: keys.to_h { |k| [k, t[k]] },
      relationships: { project: { data: { type: "projects", id: t["project"] } } },
      links: { self: "#{ISSUER}/api/t/#{t["tenant"]}/tasks/#{t["id"]}" } }
  end

  def etag(t) = %(W/"#{t["id"]}-v#{t["version"]}")
end

before do
  origin = request.env["HTTP_ORIGIN"]
  if origin == "https://app.tenantly.test" && (request.path.start_with?("/api/") || request.path.start_with?("/oauth/"))
    headers "Access-Control-Allow-Origin" => origin, "Vary" => "Origin",
            "Access-Control-Expose-Headers" => "ETag, Location, RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset"
  end
  content_type JSONAPI if request.path.start_with?("/api/")
end

options "*" do
  if response.headers["Access-Control-Allow-Origin"]
    headers "Access-Control-Allow-Methods" => "GET, POST, PATCH, DELETE",
            "Access-Control-Allow-Headers" => "Authorization, Content-Type, If-Match", "Access-Control-Max-Age" => "600"
  end
  204
end

not_found do
  if request.path.start_with?("/api/") && response.body.join.empty?
    content_type JSONAPI
    jerr(404, "not_found", "No such route")
  end
end

error do
  content_type :json
  { errors: [{ status: "500", code: "internal", title: "Internal error" }] }.to_json
end

# ======================================================================
# Authorization server
# ======================================================================
get "/.well-known/openid-configuration" do
  content_type :json
  {
    issuer: ISSUER, authorization_endpoint: "#{ISSUER}/oauth/authorize", token_endpoint: "#{ISSUER}/oauth/token",
    userinfo_endpoint: "#{ISSUER}/oauth/userinfo", jwks_uri: "#{ISSUER}/oauth/jwks.json", revocation_endpoint: "#{ISSUER}/oauth/revoke",
    end_session_endpoint: "#{ISSUER}/logout", response_types_supported: ["code"], subject_types_supported: ["public"],
    grant_types_supported: %w[authorization_code refresh_token client_credentials],
    code_challenge_methods_supported: ["S256"], scopes_supported: ALL_SCOPES,
    token_endpoint_auth_methods_supported: %w[client_secret_basic client_secret_post none],
    id_token_signing_alg_values_supported: ["RS256"],
  }.to_json
end

get "/oauth/jwks.json" do
  content_type :json
  { keys: [{ kty: "RSA", use: "sig", alg: "RS256", kid: KID, n: b64u(KEY.n.to_s(2)), e: b64u(KEY.e.to_s(2)) }] }.to_json
end

get "/login" do
  sess
  page("Sign in", %(<h1>Sign in to Tenantly</h1>#{@error ? %(<p class="error">#{esc @error}</p>) : ""}
<form method="post" action="/login"><input type="hidden" name="csrf" value="#{esc sess["csrf"]}">
<input type="hidden" name="return_to" value="#{esc(params["return_to"] || "/app")}">
<label>Email <input name="email" type="email"></label><label>Password <input name="password" type="password"></label>
<button>Sign in</button></form>))
end

post "/login" do
  halt 403, page("Expired", "<h1>Session expired</h1><p>Reload the sign-in page.</p>") unless csrf_ok?
  uid, user = USERS.find { |_, u| u["email"] == params["email"].to_s.downcase }
  unless user && Rack::Utils.secure_compare(user["pw"], pw_hash(params["password"].to_s))
    status 422
    @error = "Wrong email or password."
    return page("Sign in", %(<h1>Sign in to Tenantly</h1><p class="error">#{esc @error}</p>
<form method="post" action="/login"><input type="hidden" name="csrf" value="#{esc sess["csrf"]}">
<input type="hidden" name="return_to" value="#{esc params["return_to"]}">
<label>Email <input name="email" type="email" value="#{esc params["email"]}"></label><label>Password <input name="password" type="password"></label>
<button>Sign in</button></form>))
  end
  # Session id is rotated at login.
  SESS.delete(@sid)
  @sid = SecureRandom.hex(16)
  SESS[@sid] = { "csrf" => SecureRandom.hex(16), "txns" => {}, "uid" => uid }
  sso_cookie(@sid)
  rt = params["return_to"].to_s
  redirect(rt.start_with?("/") && !rt.start_with?("//") ? rt : "/app")
end

get "/logout" do
  SESS.delete(request.cookies["tn_sso"])
  response.delete_cookie("tn_sso", path: "/")
  page("Signed out", "<h1>Signed out</h1><p><a href=\"/app\">Back</a></p>")
end

get "/oauth/authorize" do
  client = CLIENTS[params["client_id"]]
  ru = params["redirect_uri"]
  unless client
    # VULN-08: an unknown client's redirect_uri is still used for the error redirect (open redirect).
    redirect_with(ru, error: "invalid_client", state: params["state"]) if ru
    halt 400, page("Error", "<h1>Unknown client</h1>")
  end
  ru ||= client[:redirect_uris].first
  # VULN-01: prefix match instead of exact match against the registered redirect URIs.
  unless ru && client[:redirect_uris].any? { |r| ru.start_with?(r) }
    halt 400, page("Error", "<h1>redirect_uri is not registered for this client</h1>")
  end
  state = params["state"]
  redirect_with(ru, error: "unsupported_response_type", state: state) unless params["response_type"] == "code"
  scopes = params["scope"].to_s.split
  if scopes.empty? || !(scopes - client[:scopes]).empty?
    redirect_with(ru, error: "invalid_scope", error_description: "Allowed: #{client[:scopes].join(" ")}", state: state)
  end
  cc = params["code_challenge"]
  method = params["code_challenge_method"] || "plain"
  if client[:public] && cc.to_s.empty?
    redirect_with(ru, error: "invalid_request", error_description: "code_challenge required for public clients", state: state)
  end
  # VULN-02: discovery advertises S256 only, but plain is accepted.
  redirect_with(ru, error: "invalid_request", error_description: "unsupported code_challenge_method", state: state) if cc && !%w[S256 plain].include?(method)
  redirect "/login?return_to=#{CGI.escape(request.fullpath)}" unless current_user
  txn = { "client_id" => params["client_id"], "redirect_uri" => ru, "scopes" => scopes, "state" => state, "nonce" => params["nonce"],
          "cc" => cc, "method" => method, "uid" => current_user }
  if client[:first_party]
    code = "ac_#{SecureRandom.hex(16)}"
    CODES[code] = txn.merge("exp" => Time.now.to_i + 60, "used" => false)
    redirect_with(ru, code: code, state: state)
  end
  tid = SecureRandom.hex(8)
  sess["txns"][tid] = txn
  page("Authorize", %(<h1>#{esc client[:name]} wants access</h1><p>Signed in as #{esc USERS[current_user]["email"]}</p>
<ul>#{scopes.map { |s| "<li>#{esc s}</li>" }.join}</ul><p>You will be sent to <code>#{esc ru}</code></p>
<form method="post" action="/oauth/authorize/consent"><input type="hidden" name="csrf" value="#{esc sess["csrf"]}">
<input type="hidden" name="txn" value="#{tid}"><button name="decision" value="approve">Allow</button>
<button name="decision" value="deny">Deny</button></form>))
end

post "/oauth/authorize/consent" do
  halt 403, page("Expired", "<h1>Session expired</h1>") unless current_user && csrf_ok?
  txn = sess["txns"].delete(params["txn"].to_s) or halt 400, page("Error", "<h1>Unknown or used authorization request</h1>")
  redirect_with(txn["redirect_uri"], error: "access_denied", state: txn["state"]) unless params["decision"] == "approve"
  code = "ac_#{SecureRandom.hex(16)}"
  CODES[code] = txn.merge("exp" => Time.now.to_i + 60, "used" => false)
  redirect_with(txn["redirect_uri"], code: code, state: txn["state"])
end

post "/oauth/token" do
  content_type :json
  headers "Cache-Control" => "no-store", "Pragma" => "no-cache"
  auth = request.env["HTTP_AUTHORIZATION"].to_s
  basic = auth.start_with?("Basic ")
  cid, secret = if basic
                  Base64.decode64(auth.delete_prefix("Basic ")).split(":", 2).map { |x| CGI.unescape(x.to_s) }
                else
                  [params["client_id"], params["client_secret"]]
                end
  key = "#{request.ip}|#{cid}"
  now = Time.now.to_f
  hits = LOCK.synchronize { TOKEN_HITS[key].select! { |t| now - t < 60 } || TOKEN_HITS[key]; TOKEN_HITS[key] << now; TOKEN_HITS[key].size }
  reset = (60 - (now - TOKEN_HITS[key].first)).ceil
  headers "RateLimit-Limit" => "30", "RateLimit-Remaining" => [30 - hits, 0].max.to_s, "RateLimit-Reset" => reset.to_s
  if hits > 30
    headers "Retry-After" => reset.to_s
    oauth_error(429, "slow_down", "Too many token requests")
  end
  unless request.media_type == "application/x-www-form-urlencoded"
    oauth_error(400, "invalid_request", "Use application/x-www-form-urlencoded")
  end
  client = CLIENTS[cid]
  if client.nil? || (!client[:public] && !Rack::Utils.secure_compare(client[:secret], secret.to_s))
    headers "WWW-Authenticate" => 'Basic realm="tenantly"' if basic
    oauth_error(401, "invalid_client", "Client authentication failed")
  end
  grant = params["grant_type"]
  oauth_error(400, "unsupported_grant_type") unless %w[authorization_code refresh_token client_credentials].include?(grant)
  oauth_error(400, "unauthorized_client", "Grant not allowed for this client") unless client[:grants].include?(grant)
  case grant
  when "authorization_code"
    c = LOCK.synchronize do
      x = CODES[params["code"].to_s]
      oauth_error(400, "invalid_grant", "Unknown, used or expired code") if x.nil? || x["used"] || x["exp"] < Time.now.to_i
      x["used"] = true
      x
    end
    # VULN-03: the code is not checked against the authenticated client (c["client_id"] is ignored).
    oauth_error(400, "invalid_grant", "redirect_uri does not match the authorization request") unless params["redirect_uri"] == c["redirect_uri"]
    if c["cc"]
      v = params["code_verifier"].to_s
      computed = c["method"] == "S256" ? b64u(Digest::SHA256.digest(v)) : v
      oauth_error(400, "invalid_grant", "PKCE verification failed") unless !v.empty? && Rack::Utils.secure_compare(computed, c["cc"])
    end
    issue_tokens(c["uid"], cid, c["scopes"], nonce: c["nonce"])
  when "refresh_token"
    rt = REFRESH[params["refresh_token"].to_s]
    oauth_error(400, "invalid_grant", "Unknown refresh token") unless rt && rt["client_id"] == cid
    if rt["used"]
      REFRESH.each_value { |r| r["revoked"] = true if r["family"] == rt["family"] }
      oauth_error(400, "invalid_grant", "Refresh token reuse detected; session revoked")
    end
    oauth_error(400, "invalid_grant", "Refresh token revoked") if rt["revoked"]
    rt["used"] = true
    scopes = params["scope"] ? params["scope"].split : rt["scopes"]
    oauth_error(400, "invalid_scope", "Cannot widen scope on refresh") unless (scopes - rt["scopes"]).empty?
    issue_tokens(rt["uid"], cid, scopes, family: rt["family"])
  when "client_credentials"
    scopes = params["scope"] ? params["scope"].split : client[:scopes]
    oauth_error(400, "invalid_scope") unless (scopes - client[:scopes]).empty?
    issue_tokens("client:#{cid}", cid, scopes)
  end
end

post "/oauth/revoke" do
  tok = params["token"].to_s
  if (rt = REFRESH[tok])
    REFRESH.each_value { |r| r["revoked"] = true if r["family"] == rt["family"] }
  else
    claims = (jwt_verify(tok) rescue nil)
    REVOKED_JTI[claims["jti"]] = true if claims
  end
  200
end

get "/oauth/userinfo" do
  content_type :json
  bearer!("openid")
  u = USERS[@claims["sub"]] or halt 404, { error: "no_user" }.to_json
  scopes = @claims["scope"].split
  out = { sub: @claims["sub"] }
  out[:email] = u["email"] if scopes.include?("email")
  out[:name] = u["name"] if scopes.include?("profile")
  out[:tenants] = MEMBERSHIPS.select { |(uid, _), _| uid == @claims["sub"] }.map { |(_, t), r| { tenant: t, role: r } }
  out.to_json
end

# ======================================================================
# Resource server (JSON:API)
# ======================================================================
get "/api/t/:tenant" do
  tenant!("projects:read")
  { data: { type: "tenants", id: @slug, attributes: { name: @tenant["name"], plan: @tenant["plan"], features: @tenant["features"], yourRole: @role } } }.to_json
end

get "/api/t/:tenant/projects" do
  tenant!("projects:read")
  list = PROJECTS.select { |p| p["tenant"] == @slug }
  st = params["filter"].is_a?(Hash) ? params["filter"]["status"] : nil
  list = list.select { |p| p["status"] == st } if st
  list = sorted(list, %w[name createdAt status])
  fields = sparse("projects", %w[name status createdAt budget])
  tfields = sparse("tasks", %w[title status assignee])
  items, links, meta = paginate(list, request.path)
  out = { data: items.map { |p| project_res(p, fields) }, links: links, meta: meta }
  inc = params["include"].to_s.split(",")
  halt 400, jerr(400, "invalid_include", "Only tasks can be included", parameter: "include") unless (inc - ["tasks"]).empty?
  out[:included] = TASKS.select { |t| items.any? { |p| p["id"] == t["project"] } }.map { |t| task_res(t, tfields) } if inc.include?("tasks")
  out.to_json
end

get "/api/t/:tenant/projects/:id" do
  tenant!("projects:read")
  p = PROJECTS.find { |x| x["id"] == params[:id] && x["tenant"] == @slug } or halt 404, jerr(404, "not_found", "No such project")
  { data: project_res(p, sparse("projects", %w[name status createdAt budget])) }.to_json
end

post "/api/t/:tenant/projects" do
  tenant!("projects:write")
  require_role!("owner", "admin")
  d = jbody
  name = d.dig("attributes", "name").to_s
  halt 422, jerr(422, "invalid", "name is required", pointer: "/data/attributes/name") if name.empty?
  p = { "id" => "p_#{SecureRandom.hex(3)}", "tenant" => @slug, "name" => name, "status" => "active",
        "budget" => d.dig("attributes", "budget").to_i, "createdAt" => Time.now.utc.iso8601 }
  LOCK.synchronize { PROJECTS << p }
  status 201
  headers "Location" => "#{base}/projects/#{p["id"]}"
  { data: project_res(p, nil) }.to_json
end

get "/api/t/:tenant/projects/:id/tasks" do
  tenant!("tasks:read")
  { data: TASKS.select { |t| t["tenant"] == @slug && t["project"] == params[:id] }.map { |t| task_res(t) } }.to_json
end

get "/api/t/:tenant/tasks" do
  tenant!("tasks:read")
  list = TASKS.select { |t| t["tenant"] == @slug }
  f = params["filter"].is_a?(Hash) ? params["filter"] : {}
  list = list.select { |t| t["status"] == f["status"] } if f["status"]
  list = list.select { |t| t["assignee"] == f["assignee"] } if f["assignee"]
  list = sorted(list, %w[title status])
  items, links, meta = paginate(list, request.path)
  { data: items.map { |t| task_res(t, sparse("tasks", %w[title status assignee])) }, links: links, meta: meta }.to_json
end

get "/api/t/:tenant/tasks/:id" do
  tenant!("tasks:read")
  t = TASKS.find { |x| x["id"] == params[:id] && x["tenant"] == @slug } or halt 404, jerr(404, "not_found", "No such task")
  headers "ETag" => etag(t)
  { data: task_res(t) }.to_json
end

post "/api/t/:tenant/tasks" do
  tenant!("tasks:write")
  slug = write_slug
  d = jbody
  halt 409, jerr(409, "type_mismatch", "data.type must be tasks", pointer: "/data/type") unless d["type"] == "tasks"
  title = d.dig("attributes", "title").to_s
  halt 422, jerr(422, "invalid", "title is required", pointer: "/data/attributes/title") if title.strip.empty?
  pid = d.dig("relationships", "project", "data", "id")
  unless PROJECTS.any? { |p| p["id"] == pid && p["tenant"] == slug }
    halt 422, jerr(422, "invalid", "project not found in this tenant", pointer: "/data/relationships/project")
  end
  t = { "id" => "t_#{SecureRandom.hex(3)}", "tenant" => slug, "project" => pid, "title" => title, "status" => "open",
        "assignee" => d.dig("attributes", "assignee"), "version" => 1 }
  LOCK.synchronize { TASKS << t }
  status 201
  headers "Location" => "#{ISSUER}/api/t/#{slug}/tasks/#{t["id"]}", "ETag" => etag(t)
  { data: task_res(t) }.to_json
end

patch "/api/t/:tenant/tasks/:id" do
  tenant!("tasks:write")
  slug = write_slug
  t = TASKS.find { |x| x["id"] == params[:id] && x["tenant"] == slug } or halt 404, jerr(404, "not_found", "No such task")
  im = request.env["HTTP_IF_MATCH"]
  halt 428, jerr(428, "precondition_required", "Send If-Match with the task's ETag") unless im
  halt 412, jerr(412, "precondition_failed", "Task was modified; fetch it again") unless im == etag(t)
  d = jbody
  attrs = d["attributes"] || {}
  if attrs.key?("status") && !%w[open done].include?(attrs["status"])
    halt 422, jerr(422, "invalid", "status must be open or done", pointer: "/data/attributes/status")
  end
  LOCK.synchronize do
    %w[title status assignee].each { |k| t[k] = attrs[k] if attrs.key?(k) }
    t["version"] += 1
  end
  headers "ETag" => etag(t)
  { data: task_res(t) }.to_json
end

delete "/api/t/:tenant/tasks/:id" do
  tenant!("tasks:write")
  require_role!("owner", "admin")
  t = TASKS.find { |x| x["id"] == params[:id] && x["tenant"] == @slug } or halt 404, jerr(404, "not_found", "No such task")
  LOCK.synchronize { TASKS.delete(t) }
  204
end

get "/api/t/:tenant/members" do
  tenant!("members:admin")
  require_role!("owner", "admin")
  { data: MEMBERSHIPS.select { |(_, t), _| t == @slug }.map do |(uid, _), r|
    { type: "members", id: uid, attributes: { email: USERS[uid]["email"], name: USERS[uid]["name"], role: r } }
  end }.to_json
end

patch "/api/t/:tenant/members/:id" do
  tenant!("members:admin")
  require_role!("owner")
  role = jbody.dig("attributes", "role")
  cur = MEMBERSHIPS[[params[:id], @slug]] or halt 404, jerr(404, "not_found", "No such member")
  halt 422, jerr(422, "invalid", "The owner's role cannot be changed", pointer: "/data/attributes/role") if cur == "owner"
  halt 422, jerr(422, "invalid", "role must be member or admin", pointer: "/data/attributes/role") unless %w[member admin].include?(role)
  MEMBERSHIPS[[params[:id], @slug]] = role
  { data: { type: "members", id: params[:id], attributes: { role: role } } }.to_json
end

def feature!(name)
  return if @tenant["features"].include?(name)
  # VULN-07: the QA preview header turns on beta features for any tenant.
  return if request.env["HTTP_X_PREVIEW"].to_s.split(",").map(&:strip).include?(name)
  halt 403, jerr(403, "feature_not_enabled", "#{name} is only available on the beta plan")
end

get "/api/t/:tenant/automations" do
  tenant!("projects:read")
  feature!("automations")
  { data: AUTOMATIONS.select { |a| a["tenant"] == @slug }.map { |a| { type: "automations", id: a["id"], attributes: a.slice("trigger", "action") } } }.to_json
end

post "/api/t/:tenant/automations" do
  tenant!("projects:write")
  feature!("automations")
  a = jbody["attributes"] || {}
  halt 422, jerr(422, "invalid", "trigger must be task.created or task.done", pointer: "/data/attributes/trigger") unless %w[task.created task.done].include?(a["trigger"])
  halt 422, jerr(422, "invalid", "action must be notify or archive", pointer: "/data/attributes/action") unless %w[notify archive].include?(a["action"])
  au = { "id" => "au_#{SecureRandom.hex(3)}", "tenant" => @slug, "trigger" => a["trigger"], "action" => a["action"] }
  LOCK.synchronize { AUTOMATIONS << au }
  status 201
  { data: { type: "automations", id: au["id"], attributes: au.slice("trigger", "action") } }.to_json
end

# ======================================================================
# First-party single-page app (public OAuth client with PKCE)
# ======================================================================
get "/" do
  redirect "/app"
end

get "/app" do
  page("App", <<~HTML)
    <h1>Tenantly</h1><p id="status">Not signed in.</p><button id="go">Sign in</button><pre id="out"></pre>
    <script>
    const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
    document.getElementById('go').onclick = async () => {
      const v = b64u(crypto.getRandomValues(new Uint8Array(32)));
      const c = b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v)));
      const state = b64u(crypto.getRandomValues(new Uint8Array(12)));
      sessionStorage.setItem('pkce', JSON.stringify({v, state}));
      location = '/oauth/authorize?' + new URLSearchParams({response_type:'code', client_id:'tenantly-web',
        redirect_uri: location.origin + '/app/callback', scope:'openid profile email offline_access projects:read tasks:read tasks:write',
        state, code_challenge:c, code_challenge_method:'S256', nonce: state});
    };
    const tok = sessionStorage.getItem('at');
    if (tok) fetch('/api/t/acme/projects?include=tasks', {headers:{Authorization:'Bearer '+tok}})
      .then(r => r.json()).then(j => { document.getElementById('status').textContent = 'Signed in.';
        document.getElementById('out').textContent = JSON.stringify(j, null, 2); });
    </script>
  HTML
end

get "/app/callback" do
  page("Signing in", <<~HTML)
    <p>Signing in…</p>
    <script>
    const q = new URLSearchParams(location.search), s = JSON.parse(sessionStorage.getItem('pkce') || '{}');
    if (q.get('state') !== s.state) document.body.textContent = 'State mismatch';
    else fetch('/oauth/token', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body: new URLSearchParams({grant_type:'authorization_code', code:q.get('code'), client_id:'tenantly-web',
        redirect_uri: location.origin + '/app/callback', code_verifier: s.v})})
      .then(r => r.json()).then(t => { sessionStorage.setItem('at', t.access_token); location = '/app'; });
    </script>
  HTML
end
