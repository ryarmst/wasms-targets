package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ctxUser struct{}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func authError(w http.ResponseWriter, code, msg string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`LL-HMAC realm="ledgerline", error="%s"`, code))
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": code, "message": msg})
}

// ---------- rate limiting ----------
var (
	rlMu sync.Mutex
	rl   = map[string][]time.Time{}
)

const rlLimit = 120

func rateLimit(w http.ResponseWriter, key string) bool {
	rlMu.Lock()
	defer rlMu.Unlock()
	now := time.Now()
	hits := rl[key][:0]
	for _, t := range rl[key] {
		if now.Sub(t) < time.Minute {
			hits = append(hits, t)
		}
	}
	reset := 60
	if len(hits) > 0 {
		reset = 60 - int(now.Sub(hits[0]).Seconds())
	}
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(rlLimit))
	w.Header().Set("X-RateLimit-Reset", strconv.Itoa(reset))
	if len(hits) >= rlLimit {
		rl[key] = hits
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("Retry-After", strconv.Itoa(reset))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
		return false
	}
	rl[key] = append(hits, now)
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(rlLimit-len(rl[key])))
	return true
}

// signed verifies X-LL-Key, X-LL-Timestamp and X-LL-Signature:
//
//	signature = hex(HMAC-SHA256(secret, METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + hex(SHA256(body))))
//
// VULN-06: PATH excludes the query string and there is no nonce, so a captured request can be
// replayed for 5 minutes with different query parameters.
func signed(next func(http.ResponseWriter, *http.Request, *User, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		keyID, ts, sig := r.Header.Get("X-LL-Key"), r.Header.Get("X-LL-Timestamp"), r.Header.Get("X-LL-Signature")
		if keyID == "" || ts == "" || sig == "" {
			authError(w, "missing_signature", "Send X-LL-Key, X-LL-Timestamp and X-LL-Signature.")
			return
		}
		u := userByKey(keyID)
		if u == nil {
			authError(w, "unknown_key", "Unknown key id.")
			return
		}
		t, err := strconv.ParseInt(ts, 10, 64)
		if err != nil || time.Since(time.Unix(t, 0)).Abs() > 5*time.Minute {
			authError(w, "stale_timestamp", "Timestamp missing or more than 300 s from server time.")
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		bh := sha256.Sum256(body)
		mac := hmac.New(sha256.New, []byte(u.KeySecret))
		fmt.Fprintf(mac, "%s\n%s\n%s\n%s", r.Method, r.URL.Path, ts, hex.EncodeToString(bh[:]))
		if !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(strings.ToLower(sig))) {
			authError(w, "bad_signature", "Signature does not match.")
			return
		}
		if !rateLimit(w, keyID) {
			return
		}
		next(w, r, u, body)
	}
}

func accountJSON(a *Account) map[string]any {
	return map[string]any{"id": a.ID, "owner": a.Owner, "type": a.Kind, "currency": a.Currency, "balance": money(a.Balance)}
}

func me(w http.ResponseWriter, _ *http.Request, u *User, _ []byte) {
	writeJSON(w, 200, map[string]string{"id": u.ID, "name": u.Name, "role": u.Role})
}

func listAccounts(w http.ResponseWriter, _ *http.Request, u *User, _ []byte) {
	mu.Lock()
	defer mu.Unlock()
	out := []map[string]any{}
	ids := make([]string, 0, len(accounts))
	for id := range accounts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if canRead(u, accounts[id]) {
			out = append(out, accountJSON(accounts[id]))
		}
	}
	writeJSON(w, 200, map[string]any{"data": out})
}

func getAccount(w http.ResponseWriter, r *http.Request, u *User, _ []byte) {
	a := accounts[r.PathValue("id")]
	if a == nil {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if !canRead(u, a) {
		writeJSON(w, 403, map[string]string{"error": "forbidden"})
		return
	}
	mu.Lock()
	defer mu.Unlock()
	writeJSON(w, 200, accountJSON(a))
}

func accountTxns(w http.ResponseWriter, r *http.Request, u *User, _ []byte) {
	a := accounts[r.PathValue("id")]
	if a == nil {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if !canRead(u, a) {
		writeJSON(w, 403, map[string]string{"error": "forbidden"})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	before, _ := strconv.Atoi(r.URL.Query().Get("before"))
	mu.Lock()
	defer mu.Unlock()
	out := []map[string]any{}
	for i := len(txns) - 1; i >= 0 && len(out) < limit; i-- {
		t := txns[i]
		if t.Account == a.ID && (before == 0 || t.ID < before) {
			out = append(out, map[string]any{"id": t.ID, "amount": money(t.Amount), "memo": t.Memo, "at": t.At.Format(time.RFC3339)})
		}
	}
	resp := map[string]any{"data": out}
	if len(out) == limit {
		resp["next"] = fmt.Sprintf("/api/v2/accounts/%s/transactions?limit=%d&before=%v", a.ID, limit, out[len(out)-1]["id"])
	}
	writeJSON(w, 200, resp)
}

// ---------- transfers with idempotency keys ----------
type idemEntry struct {
	bodyHash string
	status   int
	resp     any
}

var (
	idemMu sync.Mutex
	idem   = map[string]idemEntry{}
)

func createTransfer(w http.ResponseWriter, r *http.Request, u *User, body []byte) {
	key := r.Header.Get("Idempotency-Key")
	if key == "" {
		writeJSON(w, 400, map[string]string{"error": "idempotency_key_required"})
		return
	}
	bh := sha256.Sum256(body)
	scoped := u.ID + "|" + key
	idemMu.Lock()
	if e, ok := idem[scoped]; ok {
		idemMu.Unlock()
		if e.bodyHash != hex.EncodeToString(bh[:]) {
			writeJSON(w, 422, map[string]string{"error": "idempotency_key_reused", "message": "Key was used with a different body."})
			return
		}
		w.Header().Set("Idempotent-Replayed", "true")
		writeJSON(w, e.status, e.resp)
		return
	}
	idemMu.Unlock()
	var in struct{ From, To, Amount, Memo string }
	if err := json.Unmarshal(body, &in); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_json"})
		return
	}
	from, to := accounts[in.From], accounts[in.To]
	amt, err := parseAmount(in.Amount)
	status, resp := 0, any(nil)
	switch {
	case err != nil || amt <= 0:
		status, resp = 422, map[string]any{"error": "validation", "fields": []string{"amount"}}
	case from == nil || to == nil:
		status, resp = 422, map[string]any{"error": "validation", "fields": []string{"from", "to"}}
	case from.Owner != u.ID:
		status, resp = 403, map[string]string{"error": "forbidden"}
	default:
		if err := move(from, to, amt, in.Memo); err != nil {
			status, resp = 409, map[string]string{"error": "insufficient_funds"}
		} else {
			mu.Lock()
			t := &Transfer{ID: fmt.Sprintf("trf_%d", 5000+len(transfers)), From: from.ID, To: to.ID, Amount: money(amt), Memo: in.Memo, Status: "completed", owner: u.ID}
			transfers[t.ID] = t
			mu.Unlock()
			w.Header().Set("Location", "/api/v2/transfers/"+t.ID)
			status, resp = 201, t
		}
	}
	idemMu.Lock()
	idem[scoped] = idemEntry{hex.EncodeToString(bh[:]), status, resp}
	idemMu.Unlock()
	writeJSON(w, status, resp)
}

func getTransfer(w http.ResponseWriter, r *http.Request, u *User, _ []byte) {
	mu.Lock()
	t := transfers[r.PathValue("id")]
	mu.Unlock()
	if t == nil || (t.owner != u.ID && u.Role != "teller") {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	writeJSON(w, 200, t)
}

// ---------- asynchronous statement export ----------
func createExport(w http.ResponseWriter, _ *http.Request, u *User, body []byte) {
	var in struct{ Account, Format string }
	json.Unmarshal(body, &in)
	a := accounts[in.Account]
	if a == nil || (in.Format != "csv" && in.Format != "pdf") {
		writeJSON(w, 422, map[string]any{"error": "validation", "fields": []string{"account", "format"}})
		return
	}
	if !canRead(u, a) {
		writeJSON(w, 403, map[string]string{"error": "forbidden"})
		return
	}
	mu.Lock()
	nextJob++
	j := &Job{ID: nextJob, Account: a.ID, Format: in.Format, Status: "pending", owner: u.ID, ready: time.Now().Add(1500 * time.Millisecond)}
	jobs[j.ID] = j
	mu.Unlock()
	w.Header().Set("Location", fmt.Sprintf("/api/v2/jobs/%d", j.ID))
	w.Header().Set("Retry-After", "2")
	writeJSON(w, 202, j)
}

func jobFor(r *http.Request) *Job {
	id, _ := strconv.Atoi(r.PathValue("id"))
	mu.Lock()
	defer mu.Unlock()
	j := jobs[id]
	if j != nil && j.Status == "pending" && time.Now().After(j.ready) {
		j.Status = "done"
	}
	return j
}

func getJob(w http.ResponseWriter, r *http.Request, u *User, _ []byte) {
	j := jobFor(r)
	if j == nil || (j.owner != u.ID && u.Role != "teller") {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	resp := map[string]any{"id": j.ID, "status": j.Status, "account": j.Account, "format": j.Format}
	if j.Status == "done" {
		resp["download"] = fmt.Sprintf("/api/v2/jobs/%d/download", j.ID)
	} else {
		w.Header().Set("Retry-After", "1")
	}
	writeJSON(w, 200, resp)
}

func downloadJob(w http.ResponseWriter, r *http.Request, _ *User, _ []byte) {
	j := jobFor(r)
	// VULN-07: sequential job ids and no owner check on the download (IDOR).
	if j == nil {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if j.Status != "done" {
		writeJSON(w, 409, map[string]string{"error": "not_ready"})
		return
	}
	mu.Lock()
	defer mu.Unlock()
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="statement-%s.%s"`, j.Account, j.Format))
	fmt.Fprintf(w, "account,%s,owner,%s,balance,%s\nid,amount,memo\n", j.Account, accounts[j.Account].Owner, money(accounts[j.Account].Balance))
	for _, t := range txns {
		if t.Account == j.Account {
			fmt.Fprintf(w, "%d,%s,%s\n", t.ID, money(t.Amount), t.Memo)
		}
	}
}
