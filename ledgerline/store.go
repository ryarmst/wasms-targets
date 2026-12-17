// LedgerLine: a deliberately flawed banking backend (SOAP + signed REST) used as a WASMS test target.
// Every intentional flaw is tagged VULN-xx and listed in ground-truth.json.
package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

type User struct {
	ID           string
	Name         string
	Role         string // customer | teller
	SoapPassword string
	KeyID        string
	KeySecret    string
}

type Account struct {
	ID       string
	Owner    string
	Kind     string
	Currency string
	Balance  int64 // cents
}

type Txn struct {
	ID      int
	Account string
	Amount  int64
	Memo    string
	At      time.Time
}

type Transfer struct {
	ID     string `json:"id"`
	From   string `json:"from"`
	To     string `json:"to"`
	Amount string `json:"amount"`
	Memo   string `json:"memo"`
	Status string `json:"status"`
	owner  string
}

type Job struct {
	ID      int    `json:"id"`
	Account string `json:"account"`
	Format  string `json:"format"`
	Status  string `json:"status"`
	owner   string
	ready   time.Time
}

var (
	mu    sync.Mutex
	users = []*User{
		{ID: "CUST-01", Name: "Carla Mendes", Role: "customer", SoapPassword: "carla-soap-pw", KeyID: "AKLL-CARLA-01", KeySecret: "s3cr3t-carla"},
		{ID: "CUST-02", Name: "Dev Patel", Role: "customer", SoapPassword: "dev-soap-pw", KeyID: "AKLL-DEV-02", KeySecret: "s3cr3t-dev"},
		{ID: "STAFF-07", Name: "Tom Becker", Role: "teller", SoapPassword: "tom-soap-pw", KeyID: "AKLL-TOM-03", KeySecret: "s3cr3t-tom"},
	}
	accounts = map[string]*Account{
		"ACC-1001": {ID: "ACC-1001", Owner: "CUST-01", Kind: "checking", Currency: "USD", Balance: 250000},
		"ACC-1002": {ID: "ACC-1002", Owner: "CUST-01", Kind: "savings", Currency: "USD", Balance: 1000000},
		"ACC-2001": {ID: "ACC-2001", Owner: "CUST-02", Kind: "checking", Currency: "USD", Balance: 80000},
	}
	txns      []Txn
	transfers = map[string]*Transfer{}
	jobs      = map[int]*Job{}
	nextJob   = 41
)

func init() {
	seed := []struct {
		acc  string
		amt  int64
		memo string
	}{{"ACC-1001", 320000, "Payroll"}, {"ACC-1001", -7000, "Coffee Co"}, {"ACC-1002", 1000000, "Opening deposit"}, {"ACC-2001", 95000, "Payroll"}, {"ACC-2001", -15000, "Rent share"}}
	for i, s := range seed {
		txns = append(txns, Txn{ID: 9001 + i, Account: s.acc, Amount: s.amt, Memo: s.memo, At: time.Date(2026, 12, 1+i, 9, 0, 0, 0, time.UTC)})
	}
}

func userByName(name string) *User {
	for _, u := range users {
		if strings.EqualFold(strings.Fields(u.Name)[0], name) {
			return u
		}
	}
	return nil
}

func userByKey(id string) *User {
	for _, u := range users {
		if u.KeyID == id {
			return u
		}
	}
	return nil
}

func canRead(u *User, a *Account) bool { return u.Role == "teller" || a.Owner == u.ID }

// parseAmount reads "12.50" or "-3" into cents.
func parseAmount(s string) (int64, error) {
	s = strings.TrimSpace(s)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	whole, frac, _ := strings.Cut(s, ".")
	if whole == "" || len(frac) > 2 {
		return 0, errors.New("amount must be a decimal with at most 2 places")
	}
	for len(frac) < 2 {
		frac += "0"
	}
	w, err1 := strconv.ParseInt(whole, 10, 64)
	f, err2 := strconv.ParseInt(frac, 10, 64)
	if err1 != nil || err2 != nil {
		return 0, errors.New("amount must be a decimal")
	}
	v := w*100 + f
	if neg {
		v = -v
	}
	return v, nil
}

func money(c int64) string {
	sign := ""
	if c < 0 {
		sign, c = "-", -c
	}
	return fmt.Sprintf("%s%d.%02d", sign, c/100, c%100)
}

func record(acc string, amt int64, memo string) {
	txns = append(txns, Txn{ID: 9001 + len(txns), Account: acc, Amount: amt, Memo: memo, At: time.Now().UTC()})
}

// move transfers money. The balance check and the debit are separate critical sections
// with a pause in between, so parallel transfers can overdraw (VULN-03).
func move(from, to *Account, amt int64, memo string) error {
	mu.Lock()
	ok := from.Balance >= amt
	mu.Unlock()
	if !ok {
		return errors.New("insufficient funds")
	}
	time.Sleep(120 * time.Millisecond) // "fraud scoring"
	mu.Lock()
	defer mu.Unlock()
	from.Balance -= amt
	to.Balance += amt
	record(from.ID, -amt, memo)
	record(to.ID, amt, memo)
	return nil
}
