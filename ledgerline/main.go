package main

import (
	"log"
	"net/http"
	"os"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/soap/AccountService", soapHandler)
	mux.HandleFunc("/soap12/AccountService", soapHandler)
	mux.HandleFunc("GET /api/v2/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "build": "ledgerline-2.8.1"})
	})
	mux.HandleFunc("GET /api/v2/me", signed(me))
	mux.HandleFunc("GET /api/v2/accounts", signed(listAccounts))
	mux.HandleFunc("GET /api/v2/accounts/{id}", signed(getAccount))
	mux.HandleFunc("GET /api/v2/accounts/{id}/transactions", signed(accountTxns))
	mux.HandleFunc("POST /api/v2/transfers", signed(createTransfer))
	mux.HandleFunc("GET /api/v2/transfers/{id}", signed(getTransfer))
	mux.HandleFunc("POST /api/v2/statements/exports", signed(createExport))
	mux.HandleFunc("GET /api/v2/jobs/{id}", signed(getJob))
	mux.HandleFunc("GET /api/v2/jobs/{id}/download", signed(downloadJob))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeJSON(w, 404, map[string]string{"error": "not_found"})
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!doctype html><title>LedgerLine</title><h1>LedgerLine integration endpoints</h1><ul><li>SOAP 1.1: POST /soap/AccountService (<a href="/soap/AccountService?wsdl">WSDL</a>)</li><li>SOAP 1.2: POST /soap12/AccountService</li><li>REST: /api/v2 (HMAC-signed)</li></ul>`))
	})
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("ledgerline listening on %s", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}
