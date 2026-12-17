package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	ns11   = "http://schemas.xmlsoap.org/soap/envelope/"
	ns12   = "http://www.w3.org/2003/05/soap-envelope"
	nsSvc  = "urn:ledgerline:accounts:v1"
	digest = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
	text   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText"
)

// Node is a namespace-agnostic XML tree.
type Node struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Nodes   []Node     `xml:",any"`
	Text    string     `xml:",chardata"`
}

func (n *Node) child(local string) *Node {
	for i := range n.Nodes {
		if n.Nodes[i].XMLName.Local == local {
			return &n.Nodes[i]
		}
	}
	return nil
}

func (n *Node) path(locals ...string) *Node {
	cur := n
	for _, l := range locals {
		if cur = cur.child(l); cur == nil {
			return nil
		}
	}
	return cur
}

func (n *Node) val(local string) string {
	if c := n.child(local); c != nil {
		return strings.TrimSpace(c.Text)
	}
	return ""
}

func (n *Node) attr(local string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

type fault struct {
	code    string // Client | Server | a qualified code such as wsse:FailedAuthentication
	message string
	detail  string
}

var (
	nonceMu sync.Mutex
	nonces  = map[string]time.Time{}
)

func authenticate(env *Node) (*User, *fault) {
	tok := env.path("Header", "Security", "UsernameToken")
	if tok == nil {
		return nil, &fault{"wsse:FailedAuthentication", "Missing WS-Security UsernameToken", ""}
	}
	u := userByName(tok.val("Username"))
	pw := tok.child("Password")
	if u == nil || pw == nil {
		return nil, &fault{"wsse:FailedAuthentication", "The security token could not be authenticated or authorized", ""}
	}
	switch pw.attr("Type") {
	case digest, "":
		if pw.attr("Type") == "" {
			break
		}
		nonce, created := tok.val("Nonce"), tok.val("Created")
		t, err := time.Parse(time.RFC3339, created)
		if err != nil || time.Since(t) > 5*time.Minute || time.Until(t) > time.Minute {
			return nil, &fault{"wsse:MessageExpired", "The message has expired", ""}
		}
		raw, err := base64.StdEncoding.DecodeString(nonce)
		if err != nil {
			return nil, &fault{"wsse:InvalidSecurity", "Nonce is not base64", ""}
		}
		sum := sha1.Sum(append(append(raw, []byte(created)...), []byte(u.SoapPassword)...))
		if base64.StdEncoding.EncodeToString(sum[:]) != strings.TrimSpace(pw.Text) {
			return nil, &fault{"wsse:FailedAuthentication", "The security token could not be authenticated or authorized", ""}
		}
		nonceMu.Lock()
		defer nonceMu.Unlock()
		if _, seen := nonces[nonce]; seen {
			return nil, &fault{"wsse:InvalidSecurity", "Nonce already used", ""}
		}
		nonces[nonce] = time.Now()
		return u, nil
	case text:
	default:
		return nil, &fault{"wsse:UnsupportedSecurityToken", "Unsupported password type", ""}
	}
	// VULN-05: PasswordText (and a Password with no Type) is accepted, without nonce or timestamp,
	// so a plain-text password can be sent and the message replayed.
	if strings.TrimSpace(pw.Text) != u.SoapPassword {
		return nil, &fault{"wsse:FailedAuthentication", "The security token could not be authenticated or authorized", ""}
	}
	return u, nil
}

func soapHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Query().Has("wsdl") {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		io.WriteString(w, wsdl)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST a SOAP envelope, or GET ?wsdl", http.StatusMethodNotAllowed)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var env Node
	if err := xml.Unmarshal(body, &env); err != nil || env.XMLName.Local != "Envelope" {
		writeFault(w, ns11, &fault{"Client", "Malformed SOAP envelope", ""})
		return
	}
	ver := env.XMLName.Space
	ct := r.Header.Get("Content-Type")
	if ver == ns11 && !strings.HasPrefix(ct, "text/xml") || ver == ns12 && !strings.HasPrefix(ct, "application/soap+xml") {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		io.WriteString(w, "SOAP 1.1 needs text/xml; SOAP 1.2 needs application/soap+xml\n")
		return
	}
	if ver != ns11 && ver != ns12 {
		writeFault(w, ns11, &fault{"VersionMismatch", "Unknown SOAP envelope namespace", ""})
		return
	}
	bodyNode := env.child("Body")
	if bodyNode == nil || len(bodyNode.Nodes) == 0 {
		writeFault(w, ver, &fault{"Client", "Empty SOAP Body", ""})
		return
	}
	op := &bodyNode.Nodes[0]
	// The operation comes from the Body element; SOAPAction (1.1) and action= (1.2) are not checked.
	u, f := authenticate(&env)
	if f != nil {
		writeFault(w, ver, f)
		return
	}
	resp, f := dispatch(u, op)
	if f != nil {
		writeFault(w, ver, f)
		return
	}
	writeEnvelope(w, ver, resp)
}

func dispatch(u *User, op *Node) (string, *fault) {
	switch op.XMLName.Local {
	case "GetBalance":
		a := accounts[op.val("accountId")]
		if a == nil {
			return "", &fault{"Client", "No such account", "<ll:NotFound/>"}
		}
		// VULN-01: no ownership check here (the REST API checks).
		mu.Lock()
		defer mu.Unlock()
		return fmt.Sprintf("<ll:GetBalanceResponse><ll:accountId>%s</ll:accountId><ll:balance>%s</ll:balance><ll:currency>%s</ll:currency></ll:GetBalanceResponse>", a.ID, money(a.Balance), a.Currency), nil
	case "ListTransactions":
		a := accounts[op.val("accountId")]
		if a == nil {
			return "", &fault{"Client", "No such account", "<ll:NotFound/>"}
		}
		if !canRead(u, a) {
			return "", &fault{"Client", "Access denied", "<ll:AccessDenied/>"}
		}
		mu.Lock()
		defer mu.Unlock()
		var b strings.Builder
		b.WriteString("<ll:ListTransactionsResponse>")
		for _, t := range txns {
			if t.Account == a.ID {
				fmt.Fprintf(&b, "<ll:transaction><ll:id>%d</ll:id><ll:amount>%s</ll:amount><ll:memo>%s</ll:memo><ll:at>%s</ll:at></ll:transaction>", t.ID, money(t.Amount), xmlEscape(t.Memo), t.At.Format(time.RFC3339))
			}
		}
		b.WriteString("</ll:ListTransactionsResponse>")
		return b.String(), nil
	case "Transfer":
		from, to := accounts[op.val("fromAccount")], accounts[op.val("toAccount")]
		if from == nil || to == nil {
			return "", &fault{"Client", "No such account", "<ll:NotFound/>"}
		}
		if from.Owner != u.ID {
			return "", &fault{"Client", "Access denied", "<ll:AccessDenied/>"}
		}
		amt, err := parseAmount(op.val("amount"))
		// VULN-02: only zero is rejected, so a negative amount pulls money from toAccount.
		if err != nil || amt == 0 {
			return "", &fault{"Client", "Invalid amount", "<ll:InvalidAmount/>"}
		}
		if err := move(from, to, amt, "SOAP transfer "+op.val("reference")); err != nil {
			return "", &fault{"Client", err.Error(), "<ll:InsufficientFunds/>"}
		}
		return fmt.Sprintf("<ll:TransferResponse><ll:status>completed</ll:status><ll:fromBalance>%s</ll:fromBalance></ll:TransferResponse>", money(from.Balance)), nil
	case "AdminAdjustBalance":
		// VULN-04: meant for administrators; the check only excludes customers, so tellers can use it.
		if u.Role == "customer" {
			return "", &fault{"Client", "Access denied", "<ll:AccessDenied/>"}
		}
		a := accounts[op.val("accountId")]
		amt, err := parseAmount(op.val("delta"))
		if a == nil || err != nil {
			return "", &fault{"Client", "Invalid request", ""}
		}
		mu.Lock()
		a.Balance += amt
		record(a.ID, amt, "Adjustment: "+op.val("reason"))
		bal := a.Balance
		mu.Unlock()
		return fmt.Sprintf("<ll:AdminAdjustBalanceResponse><ll:balance>%s</ll:balance></ll:AdminAdjustBalanceResponse>", money(bal)), nil
	}
	return "", &fault{"Client", "Unknown operation " + op.XMLName.Local, ""}
}

func xmlEscape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func writeEnvelope(w http.ResponseWriter, ver, body string) {
	prefix := "soap"
	ct := "text/xml; charset=utf-8"
	if ver == ns12 {
		ct = "application/soap+xml; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><%[1]s:Envelope xmlns:%[1]s="%[2]s" xmlns:ll="%[3]s"><%[1]s:Body>%[4]s</%[1]s:Body></%[1]s:Envelope>`, prefix, ver, nsSvc, body)
}

func writeFault(w http.ResponseWriter, ver string, f *fault) {
	wsse := strings.HasPrefix(f.code, "wsse:")
	if ver == ns12 {
		// SOAP 1.2 HTTP binding: Sender faults are 400, Receiver faults 500.
		code, sub := "soap:Sender", ""
		if f.code == "Server" {
			code = "soap:Receiver"
		}
		if wsse {
			sub = fmt.Sprintf(`<soap:Subcode><soap:Value xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">%s</soap:Value></soap:Subcode>`, f.code)
		}
		status := http.StatusBadRequest
		if code == "soap:Receiver" {
			status = http.StatusInternalServerError
		}
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		w.WriteHeader(status)
		fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="%s" xmlns:ll="%s"><soap:Body><soap:Fault><soap:Code><soap:Value>%s</soap:Value>%s</soap:Code><soap:Reason><soap:Text xml:lang="en">%s</soap:Text></soap:Reason><soap:Detail>%s</soap:Detail></soap:Fault></soap:Body></soap:Envelope>`, ns12, nsSvc, code, sub, xmlEscape(f.message), f.detail)
		return
	}
	code := f.code
	if !wsse {
		code = "soap:" + f.code
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="%s" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:ll="%s"><soap:Body><soap:Fault><faultcode>%s</faultcode><faultstring>%s</faultstring><detail>%s</detail></soap:Fault></soap:Body></soap:Envelope>`, ns11, nsSvc, code, xmlEscape(f.message), f.detail)
}

const wsdl = `<?xml version="1.0" encoding="utf-8"?>
<definitions name="AccountService" targetNamespace="urn:ledgerline:accounts:v1"
  xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" xmlns:tns="urn:ledgerline:accounts:v1" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <types>
    <xsd:schema targetNamespace="urn:ledgerline:accounts:v1" elementFormDefault="qualified">
      <xsd:element name="GetBalance"><xsd:complexType><xsd:sequence><xsd:element name="accountId" type="xsd:string"/></xsd:sequence></xsd:complexType></xsd:element>
      <xsd:element name="ListTransactions"><xsd:complexType><xsd:sequence><xsd:element name="accountId" type="xsd:string"/></xsd:sequence></xsd:complexType></xsd:element>
      <xsd:element name="Transfer"><xsd:complexType><xsd:sequence>
        <xsd:element name="fromAccount" type="xsd:string"/><xsd:element name="toAccount" type="xsd:string"/>
        <xsd:element name="amount" type="xsd:decimal"/><xsd:element name="reference" type="xsd:string" minOccurs="0"/>
      </xsd:sequence></xsd:complexType></xsd:element>
      <xsd:element name="AdminAdjustBalance"><xsd:complexType><xsd:sequence>
        <xsd:element name="accountId" type="xsd:string"/><xsd:element name="delta" type="xsd:decimal"/><xsd:element name="reason" type="xsd:string"/>
      </xsd:sequence></xsd:complexType></xsd:element>
    </xsd:schema>
  </types>
  <message name="GetBalanceIn"><part name="parameters" element="tns:GetBalance"/></message>
  <message name="ListTransactionsIn"><part name="parameters" element="tns:ListTransactions"/></message>
  <message name="TransferIn"><part name="parameters" element="tns:Transfer"/></message>
  <message name="AdminAdjustBalanceIn"><part name="parameters" element="tns:AdminAdjustBalance"/></message>
  <portType name="AccountPort">
    <operation name="GetBalance"><input message="tns:GetBalanceIn"/></operation>
    <operation name="ListTransactions"><input message="tns:ListTransactionsIn"/></operation>
    <operation name="Transfer"><input message="tns:TransferIn"/></operation>
    <operation name="AdminAdjustBalance"><input message="tns:AdminAdjustBalanceIn"/></operation>
  </portType>
  <binding name="AccountSoap11" type="tns:AccountPort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetBalance"><soap:operation soapAction="urn:ledgerline:accounts:v1#GetBalance"/></operation>
    <operation name="ListTransactions"><soap:operation soapAction="urn:ledgerline:accounts:v1#ListTransactions"/></operation>
    <operation name="Transfer"><soap:operation soapAction="urn:ledgerline:accounts:v1#Transfer"/></operation>
    <operation name="AdminAdjustBalance"><soap:operation soapAction="urn:ledgerline:accounts:v1#AdminAdjustBalance"/></operation>
  </binding>
  <binding name="AccountSoap12" type="tns:AccountPort">
    <soap12:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetBalance"><soap12:operation soapAction="urn:ledgerline:accounts:v1#GetBalance"/></operation>
    <operation name="Transfer"><soap12:operation soapAction="urn:ledgerline:accounts:v1#Transfer"/></operation>
  </binding>
  <service name="AccountService">
    <port name="AccountSoap11" binding="tns:AccountSoap11"><soap:address location="http://127.0.0.1:8084/soap/AccountService"/></port>
    <port name="AccountSoap12" binding="tns:AccountSoap12"><soap12:address location="http://127.0.0.1:8084/soap12/AccountService"/></port>
  </service>
</definitions>
`
