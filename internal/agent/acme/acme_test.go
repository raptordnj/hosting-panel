package acme_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/agent/acme"
)

// ephemeralCA generates an in-memory self-signed ECDSA P-256 Root CA and TLS server certificates.
type ephemeralCA struct {
	key     *ecdsa.PrivateKey
	cert    *x509.Certificate
	certPEM []byte
	pool    *x509.CertPool
	serial  atomic.Int64
}

func newEphemeralCA(t *testing.T) *ephemeralCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Hosting Panel Ephemeral Test CA",
			Organization: []string{"Hosting Panel Test"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("append CA cert to pool failed")
	}
	ca := &ephemeralCA{
		key:     key,
		cert:    cert,
		certPEM: certPEM,
		pool:    pool,
	}
	ca.serial.Store(100)
	return ca
}

func (ca *ephemeralCA) issueTLSServerCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(ca.serial.Add(1)),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load server key pair: %v", err)
	}
	return tlsCert
}

func (ca *ephemeralCA) signCSR(csr *x509.CertificateRequest, notBefore, notAfter time.Time) ([]byte, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(ca.serial.Add(1)),
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	fullchain := append(append([]byte(nil), leafPEM...), ca.certPEM...)
	return fullchain, nil
}

func (ca *ephemeralCA) issueLeafCertPair(t *testing.T, domain string, notBefore, notAfter time.Time) (keyPEM, fullchainPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	fullchainPEM, err = ca.signCSR(csr, notBefore, notAfter)
	if err != nil {
		t.Fatalf("sign csr: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return keyPEM, fullchainPEM
}

// testChallTestSrv implements a real Pebble-compatible challtestsrv HTTP(S) management server
// handling POST /set-txt and POST /clear-txt with optional auth verification.
type testChallTestSrv struct {
	server          *httptest.Server
	requiredHeader  string
	requiredValue   string
	mu              sync.Mutex
	records         map[string][]string
	setCount        int
	clearCount      int
	authRejectCount int
}

func newTestChallTestSrv(t *testing.T, ca *ephemeralCA, authHeader, authValue string) *testChallTestSrv {
	t.Helper()
	s := &testChallTestSrv{
		requiredHeader: authHeader,
		requiredValue:  authValue,
		records:        make(map[string][]string),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/set-txt", s.handleSetTXT)
	mux.HandleFunc("/clear-txt", s.handleClearTXT)

	srv := httptest.NewUnstartedServer(mux)
	if ca != nil {
		srv.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{ca.issueTLSServerCert(t)},
		}
		srv.StartTLS()
	} else {
		srv.Start()
	}
	s.server = srv
	t.Cleanup(srv.Close)
	return s
}

func (s *testChallTestSrv) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.requiredHeader == "" {
		return true
	}
	if r.Header.Get(s.requiredHeader) != s.requiredValue {
		s.mu.Lock()
		s.authRejectCount++
		s.mu.Unlock()
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (s *testChallTestSrv) handleSetTXT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(w, r) {
		return
	}
	var req struct {
		Host  string `json:"host"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Host == "" || req.Value == "" {
		http.Error(w, "invalid set-txt payload", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.records[req.Host] = append(s.records[req.Host], req.Value)
	s.setCount++
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *testChallTestSrv) handleClearTXT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(w, r) {
		return
	}
	var req struct {
		Host  string `json:"host"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Host == "" {
		http.Error(w, "invalid clear-txt payload", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	if req.Value == "" {
		delete(s.records, req.Host)
	} else {
		existing := s.records[req.Host]
		kept := existing[:0]
		for _, v := range existing {
			if v != req.Value {
				kept = append(kept, v)
			}
		}
		if len(kept) == 0 {
			delete(s.records, req.Host)
		} else {
			s.records[req.Host] = kept
		}
	}
	s.clearCount++
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *testChallTestSrv) lookupTXT(fqdn string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.records[fqdn]...)
}

// testACMEServer implements a real RFC 8555 ACME v2 server verifying ES256 JWS signatures,
// single-use Replay-Nonces, POST-as-GET semantics, live HTTP-01 fetches, live DNS-01 lookups,
// CSR verification, and real X.509 certificate issuance.
type testACMEServer struct {
	server        *httptest.Server
	ca            *ephemeralCA
	http01BaseURL string
	challTestSrv  *testChallTestSrv

	mu                   sync.Mutex
	nonces               map[string]struct{}
	injectBadNonceRemain int
	badNonceReturned     int
	accounts             map[string]*testAccount
	orders               map[string]*testOrder
	authzs               map[string]*testAuthz
	challenges           map[string]*testChallenge
	certs                map[string][]byte
	idSeq                int
}

type testAccount struct {
	URL        string
	PubKey     *ecdsa.PublicKey
	Thumbprint string
	Contacts   []string
	Status     string
}

type testOrder struct {
	ID             string
	AccountURL     string
	Status         string
	Identifiers    []acme.Identifier
	AuthzIDs       []string
	CertID         string
	ProcessingPoll int
}

type testAuthz struct {
	ID            string
	OrderID       string
	AccountURL    string
	Identifier    acme.Identifier
	Wildcard      bool
	Status        string
	PendingStatus string
	PendingPolls  int
	ChallengeID   []string
}

type testChallenge struct {
	ID         string
	AuthzID    string
	AccountURL string
	Type       string
	Token      string
	Status     string
	Error      *acme.Problem
}

func newTestACMEServer(t *testing.T, ca *ephemeralCA, http01BaseURL string, challTestSrv *testChallTestSrv) *testACMEServer {
	t.Helper()
	a := &testACMEServer{
		ca:            ca,
		http01BaseURL: strings.TrimRight(http01BaseURL, "/"),
		challTestSrv:  challTestSrv,
		nonces:        make(map[string]struct{}),
		accounts:      make(map[string]*testAccount),
		orders:        make(map[string]*testOrder),
		authzs:        make(map[string]*testAuthz),
		challenges:    make(map[string]*testChallenge),
		certs:         make(map[string][]byte),
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(a.serveHTTP))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{ca.issueTLSServerCert(t)},
	}
	srv.StartTLS()
	a.server = srv
	t.Cleanup(srv.Close)
	return a
}

func (a *testACMEServer) directoryURL() string {
	return a.server.URL + "/dir"
}

func (a *testACMEServer) injectBadNonces(n int) {
	a.mu.Lock()
	a.injectBadNonceRemain = n
	a.mu.Unlock()
}

func (a *testACMEServer) badNonceCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.badNonceReturned
}

func (a *testACMEServer) mintNonceLocked() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	n := base64.RawURLEncoding.EncodeToString(b)
	a.nonces[n] = struct{}{}
	return n
}

func (a *testACMEServer) nextIDLocked(prefix string) string {
	a.idSeq++
	return fmt.Sprintf("%s-%d", prefix, a.idSeq)
}

func (a *testACMEServer) writeProblem(w http.ResponseWriter, status int, probType, detail string) {
	a.mu.Lock()
	nonce := a.mintNonceLocked()
	a.mu.Unlock()
	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(acme.Problem{
		Type:   probType,
		Detail: detail,
		Status: status,
	})
}

func (a *testACMEServer) writeJSON(w http.ResponseWriter, status int, v any, extraHeaders map[string]string) {
	a.mu.Lock()
	nonce := a.mintNonceLocked()
	a.mu.Unlock()
	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Content-Type", "application/json")
	for k, val := range extraHeaders {
		w.Header().Set(k, val)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *testACMEServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/dir" && r.Method == http.MethodGet:
		a.writeJSON(w, http.StatusOK, acme.Directory{
			NewNonce:   a.server.URL + "/nonce",
			NewAccount: a.server.URL + "/new-account",
			NewOrder:   a.server.URL + "/new-order",
		}, nil)
	case r.URL.Path == "/nonce" && (r.Method == http.MethodHead || r.Method == http.MethodGet):
		a.mu.Lock()
		nonce := a.mintNonceLocked()
		a.mu.Unlock()
		w.Header().Set("Replay-Nonce", nonce)
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
	case r.URL.Path == "/new-account" && r.Method == http.MethodPost:
		a.handleNewAccount(w, r)
	case r.URL.Path == "/new-order" && r.Method == http.MethodPost:
		a.handleNewOrder(w, r)
	case strings.HasPrefix(r.URL.Path, "/order/") && r.Method == http.MethodPost:
		a.handleGetOrder(w, r, strings.TrimPrefix(r.URL.Path, "/order/"))
	case strings.HasPrefix(r.URL.Path, "/authz/") && r.Method == http.MethodPost:
		a.handleGetAuthz(w, r, strings.TrimPrefix(r.URL.Path, "/authz/"))
	case strings.HasPrefix(r.URL.Path, "/chall/") && r.Method == http.MethodPost:
		a.handleRespondChallenge(w, r, strings.TrimPrefix(r.URL.Path, "/chall/"))
	case strings.HasPrefix(r.URL.Path, "/finalize/") && r.Method == http.MethodPost:
		a.handleFinalizeOrder(w, r, strings.TrimPrefix(r.URL.Path, "/finalize/"))
	case strings.HasPrefix(r.URL.Path, "/cert/") && r.Method == http.MethodPost:
		a.handleGetCert(w, r, strings.TrimPrefix(r.URL.Path, "/cert/"))
	default:
		a.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "unknown endpoint "+r.URL.Path)
	}
}

type verifiedJWS struct {
	account     *testAccount
	jwkPub      *ecdsa.PublicKey
	payload     []byte
	isPostAsGet bool
}

func (a *testACMEServer) verifyJWS(w http.ResponseWriter, r *http.Request, allowJWK bool) (*verifiedJWS, bool) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/jose+json") {
		a.writeProblem(w, http.StatusUnsupportedMediaType, "urn:ietf:params:acme:error:malformed", "expected application/jose+json")
		return nil, false
	}
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid JWS JSON")
		return nil, false
	}

	protBytes, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid protected base64")
		return nil, false
	}
	var prot struct {
		Alg   string `json:"alg"`
		Nonce string `json:"nonce"`
		URL   string `json:"url"`
		KID   string `json:"kid"`
		JWK   *struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"jwk"`
	}
	if err := json.Unmarshal(protBytes, &prot); err != nil {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid protected JSON")
		return nil, false
	}
	if prot.Alg != "ES256" {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badSignatureAlgorithm", "only ES256 supported")
		return nil, false
	}
	expectedURL := a.server.URL + r.URL.RequestURI()
	if prot.URL != expectedURL {
		a.writeProblem(w, http.StatusUnauthorized, "urn:ietf:params:acme:error:unauthorized", fmt.Sprintf("JWS url mismatch: got %s want %s", prot.URL, expectedURL))
		return nil, false
	}

	// Verify single-use nonce (and optional injected badNonce fault).
	a.mu.Lock()
	if a.injectBadNonceRemain > 0 {
		a.injectBadNonceRemain--
		a.badNonceReturned++
		delete(a.nonces, prot.Nonce)
		a.mu.Unlock()
		a.writeProblem(w, http.StatusBadRequest, acme.ErrorTypeBadNonce, "JWS has an invalid anti-replay nonce")
		return nil, false
	}
	if _, ok := a.nonces[prot.Nonce]; !ok {
		a.badNonceReturned++
		a.mu.Unlock()
		a.writeProblem(w, http.StatusBadRequest, acme.ErrorTypeBadNonce, "unknown or replayed nonce")
		return nil, false
	}
	delete(a.nonces, prot.Nonce)
	a.mu.Unlock()

	var pubKey *ecdsa.PublicKey
	var acct *testAccount
	if allowJWK {
		if prot.JWK == nil || prot.KID != "" {
			a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "newAccount requires jwk without kid")
			return nil, false
		}
		if prot.JWK.Kty != "EC" || prot.JWK.Crv != "P-256" {
			a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badPublicKey", "only EC P-256 JWK supported")
			return nil, false
		}
		xBytes, err1 := base64.RawURLEncoding.DecodeString(prot.JWK.X)
		yBytes, err2 := base64.RawURLEncoding.DecodeString(prot.JWK.Y)
		if err1 != nil || err2 != nil || len(xBytes) != 32 || len(yBytes) != 32 {
			a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badPublicKey", "invalid P-256 coordinates")
			return nil, false
		}
		pubKey = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
	} else {
		if prot.KID == "" || prot.JWK != nil {
			a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "authenticated request requires kid without jwk")
			return nil, false
		}
		a.mu.Lock()
		acct = a.accounts[prot.KID]
		a.mu.Unlock()
		if acct == nil {
			a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:accountDoesNotExist", "unknown account kid")
			return nil, false
		}
		pubKey = acct.PubKey
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil || len(sigBytes) != 64 {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "ES256 signature must be 64 raw bytes")
		return nil, false
	}
	rInt := new(big.Int).SetBytes(sigBytes[:32])
	sInt := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(env.Protected + "." + env.Payload))
	if !ecdsa.Verify(pubKey, digest[:], rInt, sInt) {
		a.writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", "JWS ES256 signature verification failed")
		return nil, false
	}

	var payload []byte
	isPostAsGet := env.Payload == ""
	if !isPostAsGet {
		payload, err = base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "invalid payload base64")
			return nil, false
		}
	}
	return &verifiedJWS{
		account:     acct,
		jwkPub:      pubKey,
		payload:     payload,
		isPostAsGet: isPostAsGet,
	}, true
}

func (a *testACMEServer) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	v, ok := a.verifyJWS(w, r, true)
	if !ok {
		return
	}
	var req struct {
		TermsOfServiceAgreed bool     `json:"termsOfServiceAgreed"`
		Contact              []string `json:"contact"`
	}
	if err := json.Unmarshal(v.payload, &req); err != nil || !req.TermsOfServiceAgreed {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "termsOfServiceAgreed must be true")
		return
	}

	tp, err := acme.JWKThumbprint(v.jwkPub)
	if err != nil {
		a.writeProblem(w, http.StatusInternalServerError, "urn:ietf:params:acme:error:serverInternal", err.Error())
		return
	}

	a.mu.Lock()
	for _, existing := range a.accounts {
		if existing.Thumbprint == tp {
			acct := *existing
			a.mu.Unlock()
			a.writeJSON(w, http.StatusOK, acme.Account{
				Status:  acct.Status,
				Contact: acct.Contacts,
			}, map[string]string{"Location": acct.URL})
			return
		}
	}
	acctID := a.nextIDLocked("acct")
	acctURL := a.server.URL + "/acct/" + acctID
	acct := &testAccount{
		URL:        acctURL,
		PubKey:     v.jwkPub,
		Thumbprint: tp,
		Contacts:   req.Contact,
		Status:     "valid",
	}
	a.accounts[acctURL] = acct
	a.mu.Unlock()

	a.writeJSON(w, http.StatusCreated, acme.Account{
		Status:  acct.Status,
		Contact: acct.Contacts,
	}, map[string]string{"Location": acctURL})
}

func (a *testACMEServer) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	v, ok := a.verifyJWS(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Identifiers []acme.Identifier `json:"identifiers"`
	}
	if err := json.Unmarshal(v.payload, &req); err != nil || len(req.Identifiers) == 0 {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "identifiers required")
		return
	}

	a.mu.Lock()
	orderID := a.nextIDLocked("order")
	order := &testOrder{
		ID:          orderID,
		AccountURL:  v.account.URL,
		Status:      "pending",
		Identifiers: req.Identifiers,
	}

	for _, id := range req.Identifiers {
		isWildcard := strings.HasPrefix(id.Value, "*.")
		authzVal := strings.TrimPrefix(id.Value, "*.")
		authzID := a.nextIDLocked("authz")
		authz := &testAuthz{
			ID:         authzID,
			OrderID:    orderID,
			AccountURL: v.account.URL,
			Identifier: acme.Identifier{Type: "dns", Value: authzVal},
			Wildcard:   isWildcard,
			Status:     "pending",
		}

		// Per RFC 8555 Section 8.3, wildcard authorizations ONLY offer dns-01.
		chalTypes := []string{acme.ChallengeTypeDNS01}
		if !isWildcard {
			chalTypes = append([]string{acme.ChallengeTypeHTTP01}, chalTypes...)
		}
		for _, ct := range chalTypes {
			tokBytes := make([]byte, 24)
			_, _ = rand.Read(tokBytes)
			chID := a.nextIDLocked("chall")
			ch := &testChallenge{
				ID:         chID,
				AuthzID:    authzID,
				AccountURL: v.account.URL,
				Type:       ct,
				Token:      hex.EncodeToString(tokBytes),
				Status:     "pending",
			}
			a.challenges[chID] = ch
			authz.ChallengeID = append(authz.ChallengeID, chID)
		}
		a.authzs[authzID] = authz
		order.AuthzIDs = append(order.AuthzIDs, authzID)
	}
	a.orders[orderID] = order
	respOrder := a.marshalOrderLocked(order)
	a.mu.Unlock()

	a.writeJSON(w, http.StatusCreated, respOrder, map[string]string{
		"Location": a.server.URL + "/order/" + orderID,
	})
}

func (a *testACMEServer) handleGetOrder(w http.ResponseWriter, r *http.Request, orderID string) {
	v, ok := a.verifyJWS(w, r, false)
	if !ok {
		return
	}
	if !v.isPostAsGet {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "order fetch must be POST-as-GET")
		return
	}

	a.mu.Lock()
	order := a.orders[orderID]
	if order == nil || order.AccountURL != v.account.URL {
		a.mu.Unlock()
		a.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "order not found")
		return
	}
	if order.Status == "processing" {
		order.ProcessingPoll++
		if order.ProcessingPoll >= 1 && order.CertID != "" {
			order.Status = "valid"
		}
	}
	respOrder := a.marshalOrderLocked(order)
	a.mu.Unlock()

	a.writeJSON(w, http.StatusOK, respOrder, nil)
}

func (a *testACMEServer) handleGetAuthz(w http.ResponseWriter, r *http.Request, authzID string) {
	v, ok := a.verifyJWS(w, r, false)
	if !ok {
		return
	}
	if !v.isPostAsGet {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "authz fetch must be POST-as-GET")
		return
	}

	a.mu.Lock()
	authz := a.authzs[authzID]
	if authz == nil || authz.AccountURL != v.account.URL {
		a.mu.Unlock()
		a.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "authz not found")
		return
	}
	if authz.PendingStatus != "" {
		if authz.PendingPolls > 0 {
			authz.PendingPolls--
		} else {
			authz.Status = authz.PendingStatus
			authz.PendingStatus = ""
			if authz.Status == "valid" {
				order := a.orders[authz.OrderID]
				allValid := true
				for _, aid := range order.AuthzIDs {
					if a.authzs[aid].Status != "valid" {
						allValid = false
						break
					}
				}
				if allValid {
					order.Status = "ready"
				}
			}
		}
	}
	resp := a.marshalAuthzLocked(authz)
	a.mu.Unlock()

	a.writeJSON(w, http.StatusOK, resp, nil)
}

func (a *testACMEServer) handleRespondChallenge(w http.ResponseWriter, r *http.Request, challID string) {
	v, ok := a.verifyJWS(w, r, false)
	if !ok {
		return
	}
	if v.isPostAsGet || strings.TrimSpace(string(v.payload)) != "{}" {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "challenge response must send {} payload")
		return
	}

	a.mu.Lock()
	ch := a.challenges[challID]
	if ch == nil || ch.AccountURL != v.account.URL {
		a.mu.Unlock()
		a.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "challenge not found")
		return
	}
	authz := a.authzs[ch.AuthzID]
	domain := authz.Identifier.Value
	chType := ch.Type
	token := ch.Token
	expectedKeyAuth := token + "." + v.account.Thumbprint
	a.mu.Unlock()

	// Perform REAL live challenge verification against HTTP-01 server or challtestsrv!
	var verifyErr error
	switch chType {
	case acme.ChallengeTypeHTTP01:
		verifyErr = a.verifyLiveHTTP01(token, expectedKeyAuth)
	case acme.ChallengeTypeDNS01:
		verifyErr = a.verifyLiveDNS01(domain, expectedKeyAuth)
	default:
		verifyErr = fmt.Errorf("unsupported challenge type %s", chType)
	}

	a.mu.Lock()
	if verifyErr == nil {
		ch.Status = "valid"
		// Transition through one "pending" authz poll before marking valid to exercise client polling.
		authz.PendingStatus = "valid"
		authz.PendingPolls = 1
	} else {
		ch.Status = "invalid"
		ch.Error = &acme.Problem{
			Type:   "urn:ietf:params:acme:error:unauthorized",
			Detail: verifyErr.Error(),
			Status: http.StatusForbidden,
		}
		authz.Status = "invalid"
		a.orders[authz.OrderID].Status = "invalid"
	}
	respCh := acme.Challenge{
		Type:   ch.Type,
		URL:    a.server.URL + "/chall/" + ch.ID,
		Status: ch.Status,
		Token:  ch.Token,
		Error:  ch.Error,
	}
	a.mu.Unlock()

	a.writeJSON(w, http.StatusOK, respCh, nil)
}

func (a *testACMEServer) verifyLiveHTTP01(token, expectedKeyAuth string) error {
	if a.http01BaseURL == "" {
		return errors.New("http-01 server not configured")
	}
	target := a.http01BaseURL + "/.well-known/acme-challenge/" + token
	resp, err := http.Get(target) //nolint:gosec // local httptest server
	if err != nil {
		return fmt.Errorf("http-01 GET failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("http-01 read body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http-01 GET returned status %d", resp.StatusCode)
	}
	if string(body) != expectedKeyAuth {
		return fmt.Errorf("http-01 key authorization mismatch: got %q, want %q", string(body), expectedKeyAuth)
	}
	return nil
}

func (a *testACMEServer) verifyLiveDNS01(domain, expectedKeyAuth string) error {
	if a.challTestSrv == nil {
		return errors.New("challtestsrv not configured")
	}
	fqdn, err := acme.DNS01RecordFQDN(domain)
	if err != nil {
		return err
	}
	expectedTXT := acme.DNS01RecordValue(expectedKeyAuth)
	values := a.challTestSrv.lookupTXT(fqdn)
	if !slices.Contains(values, expectedTXT) {
		return fmt.Errorf("dns-01 TXT mismatch for %s: got %v, want %q", fqdn, values, expectedTXT)
	}
	return nil
}

func (a *testACMEServer) handleFinalizeOrder(w http.ResponseWriter, r *http.Request, orderID string) {
	v, ok := a.verifyJWS(w, r, false)
	if !ok {
		return
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(v.payload, &req); err != nil || req.CSR == "" {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "missing csr")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "invalid csr base64")
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", "parse csr failed: "+err.Error())
		return
	}

	a.mu.Lock()
	order := a.orders[orderID]
	if order == nil || order.AccountURL != v.account.URL {
		a.mu.Unlock()
		a.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "order not found")
		return
	}
	if order.Status != "ready" {
		a.mu.Unlock()
		a.writeProblem(w, http.StatusForbidden, "urn:ietf:params:acme:error:orderNotReady", "order not ready")
		return
	}

	// Verify CSR DNSNames match ordered identifiers.
	ordered := make([]string, 0, len(order.Identifiers))
	for _, id := range order.Identifiers {
		ordered = append(ordered, strings.ToLower(id.Value))
	}
	csrNames := make([]string, 0, len(csr.DNSNames))
	for _, n := range csr.DNSNames {
		csrNames = append(csrNames, strings.ToLower(n))
	}
	slices.Sort(ordered)
	slices.Sort(csrNames)
	if !slices.Equal(ordered, csrNames) {
		a.mu.Unlock()
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", fmt.Sprintf("CSR DNSNames %v do not match order %v", csrNames, ordered))
		return
	}

	now := time.Now().UTC()
	fullchain, err := a.ca.signCSR(csr, now.Add(-5*time.Minute), now.Add(90*24*time.Hour))
	if err != nil {
		a.mu.Unlock()
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:badCSR", err.Error())
		return
	}

	certID := a.nextIDLocked("cert")
	a.certs[certID] = fullchain
	order.CertID = certID
	// Transition through "processing" so client exercises order-valid polling too.
	order.Status = "processing"
	respOrder := a.marshalOrderLocked(order)
	a.mu.Unlock()

	a.writeJSON(w, http.StatusOK, respOrder, nil)
}

func (a *testACMEServer) handleGetCert(w http.ResponseWriter, r *http.Request, certID string) {
	v, ok := a.verifyJWS(w, r, false)
	if !ok {
		return
	}
	if !v.isPostAsGet {
		a.writeProblem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "cert download must be POST-as-GET")
		return
	}

	a.mu.Lock()
	chain, exists := a.certs[certID]
	nonce := a.mintNonceLocked()
	a.mu.Unlock()
	if !exists {
		a.writeProblem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "cert not found")
		return
	}

	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(chain)
}

func (a *testACMEServer) marshalOrderLocked(o *testOrder) acme.Order {
	authzURLs := make([]string, 0, len(o.AuthzIDs))
	for _, aid := range o.AuthzIDs {
		authzURLs = append(authzURLs, a.server.URL+"/authz/"+aid)
	}
	out := acme.Order{
		Status:         o.Status,
		Identifiers:    o.Identifiers,
		Authorizations: authzURLs,
		Finalize:       a.server.URL + "/finalize/" + o.ID,
	}
	if o.Status == "valid" && o.CertID != "" {
		out.Certificate = a.server.URL + "/cert/" + o.CertID
	}
	return out
}

func (a *testACMEServer) marshalAuthzLocked(az *testAuthz) acme.Authorization {
	challs := make([]acme.Challenge, 0, len(az.ChallengeID))
	for _, cid := range az.ChallengeID {
		ch := a.challenges[cid]
		challs = append(challs, acme.Challenge{
			Type:   ch.Type,
			URL:    a.server.URL + "/chall/" + ch.ID,
			Status: ch.Status,
			Token:  ch.Token,
			Error:  ch.Error,
		})
	}
	return acme.Authorization{
		Identifier: az.Identifier,
		Status:     az.Status,
		Wildcard:   az.Wildcard,
		Challenges: challs,
	}
}

func TestObtainCertificate_HTTP01_WithBadNonceRecovery(t *testing.T) {
	ca := newEphemeralCA(t)
	webroot := t.TempDir()

	// Real HTTP server serving the HTTP-01 challenge webroot.
	http01Srv := httptest.NewServer(http.FileServer(http.Dir(webroot)))
	t.Cleanup(http01Srv.Close)

	acmeSrv := newTestACMEServer(t, ca, http01Srv.URL, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Verify TLS fails closed when custom RootCAPEM is NOT supplied.
	untrustedClient, err := acme.NewClient(acme.ClientConfig{
		DirectoryURL: acmeSrv.directoryURL(),
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient without CA: %v", err)
	}
	if _, err := untrustedClient.FetchDirectory(ctx); err == nil {
		t.Fatal("expected TLS failure without custom RootCAPEM, got nil")
	}

	// Build real ACME client trusting the ephemeral CA.
	client, err := acme.NewClient(acme.ClientConfig{
		DirectoryURL: acmeSrv.directoryURL(),
		RootCAPEM:    ca.certPEM,
		Contacts:     []string{"mailto:ops@example.test"},
		PollInterval: 5 * time.Millisecond,
		PollTimeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Inject a badNonce fault during EnsureAccount to verify automatic single retry!
	acmeSrv.injectBadNonces(1)
	acct, err := client.EnsureAccount(ctx)
	if err != nil {
		t.Fatalf("EnsureAccount with badNonce recovery failed: %v", err)
	}
	if acct.URL == "" || acct.Status != "valid" {
		t.Fatalf("unexpected account: %+v", acct)
	}
	if acmeSrv.badNonceCount() != 1 {
		t.Fatalf("expected 1 badNonce recovery during EnsureAccount, got %d", acmeSrv.badNonceCount())
	}

	solver, err := acme.NewHTTP01Solver(webroot)
	if err != nil {
		t.Fatalf("NewHTTP01Solver: %v", err)
	}

	// Inject another badNonce during ObtainCertificate (hits newOrder) and verify recovery!
	acmeSrv.injectBadNonces(1)
	bundle, err := client.ObtainCertificate(ctx, acme.OrderRequest{
		Domains:       []string{"app.example.test"},
		ChallengeType: acme.ChallengeTypeHTTP01,
		HTTP01Solver:  solver,
	})
	if err != nil {
		t.Fatalf("ObtainCertificate HTTP-01 failed: %v", err)
	}
	if acmeSrv.badNonceCount() != 2 {
		t.Fatalf("expected 2 total badNonce recoveries, got %d", acmeSrv.badNonceCount())
	}

	// Verify private key + fullchain pair load together and leaf verifies against ephemeral Root CA.
	if _, err := tls.X509KeyPair(bundle.FullchainPEM, bundle.PrivateKeyPEM); err != nil {
		t.Fatalf("tls.X509KeyPair failed: %v", err)
	}
	if _, err := bundle.Leaf.Verify(x509.VerifyOptions{
		DNSName: "app.example.test",
		Roots:   ca.pool,
	}); err != nil {
		t.Fatalf("leaf certificate verification against ephemeral Root CA failed: %v", err)
	}

	// Verify HTTP-01 challenge file was cleaned up from webroot.
	entries, err := os.ReadDir(solver.ChallengeDir())
	if err != nil {
		t.Fatalf("ReadDir challenge dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected challenge dir to be clean after issuance, found %d leftover files", len(entries))
	}

	// Verify persistent badNonce (> 1 consecutive failure) stops after a single retry and returns ErrBadNonce.
	acmeSrv.injectBadNonces(2)
	_, err = client.ObtainCertificate(ctx, acme.OrderRequest{
		Domains:       []string{"fail.example.test"},
		ChallengeType: acme.ChallengeTypeHTTP01,
		HTTP01Solver:  solver,
	})
	if !errors.Is(err, acme.ErrBadNonce) {
		t.Fatalf("expected ErrBadNonce on consecutive badNonce responses, got: %v", err)
	}
}

func TestObtainCertificate_DNS01_Wildcard_ChallTestSrv(t *testing.T) {
	ca := newEphemeralCA(t)
	const ephemeralToken = "ephemeral-challtestsrv-bearer-774411"

	challSrv := newTestChallTestSrv(t, ca, "Authorization", "Bearer "+ephemeralToken)
	acmeSrv := newTestACMEServer(t, ca, "", challSrv)

	dnsProvider, err := acme.NewWebhookDNSProvider(acme.WebhookDNSConfig{
		Endpoint:    challSrv.server.URL,
		BearerToken: ephemeralToken,
		RootCAPEM:   ca.certPEM,
	})
	if err != nil {
		t.Fatalf("NewWebhookDNSProvider: %v", err)
	}

	client, err := acme.NewClient(acme.ClientConfig{
		DirectoryURL: acmeSrv.directoryURL(),
		RootCAPEM:    ca.certPEM,
		PollInterval: 5 * time.Millisecond,
		PollTimeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Wildcard + apex order exercises DNS-01 auto-selection and _acme-challenge.example.test. normalization.
	bundle, err := client.ObtainCertificate(ctx, acme.OrderRequest{
		Domains:       []string{"*.example.test", "example.test"},
		DNS01Provider: dnsProvider,
	})
	if err != nil {
		t.Fatalf("ObtainCertificate wildcard DNS-01 failed: %v", err)
	}

	if _, err := tls.X509KeyPair(bundle.FullchainPEM, bundle.PrivateKeyPEM); err != nil {
		t.Fatalf("tls.X509KeyPair failed: %v", err)
	}
	for _, host := range []string{"sub.example.test", "api.example.test", "example.test"} {
		if _, err := bundle.Leaf.Verify(x509.VerifyOptions{
			DNSName: host,
			Roots:   ca.pool,
		}); err != nil {
			t.Fatalf("leaf cert failed verify for %s: %v", host, err)
		}
	}

	// Verify challtestsrv received matching /set-txt and /clear-txt calls and has 0 leftover records.
	challSrv.mu.Lock()
	setCount := challSrv.setCount
	clearCount := challSrv.clearCount
	leftover := len(challSrv.records)
	authRejects := challSrv.authRejectCount
	challSrv.mu.Unlock()

	if setCount != 2 || clearCount != 2 {
		t.Fatalf("expected 2 set-txt and 2 clear-txt calls, got set=%d clear=%d", setCount, clearCount)
	}
	if leftover != 0 {
		t.Fatalf("expected 0 leftover TXT records in challtestsrv, got %d", leftover)
	}
	if authRejects != 0 {
		t.Fatalf("expected 0 auth rejections, got %d", authRejects)
	}

	// Wildcard with HTTP-01 must be rejected cleanly before touching ACME server.
	solver, err := acme.NewHTTP01Solver(t.TempDir())
	if err != nil {
		t.Fatalf("NewHTTP01Solver: %v", err)
	}
	_, err = client.ObtainCertificate(ctx, acme.OrderRequest{
		Domains:       []string{"*.example.test"},
		ChallengeType: acme.ChallengeTypeHTTP01,
		HTTP01Solver:  solver,
	})
	if !errors.Is(err, acme.ErrUnsupportedChallenge) {
		t.Fatalf("expected ErrUnsupportedChallenge for wildcard HTTP-01, got: %v", err)
	}
}

func TestHTTP01_PathTraversalAndTokenValidation(t *testing.T) {
	webroot := t.TempDir()
	solver, err := acme.NewHTTP01Solver(webroot)
	if err != nil {
		t.Fatalf("NewHTTP01Solver: %v", err)
	}

	ctx := context.Background()
	badTokens := []string{
		"",
		"short123",
		"../etc/passwd123456",
		"../../escape-token-1234",
		"a/b/c/defghijklmnop",
		"validtoken123456/../x",
		"token\x00withnull12345",
		"token with spaces 123",
		"token\nnewline123456",
		`..\windows\traversal12`,
		strings.Repeat("a", 129),
		"invalid$char!1234567",
		"dot.not.allowed.12345",
	}

	for _, tok := range badTokens {
		if err := acme.ValidateToken(tok); !errors.Is(err, acme.ErrInvalidToken) {
			t.Errorf("ValidateToken(%q) = %v, want ErrInvalidToken", tok, err)
		}
		if err := solver.Present(ctx, "example.test", tok, "keyauth-value"); !errors.Is(err, acme.ErrInvalidToken) {
			t.Errorf("Present(%q) = %v, want ErrInvalidToken", tok, err)
		}
		if err := solver.CleanUp(ctx, "example.test", tok); !errors.Is(err, acme.ErrInvalidToken) {
			t.Errorf("CleanUp(%q) = %v, want ErrInvalidToken", tok, err)
		}
	}

	// Valid token must write atomically with exact 0644 mode and clean up cleanly.
	validToken := "Valid_Token-0123456789abcdef"
	keyAuth := validToken + ".thumbprintvalue"
	if err := solver.Present(ctx, "example.test", validToken, keyAuth); err != nil {
		t.Fatalf("Present valid token failed: %v", err)
	}

	chalPath, err := solver.ChallengePath(validToken)
	if err != nil {
		t.Fatalf("ChallengePath: %v", err)
	}
	info, err := os.Stat(chalPath)
	if err != nil {
		t.Fatalf("Stat challenge file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Fatalf("challenge file mode = %04o, want 0644", perm)
	}
	data, err := os.ReadFile(chalPath)
	if err != nil {
		t.Fatalf("ReadFile challenge file: %v", err)
	}
	if string(data) != keyAuth {
		t.Fatalf("challenge content = %q, want %q", string(data), keyAuth)
	}

	// Ensure no leftover .tmp files in challenge dir.
	entries, err := os.ReadDir(solver.ChallengeDir())
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != validToken {
		t.Fatalf("unexpected files in challenge dir: %v", entries)
	}

	if err := solver.CleanUp(ctx, "example.test", validToken); err != nil {
		t.Fatalf("CleanUp valid token failed: %v", err)
	}
	if _, err := os.Stat(chalPath); !os.IsNotExist(err) {
		t.Fatalf("expected challenge file to be deleted, stat err=%v", err)
	}
	// CleanUp must be idempotent when file already absent.
	if err := solver.CleanUp(ctx, "example.test", validToken); err != nil {
		t.Fatalf("idempotent CleanUp failed: %v", err)
	}
}

func TestWriteCertPairAtomic_ModesAndTraversalRejection(t *testing.T) {
	ca := newEphemeralCA(t)
	now := time.Now().UTC()
	keyPEM, fullchainPEM := ca.issueLeafCertPair(t, "app.example.test", now.Add(-time.Hour), now.Add(60*24*time.Hour))

	certDir := t.TempDir()

	badDomains := []string{
		"",
		".",
		"..",
		"../escape",
		"../../etc/shadow",
		"a/b",
		`a\b`,
		"example.test/../../tmp",
		"*.example.test",
		"bad\x00.test",
		"bad domain.test",
		"-leading.test",
		"trailing-.test",
		"evil;rm.test",
		"double..dot.test",
	}
	for _, dom := range badDomains {
		if err := acme.WriteCertPairAtomic(certDir, dom, keyPEM, fullchainPEM); !errors.Is(err, acme.ErrInvalidDomain) {
			t.Errorf("WriteCertPairAtomic(%q) = %v, want ErrInvalidDomain", dom, err)
		}
	}

	// Reject invalid PEM material before writing anything.
	if err := acme.WriteCertPairAtomic(certDir, "badpem.example.test", []byte("not-a-key"), fullchainPEM); err == nil {
		t.Fatal("expected error for invalid private key PEM")
	}
	if err := acme.WriteCertPairAtomic(certDir, "badpem.example.test", keyPEM, []byte("not-a-cert")); err == nil {
		t.Fatal("expected error for invalid fullchain PEM")
	}
	if _, err := os.Stat(filepath.Join(certDir, "badpem.example.test")); !os.IsNotExist(err) {
		t.Fatalf("expected no directory created for invalid PEM, stat err=%v", err)
	}

	// Write valid cert pair and verify exact 0600 / 0644 modes and zero temp leftovers.
	if err := acme.WriteCertPairAtomic(certDir, "app.example.test", keyPEM, fullchainPEM); err != nil {
		t.Fatalf("WriteCertPairAtomic failed: %v", err)
	}

	keyPath, chainPath, err := acme.CertPairPaths(certDir, "app.example.test")
	if err != nil {
		t.Fatalf("CertPairPaths: %v", err)
	}

	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("Stat privkey.pem: %v", err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("privkey.pem mode = %04o, want 0600", perm)
	}

	chainInfo, err := os.Stat(chainPath)
	if err != nil {
		t.Fatalf("Stat fullchain.pem: %v", err)
	}
	if perm := chainInfo.Mode().Perm(); perm != 0o644 {
		t.Fatalf("fullchain.pem mode = %04o, want 0644", perm)
	}

	entries, err := os.ReadDir(filepath.Dir(keyPath))
	if err != nil {
		t.Fatalf("ReadDir domain cert dir: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected exactly 2 files (privkey.pem, fullchain.pem), got %d", len(entries))
	}

	// Atomic renewal overwrite preserves exact modes and updates content.
	keyPEM2, fullchainPEM2 := ca.issueLeafCertPair(t, "app.example.test", now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if err := acme.WriteCertPairAtomic(certDir, "app.example.test", keyPEM2, fullchainPEM2); err != nil {
		t.Fatalf("atomic overwrite WriteCertPairAtomic failed: %v", err)
	}
	gotKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile privkey.pem: %v", err)
	}
	if !bytes.Equal(gotKey, keyPEM2) {
		t.Fatal("privkey.pem was not atomically replaced")
	}
	keyInfo2, _ := os.Stat(keyPath)
	if keyInfo2.Mode().Perm() != 0o600 {
		t.Fatalf("overwritten privkey.pem mode = %04o, want 0600", keyInfo2.Mode().Perm())
	}
}

func TestCertWatcher_ExpiryDetectionAndCallbacks(t *testing.T) {
	ca := newEphemeralCA(t)
	certDir := t.TempDir()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	// 1. Healthy cert: expires in 45 days (> 30d).
	kHealthy, cHealthy := ca.issueLeafCertPair(t, "healthy.example.test", now.Add(-24*time.Hour), now.Add(45*24*time.Hour))
	if err := acme.WriteCertPairAtomic(certDir, "healthy.example.test", kHealthy, cHealthy); err != nil {
		t.Fatalf("write healthy cert: %v", err)
	}

	// 2. Expiring cert: expires in 10 days (< 14d).
	kExpiring, cExpiring := ca.issueLeafCertPair(t, "expiring.example.test", now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour))
	if err := acme.WriteCertPairAtomic(certDir, "expiring.example.test", kExpiring, cExpiring); err != nil {
		t.Fatalf("write expiring cert: %v", err)
	}

	// 3. Already expired cert: expired 2 days ago.
	kExpired, cExpired := ca.issueLeafCertPair(t, "expired.example.test", now.Add(-92*24*time.Hour), now.Add(-2*24*time.Hour))
	if err := acme.WriteCertPairAtomic(certDir, "expired.example.test", kExpired, cExpired); err != nil {
		t.Fatalf("write expired cert: %v", err)
	}

	var mu sync.Mutex
	var flaggedByCallback []string
	watcher, err := acme.NewCertWatcher(acme.CertWatcherConfig{
		CertDirs: []string{certDir},
		Now:      func() time.Time { return now },
		Interval: 10 * time.Millisecond,
		OnExpiring: func(_ context.Context, st acme.CertStatus) error {
			mu.Lock()
			flaggedByCallback = append(flaggedByCallback, st.Domain)
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewCertWatcher: %v", err)
	}

	statuses, err := watcher.Scan(context.Background())
	if err != nil {
		t.Fatalf("CertWatcher.Scan: %v", err)
	}
	if len(statuses) != 3 {
		t.Fatalf("expected 3 scanned certs, got %d", len(statuses))
	}

	byDomain := make(map[string]acme.CertStatus, len(statuses))
	for _, st := range statuses {
		byDomain[st.Domain] = st
	}

	if st := byDomain["healthy.example.test"]; st.ExpiringSoon || st.Expired {
		t.Fatalf("healthy cert (> 30d) should not be flagged: %+v", st)
	} else if !st.NotAfter.Equal(now.Add(45 * 24 * time.Hour)) {
		t.Fatalf("healthy cert NotAfter = %v, want %v", st.NotAfter, now.Add(45*24*time.Hour))
	}
	if st := byDomain["expiring.example.test"]; !st.ExpiringSoon || st.Expired {
		t.Fatalf("expiring cert (< 14d) should be ExpiringSoon=true, Expired=false: %+v", st)
	} else if !st.NotAfter.Equal(now.Add(10 * 24 * time.Hour)) {
		t.Fatalf("expiring cert NotAfter = %v, want %v", st.NotAfter, now.Add(10*24*time.Hour))
	}
	if st := byDomain["expired.example.test"]; !st.ExpiringSoon || !st.Expired {
		t.Fatalf("expired cert should be ExpiringSoon=true, Expired=true: %+v", st)
	}

	slices.Sort(flaggedByCallback)
	wantCallback := []string{"expired.example.test", "expiring.example.test"}
	if !slices.Equal(flaggedByCallback, wantCallback) {
		t.Fatalf("OnExpiring invoked for %v, want %v", flaggedByCallback, wantCallback)
	}

	// Verify configurable RenewThreshold (60 days flags all 3 certs including the 45-day cert).
	var wideFlagged int
	wideWatcher, err := acme.NewCertWatcher(acme.CertWatcherConfig{
		CertDirs:       []string{certDir},
		RenewThreshold: 60 * 24 * time.Hour,
		Now:            func() time.Time { return now },
		OnExpiring: func(_ context.Context, _ acme.CertStatus) error {
			wideFlagged++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewCertWatcher (60d): %v", err)
	}
	if _, err := wideWatcher.Scan(context.Background()); err != nil {
		t.Fatalf("wideWatcher.Scan: %v", err)
	}
	if wideFlagged != 3 {
		t.Fatalf("expected 60d threshold to flag all 3 certs, got %d", wideFlagged)
	}

	// Verify Run executes cleanly and exits on context cancellation.
	runCtx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	if err := watcher.Run(runCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("watcher.Run = %v, want DeadlineExceeded", err)
	}
}

func TestWebhookDNSProvider_CredentialRedactionAndNoLeak(t *testing.T) {
	const bearerCanary = "ephemeral-bearer-canary-987654321"
	const headerCanary = "ephemeral-header-canary-123456789"

	// Hostile server that echoes back every auth credential in an HTTP 500 error body.
	hostileSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, "denied auth=%s custom=%s", r.Header.Get("Authorization"), r.Header.Get("X-DNS-Token"))
	}))
	t.Cleanup(hostileSrv.Close)

	bearerCfg := acme.WebhookDNSConfig{
		Endpoint:    hostileSrv.URL,
		BearerToken: bearerCanary,
	}
	bearerProv, err := acme.NewWebhookDNSProvider(bearerCfg)
	if err != nil {
		t.Fatalf("NewWebhookDNSProvider (bearer): %v", err)
	}

	headerCfg := acme.WebhookDNSConfig{
		Endpoint:        hostileSrv.URL,
		AuthHeaderName:  "X-DNS-Token",
		AuthHeaderValue: headerCanary,
	}
	headerProv, err := acme.NewWebhookDNSProvider(headerCfg)
	if err != nil {
		t.Fatalf("NewWebhookDNSProvider (header): %v", err)
	}

	// Check every string/format/JSON/slog output for both pointer and value receivers.
	var logBuf bytes.Buffer
	textLogger := slog.New(slog.NewTextHandler(&logBuf, nil))
	jsonLogger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	checkNoLeak := func(label, s, canary string) {
		t.Helper()
		if strings.Contains(s, canary) {
			t.Fatalf("SECURITY VIOLATION: %s leaked ephemeral credential! output=%q", label, s)
		}
	}

	var nilProv *acme.WebhookDNSProvider
	_ = fmt.Sprint(nilProv) // must not panic

	for _, tc := range []struct {
		name   string
		cfg    acme.WebhookDNSConfig
		prov   *acme.WebhookDNSProvider
		canary string
	}{
		{"bearer", bearerCfg, bearerProv, bearerCanary},
		{"header", headerCfg, headerProv, headerCanary},
	} {
		checkNoLeak(tc.name+" prov.String()", tc.prov.String(), tc.canary)
		checkNoLeak(tc.name+" prov.Redacted()", tc.prov.Redacted(), tc.canary)
		checkNoLeak(tc.name+" prov.GoString()", tc.prov.GoString(), tc.canary)
		checkNoLeak(tc.name+" fmt %v/%+v/%#v ptr", fmt.Sprintf("%v | %+v | %#v", tc.prov, tc.prov, tc.prov), tc.canary)
		checkNoLeak(tc.name+" fmt %v/%+v/%#v val", fmt.Sprintf("%v | %+v | %#v", *tc.prov, *tc.prov, *tc.prov), tc.canary)
		checkNoLeak(tc.name+" cfg fmt %v/%+v/%#v", fmt.Sprintf("%v | %+v | %#v | %s", tc.cfg, tc.cfg, tc.cfg, tc.cfg.Redacted()), tc.canary)

		b1, _ := json.Marshal(tc.prov)
		b2, _ := json.Marshal(*tc.prov)
		b3, _ := json.Marshal(tc.cfg)
		checkNoLeak(tc.name+" json.Marshal(ptr)", string(b1), tc.canary)
		checkNoLeak(tc.name+" json.Marshal(val)", string(b2), tc.canary)
		checkNoLeak(tc.name+" json.Marshal(cfg)", string(b3), tc.canary)

		logBuf.Reset()
		textLogger.Info("dns-provider", "ptr", tc.prov, "val", *tc.prov, "cfg", tc.cfg)
		jsonLogger.Info("dns-provider", "ptr", tc.prov, "val", *tc.prov, "cfg", tc.cfg)
		checkNoLeak(tc.name+" slog output", logBuf.String(), tc.canary)

		// Present & CleanUp errors against hostile echoing server must scrub credentials.
		err := tc.prov.Present(context.Background(), "_acme-challenge.example.test.", "txt-value-123")
		if err == nil {
			t.Fatalf("%s Present expected error from 500 server", tc.name)
		}
		checkNoLeak(tc.name+" Present error", err.Error(), tc.canary)
		if !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("%s Present error should contain [REDACTED] placeholder, got: %v", tc.name, err)
		}

		err = tc.prov.CleanUp(context.Background(), "_acme-challenge.example.test.", "txt-value-123")
		if err == nil {
			t.Fatalf("%s CleanUp expected error from 500 server", tc.name)
		}
		checkNoLeak(tc.name+" CleanUp error", err.Error(), tc.canary)
	}

	// Reject credentials embedded directly in Endpoint URL.
	if _, err := acme.NewWebhookDNSProvider(acme.WebhookDNSConfig{
		Endpoint: "https://user:secret@localhost:8055",
	}); !errors.Is(err, acme.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for URL-embedded credentials, got: %v", err)
	}
}

func TestDNS01Helpers(t *testing.T) {
	tests := []struct {
		domain string
		want   string
		err    bool
	}{
		{"example.com", "_acme-challenge.example.com.", false},
		{"*.example.com", "_acme-challenge.example.com.", false},
		{"*.Sub.Example.TEST", "_acme-challenge.sub.example.test.", false},
		{"app.example.test", "_acme-challenge.app.example.test.", false},
		{"../evil.com", "", true},
		{"*.*.example.com", "", true},
		{"*.com", "", true},
		{"", "", true},
	}
	for _, tc := range tests {
		got, err := acme.DNS01RecordFQDN(tc.domain)
		if tc.err {
			if !errors.Is(err, acme.ErrInvalidDomain) {
				t.Errorf("DNS01RecordFQDN(%q) err=%v, want ErrInvalidDomain", tc.domain, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("DNS01RecordFQDN(%q) = (%q, %v), want (%q, nil)", tc.domain, got, err, tc.want)
		}
	}

	// Verify RFC 8555 Section 8.4 base64url(SHA-256(keyAuth)) computation.
	keyAuth := "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.nP1L4xRgv-4WOi0Ha60xI4-v0gV3vJ2y8Z-7Y0P5_1s"
	sum := sha256.Sum256([]byte(keyAuth))
	wantVal := base64.RawURLEncoding.EncodeToString(sum[:])
	if got := acme.DNS01RecordValue(keyAuth); got != wantVal {
		t.Fatalf("DNS01RecordValue = %q, want %q", got, wantVal)
	}
}

func TestObtainCertificate_FailureCleansUpAndConcurrentOrders(t *testing.T) {
	ca := newEphemeralCA(t)

	// 1. Failing HTTP-01 server (404) must fail with ErrAuthorizationInvalid AND still clean up challenge file.
	failWebroot := t.TempDir()
	failHTTP := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(failHTTP.Close)

	failACME := newTestACMEServer(t, ca, failHTTP.URL, nil)
	failClient, err := acme.NewClient(acme.ClientConfig{
		DirectoryURL: failACME.directoryURL(),
		RootCAPEM:    ca.certPEM,
		PollInterval: 5 * time.Millisecond,
		PollTimeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	failSolver, err := acme.NewHTTP01Solver(failWebroot)
	if err != nil {
		t.Fatalf("NewHTTP01Solver: %v", err)
	}
	_, err = failClient.ObtainCertificate(context.Background(), acme.OrderRequest{
		Domains:       []string{"broken.example.test"},
		ChallengeType: acme.ChallengeTypeHTTP01,
		HTTP01Solver:  failSolver,
	})
	if !errors.Is(err, acme.ErrAuthorizationInvalid) {
		t.Fatalf("expected ErrAuthorizationInvalid on 404 HTTP-01 challenge, got: %v", err)
	}
	entries, err := os.ReadDir(failSolver.ChallengeDir())
	if err != nil {
		t.Fatalf("ReadDir fail challenge dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected challenge file cleaned up on failed authorization, found %d files", len(entries))
	}

	// 2. Concurrent ObtainCertificate calls on the same Client must be race-free.
	webroot := t.TempDir()
	okHTTP := httptest.NewServer(http.FileServer(http.Dir(webroot)))
	t.Cleanup(okHTTP.Close)

	okACME := newTestACMEServer(t, ca, okHTTP.URL, nil)
	client, err := acme.NewClient(acme.ClientConfig{
		DirectoryURL: okACME.directoryURL(),
		RootCAPEM:    ca.certPEM,
		PollInterval: 5 * time.Millisecond,
		PollTimeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	solver, err := acme.NewHTTP01Solver(webroot)
	if err != nil {
		t.Fatalf("NewHTTP01Solver: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for _, dom := range []string{"one.example.test", "two.example.test", "three.example.test"} {
		wg.Add(1)
		go func(domain string) {
			defer wg.Done()
			b, err := client.ObtainCertificate(context.Background(), acme.OrderRequest{
				Domains:      []string{domain},
				HTTP01Solver: solver,
			})
			if err != nil {
				errs <- err
				return
			}
			if _, err := b.Leaf.Verify(x509.VerifyOptions{DNSName: domain, Roots: ca.pool}); err != nil {
				errs <- err
			}
		}(dom)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ObtainCertificate failed: %v", err)
	}

	// 3. Reject symlinked domain directory in WriteCertPairAtomic.
	certDir := t.TempDir()
	escapeTarget := t.TempDir()
	if err := os.Symlink(escapeTarget, filepath.Join(certDir, "symlink.example.test")); err != nil {
		t.Fatalf("create test symlink: %v", err)
	}
	now := time.Now().UTC()
	keyPEM, chainPEM := ca.issueLeafCertPair(t, "symlink.example.test", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	if err := acme.WriteCertPairAtomic(certDir, "symlink.example.test", keyPEM, chainPEM); !errors.Is(err, acme.ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for symlinked domain cert dir, got: %v", err)
	}
}
