package acme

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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// LetsEncryptProductionDirectory is the Let's Encrypt production ACME v2 directory URL.
	LetsEncryptProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"
	// LetsEncryptStagingDirectory is the Let's Encrypt staging ACME v2 directory URL.
	LetsEncryptStagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	// DefaultPebbleDirectory is the default local Let's Encrypt Pebble ACME v2 directory URL.
	DefaultPebbleDirectory = "https://localhost:14000/dir"

	// ChallengeTypeHTTP01 identifies the RFC 8555 Section 8.3 HTTP-01 challenge.
	ChallengeTypeHTTP01 = "http-01"
	// ChallengeTypeDNS01 identifies the RFC 8555 Section 8.4 DNS-01 challenge.
	ChallengeTypeDNS01 = "dns-01"

	// ErrorTypeBadNonce is the RFC 8555 badNonce ACME problem type URN.
	ErrorTypeBadNonce = "urn:ietf:params:acme:error:badNonce"

	defaultPollInterval = 500 * time.Millisecond
	defaultPollTimeout  = 2 * time.Minute
	defaultUserAgent    = "hosting-panel-agent-acme/1.0"
	maxResponseBytes    = 4 << 20 // 4 MiB
	maxCachedNonces     = 16
	p256CoordBytes      = 32
)

var (
	// ErrInvalidConfig indicates invalid client or provider configuration.
	ErrInvalidConfig = errors.New("invalid acme configuration")
	// ErrInvalidDomain indicates a domain name failed strict RFC 1123 validation.
	ErrInvalidDomain = errors.New("invalid domain name")
	// ErrInvalidToken indicates a challenge token failed strict allowlist validation.
	ErrInvalidToken = errors.New("invalid acme challenge token")
	// ErrInvalidPath indicates an invalid or traversal-unsafe filesystem path.
	ErrInvalidPath = errors.New("invalid filesystem path")
	// ErrUnsupportedChallenge indicates the requested or available ACME challenge cannot be solved.
	ErrUnsupportedChallenge = errors.New("unsupported acme challenge")
	// ErrAuthorizationInvalid indicates an ACME authorization transitioned to a terminal non-valid state.
	ErrAuthorizationInvalid = errors.New("acme authorization invalid")
	// ErrOrderInvalid indicates an ACME order transitioned to an invalid state.
	ErrOrderInvalid = errors.New("acme order invalid")
	// ErrBadNonce indicates the ACME server rejected the anti-replay nonce.
	ErrBadNonce = errors.New("acme bad replay nonce")
	// ErrPollTimeout indicates polling an ACME resource exceeded the configured timeout.
	ErrPollTimeout = errors.New("acme poll timed out")

	dnsLabelRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// Problem represents an RFC 7807 / RFC 8555 ACME error problem document.
type Problem struct {
	Type        string       `json:"type"`
	Detail      string       `json:"detail"`
	Status      int          `json:"status"`
	Instance    string       `json:"instance,omitempty"`
	Subproblems []Subproblem `json:"subproblems,omitempty"`
}

// Subproblem describes a nested ACME problem item for a specific identifier.
type Subproblem struct {
	Type       string      `json:"type"`
	Detail     string      `json:"detail"`
	Identifier *Identifier `json:"identifier,omitempty"`
}

func (p *Problem) Error() string {
	if p == nil {
		return "acme problem"
	}
	if p.Detail != "" {
		return fmt.Sprintf("acme error %d (%s): %s", p.Status, p.Type, p.Detail)
	}
	return fmt.Sprintf("acme error %d (%s)", p.Status, p.Type)
}

// Is allows errors.Is(err, ErrBadNonce) matching against badNonce ACME problems.
func (p *Problem) Is(target error) bool {
	if p == nil {
		return false
	}
	if target == ErrBadNonce && p.Type == ErrorTypeBadNonce {
		return true
	}
	return false
}

// Directory describes the ACME v2 server resource directory (RFC 8555 Section 7.1.1).
type Directory struct {
	NewNonce   string         `json:"newNonce"`
	NewAccount string         `json:"newAccount"`
	NewOrder   string         `json:"newOrder"`
	RevokeCert string         `json:"revokeCert,omitempty"`
	KeyChange  string         `json:"keyChange,omitempty"`
	Meta       *DirectoryMeta `json:"meta,omitempty"`
}

// DirectoryMeta contains optional ACME directory metadata.
type DirectoryMeta struct {
	TermsOfService          string   `json:"termsOfService,omitempty"`
	Website                 string   `json:"website,omitempty"`
	CAAIdentities           []string `json:"caaIdentities,omitempty"`
	ExternalAccountRequired bool     `json:"externalAccountRequired,omitempty"`
}

// Account represents a registered ACME v2 account resource.
type Account struct {
	URL     string   `json:"-"`
	Status  string   `json:"status"`
	Contact []string `json:"contact,omitempty"`
	Orders  string   `json:"orders,omitempty"`
}

// Identifier represents an ACME identifier (e.g., {"type": "dns", "value": "example.com"}).
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Order represents an ACME v2 certificate order resource.
type Order struct {
	URL            string       `json:"-"`
	Status         string       `json:"status"`
	Expires        string       `json:"expires,omitempty"`
	Identifiers    []Identifier `json:"identifiers"`
	Authorizations []string     `json:"authorizations"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate,omitempty"`
	Error          *Problem     `json:"error,omitempty"`
}

// Authorization represents an ACME v2 authorization resource.
type Authorization struct {
	URL        string      `json:"-"`
	Identifier Identifier  `json:"identifier"`
	Status     string      `json:"status"`
	Expires    string      `json:"expires,omitempty"`
	Challenges []Challenge `json:"challenges"`
	Wildcard   bool        `json:"wildcard,omitempty"`
}

// Challenge represents a single ACME validation challenge within an authorization.
type Challenge struct {
	Type      string   `json:"type"`
	URL       string   `json:"url"`
	Status    string   `json:"status"`
	Token     string   `json:"token"`
	Validated string   `json:"validated,omitempty"`
	Error     *Problem `json:"error,omitempty"`
}

// ClientConfig configures a pure-stdlib RFC 8555 ACME v2 Client.
type ClientConfig struct {
	DirectoryURL string
	RootCAPEM    []byte
	HTTPClient   *http.Client
	AccountKey   *ecdsa.PrivateKey
	Contacts     []string
	UserAgent    string
	PollInterval time.Duration
	PollTimeout  time.Duration
}

// OrderRequest describes a certificate issuance request.
type OrderRequest struct {
	Domains       []string
	ChallengeType string
	HTTP01Solver  HTTP01ChallengeSolver
	DNS01Provider DNSChallengeProvider
	CertKey       *ecdsa.PrivateKey
}

// CertificateBundle holds the issued private key, full certificate chain PEM, and parsed leaf cert.
type CertificateBundle struct {
	Domains        []string
	OrderURL       string
	CertificateURL string
	PrivateKeyPEM  []byte
	FullchainPEM   []byte
	Leaf           *x509.Certificate
}

// Client is a pure Go stdlib RFC 8555 ACME v2 client supporting ES256 JWS,
// automatic Replay-Nonce tracking, single-retry badNonce recovery, and HTTP-01/DNS-01 orders.
type Client struct {
	directoryURL string
	httpClient   *http.Client
	userAgent    string
	contacts     []string
	pollInterval time.Duration
	pollTimeout  time.Duration

	dirMu sync.Mutex
	dir   *Directory

	nonceMu sync.Mutex
	nonces  []string

	acctMu     sync.RWMutex
	accountKey *ecdsa.PrivateKey
	accountURL string
	account    *Account
}

// NewClient constructs a validated RFC 8555 ACME v2 client.
func NewClient(cfg ClientConfig) (*Client, error) {
	if strings.TrimSpace(cfg.DirectoryURL) == "" {
		return nil, fmt.Errorf("%w: directory URL is required", ErrInvalidConfig)
	}
	u, err := url.Parse(cfg.DirectoryURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid directory URL %q", ErrInvalidConfig, cfg.DirectoryURL)
	}
	if cfg.AccountKey != nil && cfg.AccountKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: account key must use ECDSA P-256 for ES256 JWS", ErrInvalidConfig)
	}

	httpClient, err := buildHTTPClient(cfg.HTTPClient, cfg.RootCAPEM, 30*time.Second)
	if err != nil {
		return nil, err
	}

	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	pollTimeout := cfg.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = defaultPollTimeout
	}
	ua := cfg.UserAgent
	if ua == "" {
		ua = defaultUserAgent
	}

	var contacts []string
	if len(cfg.Contacts) > 0 {
		contacts = append([]string(nil), cfg.Contacts...)
	}

	return &Client{
		directoryURL: cfg.DirectoryURL,
		httpClient:   httpClient,
		userAgent:    ua,
		contacts:     contacts,
		pollInterval: pollInterval,
		pollTimeout:  pollTimeout,
		accountKey:   cfg.AccountKey,
	}, nil
}

// AccountKey returns the client's ECDSA P-256 account key, if initialized.
func (c *Client) AccountKey() *ecdsa.PrivateKey {
	c.acctMu.RLock()
	defer c.acctMu.RUnlock()
	return c.accountKey
}

// AccountURL returns the registered ACME account URL (kid), if initialized.
func (c *Client) AccountURL() string {
	c.acctMu.RLock()
	defer c.acctMu.RUnlock()
	return c.accountURL
}

// FetchDirectory fetches and caches the ACME server directory document.
func (c *Client) FetchDirectory(ctx context.Context) (*Directory, error) {
	c.dirMu.Lock()
	if c.dir != nil {
		d := *c.dir
		c.dirMu.Unlock()
		return &d, nil
	}
	c.dirMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.directoryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build directory request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch acme directory: %w", err)
	}
	defer resp.Body.Close()

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read acme directory: %w", err)
	}
	c.saveNonce(resp)

	if resp.StatusCode != http.StatusOK {
		return nil, parseProblem(resp.StatusCode, body)
	}

	var dir Directory
	if err := json.Unmarshal(body, &dir); err != nil {
		return nil, fmt.Errorf("decode acme directory: %w", err)
	}
	if dir.NewNonce == "" || dir.NewAccount == "" || dir.NewOrder == "" {
		return nil, fmt.Errorf("%w: acme directory missing required endpoints", ErrInvalidConfig)
	}

	c.dirMu.Lock()
	c.dir = &dir
	c.dirMu.Unlock()

	cp := dir
	return &cp, nil
}

// EnsureAccount registers a new ACME account (or looks up an existing one for the account key)
// using ES256 JWS signed with the embedded public JWK.
func (c *Client) EnsureAccount(ctx context.Context, contacts ...string) (*Account, error) {
	dir, err := c.FetchDirectory(ctx)
	if err != nil {
		return nil, err
	}

	c.acctMu.Lock()
	if c.accountKey == nil {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			c.acctMu.Unlock()
			return nil, fmt.Errorf("generate acme account key: %w", err)
		}
		c.accountKey = key
	}
	if c.accountURL != "" && c.account != nil && len(contacts) == 0 {
		acct := *c.account
		acct.Contact = append([]string(nil), c.account.Contact...)
		c.acctMu.Unlock()
		return &acct, nil
	}
	c.acctMu.Unlock()

	useContacts := contacts
	if len(useContacts) == 0 {
		useContacts = c.contacts
	}

	payload := struct {
		TermsOfServiceAgreed bool     `json:"termsOfServiceAgreed"`
		Contact              []string `json:"contact,omitempty"`
	}{
		TermsOfServiceAgreed: true,
		Contact:              useContacts,
	}

	resp, err := c.postJWS(ctx, dir.NewAccount, payload, true, "application/json")
	if err != nil {
		return nil, fmt.Errorf("acme newAccount: %w", err)
	}
	if resp.statusCode != http.StatusOK && resp.statusCode != http.StatusCreated {
		return nil, parseProblem(resp.statusCode, resp.body)
	}

	acctURL := strings.TrimSpace(resp.header.Get("Location"))
	if acctURL == "" {
		return nil, errors.New("acme newAccount response missing Location header")
	}

	var acct Account
	if len(resp.body) > 0 {
		if err := json.Unmarshal(resp.body, &acct); err != nil {
			return nil, fmt.Errorf("decode acme account: %w", err)
		}
	}
	acct.URL = acctURL
	if acct.Status != "" && acct.Status != "valid" {
		return nil, fmt.Errorf("acme account status is %q, expected valid", acct.Status)
	}

	c.acctMu.Lock()
	c.accountURL = acctURL
	c.account = &acct
	c.acctMu.Unlock()

	cp := acct
	cp.Contact = append([]string(nil), acct.Contact...)
	return &cp, nil
}

// ObtainCertificate executes the complete RFC 8555 certificate order lifecycle:
// create order -> fetch authorizations -> solve HTTP-01/DNS-01 -> respond ->
// poll authorizations & order until ready -> generate ECDSA P-256 key & CSR ->
// finalize order -> poll until valid -> download fullchain PEM.
func (c *Client) ObtainCertificate(ctx context.Context, req OrderRequest) (*CertificateBundle, error) {
	domains, hasWildcard, err := normalizeAndValidateOrderDomains(req.Domains)
	if err != nil {
		return nil, err
	}

	challengeType, err := resolveChallengeType(req, hasWildcard)
	if err != nil {
		return nil, err
	}

	if req.CertKey != nil && req.CertKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: certificate key must use ECDSA P-256", ErrInvalidConfig)
	}

	dir, err := c.FetchDirectory(ctx)
	if err != nil {
		return nil, err
	}

	if c.AccountURL() == "" {
		if _, err := c.EnsureAccount(ctx); err != nil {
			return nil, err
		}
	}

	thumbprint, err := JWKThumbprint(&c.AccountKey().PublicKey)
	if err != nil {
		return nil, fmt.Errorf("compute jwk thumbprint: %w", err)
	}

	// 1. Create ACME order.
	identifiers := make([]Identifier, 0, len(domains))
	for _, d := range domains {
		identifiers = append(identifiers, Identifier{Type: "dns", Value: d})
	}
	orderReq := struct {
		Identifiers []Identifier `json:"identifiers"`
	}{Identifiers: identifiers}

	orderResp, err := c.postJWS(ctx, dir.NewOrder, orderReq, false, "application/json")
	if err != nil {
		return nil, fmt.Errorf("create acme order: %w", err)
	}
	if orderResp.statusCode != http.StatusCreated && orderResp.statusCode != http.StatusOK {
		return nil, parseProblem(orderResp.statusCode, orderResp.body)
	}
	orderURL := strings.TrimSpace(orderResp.header.Get("Location"))
	if orderURL == "" {
		return nil, errors.New("acme newOrder response missing Location header")
	}

	var order Order
	if err := json.Unmarshal(orderResp.body, &order); err != nil {
		return nil, fmt.Errorf("decode acme order: %w", err)
	}
	order.URL = orderURL

	// 2. Fetch and fulfill every authorization.
	for _, authzURL := range order.Authorizations {
		if err := c.fulfillAuthorization(ctx, authzURL, challengeType, thumbprint, req); err != nil {
			return nil, err
		}
	}

	// 3. Poll order until "ready" (or already "valid").
	order, err = c.pollOrderUntil(ctx, orderURL, "ready", "valid")
	if err != nil {
		return nil, err
	}

	// 4. Generate ECDSA P-256 certificate private key and X.509 CSR.
	certKey := req.CertKey
	if certKey == nil {
		certKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate certificate private key: %w", err)
		}
	}
	csrDER, err := createCSR(certKey, domains)
	if err != nil {
		return nil, fmt.Errorf("create certificate signing request: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return nil, fmt.Errorf("marshal certificate private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	// 5. Finalize order if still ready.
	if order.Status == "ready" {
		if order.Finalize == "" {
			return nil, errors.New("acme order missing finalize URL")
		}
		finalizePayload := struct {
			CSR string `json:"csr"`
		}{CSR: base64.RawURLEncoding.EncodeToString(csrDER)}

		finResp, err := c.postJWS(ctx, order.Finalize, finalizePayload, false, "application/json")
		if err != nil {
			return nil, fmt.Errorf("finalize acme order: %w", err)
		}
		if finResp.statusCode != http.StatusOK && finResp.statusCode != http.StatusCreated {
			return nil, parseProblem(finResp.statusCode, finResp.body)
		}
		if len(finResp.body) > 0 {
			if err := json.Unmarshal(finResp.body, &order); err != nil {
				return nil, fmt.Errorf("decode finalized order: %w", err)
			}
			order.URL = orderURL
		}
	}

	// 6. Poll order until "valid".
	if order.Status != "valid" || order.Certificate == "" {
		order, err = c.pollOrderUntil(ctx, orderURL, "valid")
		if err != nil {
			return nil, err
		}
	}
	if order.Certificate == "" {
		return nil, errors.New("valid acme order missing certificate URL")
	}

	// 7. Download fullchain PEM via POST-as-GET.
	certResp, err := c.postJWS(ctx, order.Certificate, nil, false, "application/pem-certificate-chain")
	if err != nil {
		return nil, fmt.Errorf("download certificate chain: %w", err)
	}
	if certResp.statusCode != http.StatusOK {
		return nil, parseProblem(certResp.statusCode, certResp.body)
	}

	leaf, err := parseLeafCertificatePEM(certResp.body)
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate chain: %w", err)
	}

	return &CertificateBundle{
		Domains:        domains,
		OrderURL:       orderURL,
		CertificateURL: order.Certificate,
		PrivateKeyPEM:  keyPEM,
		FullchainPEM:   certResp.body,
		Leaf:           leaf,
	}, nil
}

func (c *Client) fulfillAuthorization(ctx context.Context, authzURL, challengeType, thumbprint string, req OrderRequest) error {
	authz, _, err := c.fetchAuthorization(ctx, authzURL)
	if err != nil {
		return fmt.Errorf("fetch authorization %s: %w", authzURL, err)
	}
	if authz.Status == "valid" {
		return nil
	}
	if authz.Status != "pending" {
		return fmt.Errorf("%w: authorization for %q has status %q", ErrAuthorizationInvalid, authz.Identifier.Value, authz.Status)
	}

	var ch *Challenge
	for i := range authz.Challenges {
		if authz.Challenges[i].Type == challengeType {
			ch = &authz.Challenges[i]
			break
		}
	}
	if ch == nil {
		return fmt.Errorf("%w: authorization for %q does not offer %q challenge", ErrUnsupportedChallenge, authz.Identifier.Value, challengeType)
	}
	if err := ValidateToken(ch.Token); err != nil {
		return fmt.Errorf("acme server returned unsafe challenge token: %w", err)
	}

	keyAuth := ch.Token + "." + thumbprint

	var cleanupFn func()
	switch challengeType {
	case ChallengeTypeHTTP01:
		if err := req.HTTP01Solver.Present(ctx, authz.Identifier.Value, ch.Token, keyAuth); err != nil {
			return fmt.Errorf("present http-01 challenge for %q: %w", authz.Identifier.Value, err)
		}
		cleanupFn = func() {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_ = req.HTTP01Solver.CleanUp(cleanCtx, authz.Identifier.Value, ch.Token)
		}
	case ChallengeTypeDNS01:
		fqdn, err := DNS01RecordFQDN(authz.Identifier.Value)
		if err != nil {
			return fmt.Errorf("compute dns-01 fqdn for %q: %w", authz.Identifier.Value, err)
		}
		txtVal := DNS01RecordValue(keyAuth)
		if err := req.DNS01Provider.Present(ctx, fqdn, txtVal); err != nil {
			return fmt.Errorf("present dns-01 challenge for %q: %w", authz.Identifier.Value, err)
		}
		cleanupFn = func() {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_ = req.DNS01Provider.CleanUp(cleanCtx, fqdn, txtVal)
		}
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedChallenge, challengeType)
	}
	defer cleanupFn()

	// Respond to challenge with empty JSON object "{}" (RFC 8555 Section 7.5.1).
	chResp, err := c.postJWS(ctx, ch.URL, struct{}{}, false, "application/json")
	if err != nil {
		return fmt.Errorf("respond to %s challenge for %q: %w", challengeType, authz.Identifier.Value, err)
	}
	if chResp.statusCode != http.StatusOK && chResp.statusCode != http.StatusAccepted {
		return parseProblem(chResp.statusCode, chResp.body)
	}

	// Poll authorization until valid or terminal failure.
	deadline := time.Now().Add(c.pollTimeout)
	for {
		cur, retryAfter, err := c.fetchAuthorization(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("poll authorization for %q: %w", authz.Identifier.Value, err)
		}
		switch cur.Status {
		case "valid":
			return nil
		case "pending":
			if err := c.sleepPoll(ctx, deadline, retryAfter); err != nil {
				return fmt.Errorf("poll authorization for %q: %w", authz.Identifier.Value, err)
			}
		default:
			var detail string
			for _, cc := range cur.Challenges {
				if cc.Type == challengeType && cc.Error != nil {
					detail = cc.Error.Error()
					break
				}
			}
			if detail != "" {
				return fmt.Errorf("%w: authorization for %q is %q (%s)", ErrAuthorizationInvalid, authz.Identifier.Value, cur.Status, detail)
			}
			return fmt.Errorf("%w: authorization for %q is %q", ErrAuthorizationInvalid, authz.Identifier.Value, cur.Status)
		}
	}
}

func (c *Client) fetchAuthorization(ctx context.Context, authzURL string) (Authorization, time.Duration, error) {
	resp, err := c.postJWS(ctx, authzURL, nil, false, "application/json")
	if err != nil {
		return Authorization{}, 0, err
	}
	if resp.statusCode != http.StatusOK {
		return Authorization{}, 0, parseProblem(resp.statusCode, resp.body)
	}
	var authz Authorization
	if err := json.Unmarshal(resp.body, &authz); err != nil {
		return Authorization{}, 0, fmt.Errorf("decode authorization: %w", err)
	}
	authz.URL = authzURL
	return authz, parseRetryAfter(resp.header.Get("Retry-After")), nil
}

func (c *Client) pollOrderUntil(ctx context.Context, orderURL string, targetStatuses ...string) (Order, error) {
	deadline := time.Now().Add(c.pollTimeout)
	for {
		resp, err := c.postJWS(ctx, orderURL, nil, false, "application/json")
		if err != nil {
			return Order{}, fmt.Errorf("poll acme order: %w", err)
		}
		if resp.statusCode != http.StatusOK {
			return Order{}, parseProblem(resp.statusCode, resp.body)
		}
		var order Order
		if err := json.Unmarshal(resp.body, &order); err != nil {
			return Order{}, fmt.Errorf("decode polled order: %w", err)
		}
		order.URL = orderURL

		for _, target := range targetStatuses {
			if order.Status == target {
				return order, nil
			}
		}
		if order.Status == "invalid" {
			if order.Error != nil {
				return Order{}, fmt.Errorf("%w: %s", ErrOrderInvalid, order.Error.Error())
			}
			return Order{}, fmt.Errorf("%w: order status is invalid", ErrOrderInvalid)
		}

		retryAfter := parseRetryAfter(resp.header.Get("Retry-After"))
		if err := c.sleepPoll(ctx, deadline, retryAfter); err != nil {
			return Order{}, fmt.Errorf("poll acme order (last status %q): %w", order.Status, err)
		}
	}
}

func (c *Client) sleepPoll(ctx context.Context, deadline time.Time, retryAfter time.Duration) error {
	now := time.Now()
	if !now.Before(deadline) {
		return ErrPollTimeout
	}
	wait := c.pollInterval
	if retryAfter > 0 {
		wait = retryAfter
	}
	if rem := deadline.Sub(now); wait > rem {
		wait = rem
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type jwsResponse struct {
	statusCode int
	header     http.Header
	body       []byte
}

func (c *Client) postJWS(ctx context.Context, targetURL string, payload any, useJWK bool, accept string) (*jwsResponse, error) {
	c.acctMu.RLock()
	key := c.accountKey
	kid := c.accountURL
	c.acctMu.RUnlock()

	if key == nil {
		return nil, fmt.Errorf("%w: account key is not initialized", ErrInvalidConfig)
	}
	if !useJWK && kid == "" {
		return nil, fmt.Errorf("%w: account URL (kid) is not initialized", ErrInvalidConfig)
	}

	var payloadB64 string
	if payload != nil {
		payloadJSON, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal jws payload: %w", err)
		}
		payloadB64 = base64.RawURLEncoding.EncodeToString(payloadJSON)
	}

	// Up to 2 attempts: initial request + single automatic retry on badNonce (RFC 8555 Section 6.5).
	for attempt := 0; attempt < 2; attempt++ {
		nonce, err := c.popNonce(ctx)
		if err != nil {
			return nil, fmt.Errorf("obtain acme replay nonce: %w", err)
		}

		bodyBytes, err := signJWS(key, kid, useJWK, nonce, targetURL, payloadB64)
		if err != nil {
			return nil, fmt.Errorf("sign acme jws: %w", err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, fmt.Errorf("build acme request: %w", err)
		}
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("User-Agent", c.userAgent)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("acme POST %s: %w", targetURL, err)
		}
		respBody, readErr := readBoundedBody(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			c.saveNonce(resp)
			return nil, fmt.Errorf("read acme response: %w", readErr)
		}

		if resp.StatusCode >= 400 {
			prob := parseProblem(resp.StatusCode, respBody)
			if errors.Is(prob, ErrBadNonce) {
				// Discard any cached stale nonces before saving the fresh nonce from the error response.
				c.clearNonces()
				c.saveNonce(resp)
				if attempt == 0 {
					continue
				}
				return nil, prob
			}
			c.saveNonce(resp)
			return nil, prob
		}
		c.saveNonce(resp)

		return &jwsResponse{
			statusCode: resp.StatusCode,
			header:     resp.Header,
			body:       respBody,
		}, nil
	}

	return nil, ErrBadNonce
}

func (c *Client) popNonce(ctx context.Context) (string, error) {
	c.nonceMu.Lock()
	if n := len(c.nonces); n > 0 {
		nonce := c.nonces[n-1]
		c.nonces = c.nonces[:n-1]
		c.nonceMu.Unlock()
		return nonce, nil
	}
	c.nonceMu.Unlock()

	dir, err := c.FetchDirectory(ctx)
	if err != nil {
		return "", err
	}

	nonce, err := c.fetchFreshNonce(ctx, dir.NewNonce, http.MethodHead)
	if err == nil && nonce != "" {
		return nonce, nil
	}
	return c.fetchFreshNonce(ctx, dir.NewNonce, http.MethodGet)
}

func (c *Client) fetchFreshNonce(ctx context.Context, newNonceURL, method string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, method, newNonceURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("newNonce %s returned status %d", method, resp.StatusCode)
	}
	nonce := strings.TrimSpace(resp.Header.Get("Replay-Nonce"))
	if nonce == "" {
		return "", errors.New("newNonce response missing Replay-Nonce header")
	}
	return nonce, nil
}

func (c *Client) clearNonces() {
	c.nonceMu.Lock()
	c.nonces = c.nonces[:0]
	c.nonceMu.Unlock()
}

func (c *Client) saveNonce(resp *http.Response) {
	if resp == nil {
		return
	}
	nonce := strings.TrimSpace(resp.Header.Get("Replay-Nonce"))
	if nonce == "" {
		return
	}
	c.nonceMu.Lock()
	if len(c.nonces) < maxCachedNonces {
		c.nonces = append(c.nonces, nonce)
	} else {
		c.nonces[len(c.nonces)-1] = nonce
	}
	c.nonceMu.Unlock()
}

type ecJWK struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func encodeECJWK(pub *ecdsa.PublicKey) (ecJWK, error) {
	if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
		return ecJWK{}, fmt.Errorf("%w: public key must be ECDSA P-256", ErrInvalidConfig)
	}
	xBuf := make([]byte, p256CoordBytes)
	yBuf := make([]byte, p256CoordBytes)
	pub.X.FillBytes(xBuf)
	pub.Y.FillBytes(yBuf)
	return ecJWK{
		Crv: "P-256",
		Kty: "EC",
		X:   base64.RawURLEncoding.EncodeToString(xBuf),
		Y:   base64.RawURLEncoding.EncodeToString(yBuf),
	}, nil
}

// JWKThumbprint computes the RFC 7638 SHA-256 JWK thumbprint for an ECDSA P-256 public key.
func JWKThumbprint(pub *ecdsa.PublicKey) (string, error) {
	jwk, err := encodeECJWK(pub)
	if err != nil {
		return "", err
	}
	// Struct fields are ordered canonically: crv, kty, x, y (RFC 7638 Section 3.2).
	raw, err := json.Marshal(jwk)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// KeyAuthorization computes RFC 8555 Section 8.1 key authorization "<token>.<thumbprint>".
func KeyAuthorization(pub *ecdsa.PublicKey, token string) (string, error) {
	if err := ValidateToken(token); err != nil {
		return "", err
	}
	tp, err := JWKThumbprint(pub)
	if err != nil {
		return "", err
	}
	return token + "." + tp, nil
}

func signJWS(key *ecdsa.PrivateKey, kid string, useJWK bool, nonce, targetURL, payloadB64 string) ([]byte, error) {
	type protectedHeader struct {
		Alg   string `json:"alg"`
		Nonce string `json:"nonce"`
		URL   string `json:"url"`
		JWK   *ecJWK `json:"jwk,omitempty"`
		KID   string `json:"kid,omitempty"`
	}
	hdr := protectedHeader{
		Alg:   "ES256",
		Nonce: nonce,
		URL:   targetURL,
	}
	if useJWK {
		jwk, err := encodeECJWK(&key.PublicKey)
		if err != nil {
			return nil, err
		}
		hdr.JWK = &jwk
	} else {
		hdr.KID = kid
	}

	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	protectedB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)

	signingInput := protectedB64 + "." + payloadB64
	digest := sha256.Sum256([]byte(signingInput))

	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	// RFC 7515 / RFC 7518 Section 3.4: ES256 signature is fixed-width 64-byte R || S.
	sig := make([]byte, p256CoordBytes*2)
	r.FillBytes(sig[:p256CoordBytes])
	s.FillBytes(sig[p256CoordBytes:])

	envelope := struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{
		Protected: protectedB64,
		Payload:   payloadB64,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	}
	return json.Marshal(envelope)
}

func createCSR(key *ecdsa.PrivateKey, domains []string) ([]byte, error) {
	tmpl := &x509.CertificateRequest{
		DNSNames: domains,
	}
	if len(domains) > 0 && len(domains[0]) <= 64 {
		tmpl.Subject = pkix.Name{CommonName: domains[0]}
	}
	return x509.CreateCertificateRequest(rand.Reader, tmpl, key)
}

func parseLeafCertificatePEM(chainPEM []byte) (*x509.Certificate, error) {
	rest := chainPEM
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse leaf x509 certificate: %w", err)
			}
			return cert, nil
		}
	}
	return nil, errors.New("certificate chain PEM does not contain a CERTIFICATE block")
}

func parseProblem(statusCode int, body []byte) error {
	var prob Problem
	if err := json.Unmarshal(body, &prob); err == nil && (prob.Type != "" || prob.Detail != "") {
		if prob.Status == 0 {
			prob.Status = statusCode
		}
		return &prob
	}
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 256 {
		snippet = snippet[:256] + "..."
	}
	return &Problem{
		Type:   "about:blank",
		Detail: snippet,
		Status: statusCode,
	}
}

func parseRetryAfter(header string) time.Duration {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0
	}
	if secs, err := strconv.Atoi(header); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(header); err == nil {
		d := time.Until(t)
		if d > 0 {
			return d
		}
	}
	return 0
}

func readBoundedBody(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("acme response body exceeds size limit")
	}
	return data, nil
}

func buildHTTPClient(base *http.Client, rootCAPEM []byte, timeout time.Duration) (*http.Client, error) {
	var pool *x509.CertPool
	if len(rootCAPEM) > 0 {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rootCAPEM) {
			return nil, fmt.Errorf("%w: failed to parse custom Root CA PEM", ErrInvalidConfig)
		}
	}

	if base == nil {
		tr := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		}
		return &http.Client{
			Transport: tr,
			Timeout:   timeout,
		}, nil
	}

	cloned := *base
	if pool != nil {
		var tr *http.Transport
		if base.Transport == nil {
			tr = http.DefaultTransport.(*http.Transport).Clone()
		} else if existing, ok := base.Transport.(*http.Transport); ok {
			tr = existing.Clone()
		} else {
			return nil, fmt.Errorf("%w: custom RootCAPEM cannot be applied to non-*http.Transport", ErrInvalidConfig)
		}
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		}
		tr.TLSClientConfig.RootCAs = pool
		cloned.Transport = tr
	}
	return &cloned, nil
}

// ValidateDomain enforces strict RFC 1123 DNS hostnames with optional single leading "*." wildcard.
func ValidateDomain(domain string) error {
	if domain == "" || len(domain) > 253 {
		return fmt.Errorf("%w: length out of range for %q", ErrInvalidDomain, domain)
	}
	if hasControlBytes(domain) || strings.Contains(domain, "..") ||
		strings.ContainsAny(domain, " \t/\\;\"'`$|&<>{}") {
		return fmt.Errorf("%w: forbidden characters in %q", ErrInvalidDomain, domain)
	}

	host := domain
	isWildcard := false
	if strings.HasPrefix(host, "*.") {
		isWildcard = true
		host = strings.TrimPrefix(host, "*.")
		if host == "" {
			return fmt.Errorf("%w: empty wildcard target in %q", ErrInvalidDomain, domain)
		}
	}
	if strings.Contains(host, "*") {
		return fmt.Errorf("%w: invalid wildcard placement in %q", ErrInvalidDomain, domain)
	}

	labels := strings.Split(host, ".")
	if isWildcard && len(labels) < 2 {
		return fmt.Errorf("%w: wildcard %q requires at least two base labels", ErrInvalidDomain, domain)
	}
	for _, label := range labels {
		if !dnsLabelRe.MatchString(label) {
			return fmt.Errorf("%w: invalid label %q in %q", ErrInvalidDomain, label, domain)
		}
	}
	return nil
}

func normalizeAndValidateOrderDomains(raw []string) ([]string, bool, error) {
	if len(raw) == 0 {
		return nil, false, fmt.Errorf("%w: at least one domain is required", ErrInvalidDomain)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	hasWildcard := false
	for _, d := range raw {
		if err := ValidateDomain(d); err != nil {
			return nil, false, err
		}
		norm := strings.ToLower(d)
		if strings.HasPrefix(norm, "*.") {
			hasWildcard = true
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, hasWildcard, nil
}

func resolveChallengeType(req OrderRequest, hasWildcard bool) (string, error) {
	ct := req.ChallengeType
	if ct == "" {
		switch {
		case hasWildcard:
			ct = ChallengeTypeDNS01
		case req.HTTP01Solver != nil:
			ct = ChallengeTypeHTTP01
		case req.DNS01Provider != nil:
			ct = ChallengeTypeDNS01
		default:
			return "", fmt.Errorf("%w: no challenge solver configured", ErrUnsupportedChallenge)
		}
	}

	switch ct {
	case ChallengeTypeHTTP01:
		if hasWildcard {
			return "", fmt.Errorf("%w: wildcard certificates require dns-01 challenge", ErrUnsupportedChallenge)
		}
		if req.HTTP01Solver == nil {
			return "", fmt.Errorf("%w: http-01 solver is required", ErrUnsupportedChallenge)
		}
	case ChallengeTypeDNS01:
		if req.DNS01Provider == nil {
			return "", fmt.Errorf("%w: dns-01 provider is required", ErrUnsupportedChallenge)
		}
	default:
		return "", fmt.Errorf("%w: unknown challenge type %q", ErrUnsupportedChallenge, ct)
	}
	return ct, nil
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
