package bdd_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"github.com/cucumber/godog"
	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
)

type hostingJarSession struct {
	jar       *cookiejar.Jar
	client    *http.Client
	csrfToken string
}

type hostingSteps struct {
	h *bddHarness

	seq int64

	resellers       map[string]hosting.Reseller
	resellerCreds   map[string][2]string // logical name -> [username, password]
	resellerSession map[string]apiSession
	packages        map[string]hosting.Package
	accounts        map[string]hosting.Account
	accountCreds    map[string][2]string
	accountSession  map[string]apiSession

	ssoJar         *hostingJarSession
	lastStatusCode int
	lastBody       string
	lastExitOK     bool
}

func newHostingSteps(h *bddHarness) *hostingSteps {
	return &hostingSteps{
		h:               h,
		resellers:       make(map[string]hosting.Reseller),
		resellerCreds:   make(map[string][2]string),
		resellerSession: make(map[string]apiSession),
		packages:        make(map[string]hosting.Package),
		accounts:        make(map[string]hosting.Account),
		accountCreds:    make(map[string][2]string),
		accountSession:  make(map[string]apiSession),
	}
}

func (s *hostingSteps) cleanup() {
	s.resellers = make(map[string]hosting.Reseller)
	s.resellerCreds = make(map[string][2]string)
	s.resellerSession = make(map[string]apiSession)
	s.packages = make(map[string]hosting.Package)
	s.accounts = make(map[string]hosting.Account)
	s.accountCreds = make(map[string][2]string)
	s.accountSession = make(map[string]apiSession)
	s.ssoJar = nil
	s.lastStatusCode = 0
	s.lastBody = ""
	s.lastExitOK = false
}

func (s *hostingSteps) register(ctx *godog.ScenarioContext) {
	ctx.Step(`^WHM Root creates reseller "([^"]*)" with strict non-oversold capacity$`, s.givenRootCreatesReseller)
	ctx.Step(`^reseller "([^"]*)" creates package "([^"]*)" and end-user account "([^"]*)" with primary domain "([^"]*)"$`, s.whenResellerCreatesPkgAndAcct)
	ctx.Step(`^end-user "([^"]*)" authenticates to cPanel via username$`, s.whenEndUserLogsIn)
	ctx.Step(`^end-user "([^"]*)" creates addon domain "([^"]*)", subdomain "([^"]*)", and PostgreSQL database "([^"]*)"$`, s.whenEndUserCreatesResources)
	ctx.Step(`^end-user "([^"]*)" sees (\d+) domains and database "([^"]*)" in cPanel$`, s.thenEndUserSeesDomainsAndDB)

	ctx.Step(`^WHM Root creates reseller "([^"]*)" and reseller "([^"]*)"$`, s.givenRootCreatesTwoResellers)
	ctx.Step(`^reseller "([^"]*)" provisions account "([^"]*)" with primary domain "([^"]*)"$`, s.givenResellerProvisionsAccount)
	ctx.Step(`^reseller "([^"]*)" cannot list, inspect, suspend, or SSO into account "([^"]*)" \(all fail-closed 404\)$`, s.thenResellerCannotAccessOtherAccount)
	ctx.Step(`^end-user "([^"]*)" is rejected with HTTP (\d+) when attempting to claim "([^"]*)"$`, s.thenEndUserClaimDomainRejected)

	ctx.Step(`^WHM Root creates reseller "([^"]*)" and reseller "([^"]*)" provisions account "([^"]*)" with primary domain "([^"]*)"$`, s.givenRootAndResellerProvisionAccount)
	ctx.Step(`^WHM Root launches audited SSO into reseller "([^"]*)"$`, s.whenRootSSOIntoReseller)
	ctx.Step(`^attempting nested SSO into end-user account "([^"]*)" is rejected with HTTP (\d+)$`, s.thenNestedSSORejected)
	ctx.Step(`^the impersonated session exits SSO$`, s.whenImpersonatedExitsSSO)
	ctx.Step(`^the original WHM Root session is restored cleanly$`, s.thenRootSessionRestored)

	ctx.Step(`^WHM Root creates reseller "([^"]*)" with accounts "([^"]*)" and "([^"]*)"$`, s.givenRootCreatesResellerWithTwoAccounts)
	ctx.Step(`^reseller "([^"]*)" manually suspends account "([^"]*)" for "([^"]*)"$`, s.givenResellerSuspendsAccount)
	ctx.Step(`^WHM Root suspends reseller "([^"]*)" with account cascade enabled$`, s.whenRootSuspendsResellerCascade)
	ctx.Step(`^WHM Root unsuspends reseller "([^"]*)"$`, s.whenRootUnsuspendsReseller)
	ctx.Step(`^account "([^"]*)" is suspended with suspended_by "([^"]*)"$`, s.thenAccountSuspendedBy)
	ctx.Step(`^account "([^"]*)" remains suspended with suspended_by "([^"]*)"$`, s.thenAccountSuspendedBy)
	ctx.Step(`^account "([^"]*)" returns to status "([^"]*)"$`, s.thenAccountHasStatus)
}

func (s *hostingSteps) uniqueUsername(base string) string {
	s.seq = s.h.nextSeq()
	clean := strings.ToLower(base)
	suffix := fmt.Sprintf("%d", s.seq)
	maxBase := 15 - len(suffix)
	if len(clean) > maxBase {
		clean = clean[:maxBase]
	}
	return clean + suffix
}

func (s *hostingSteps) uniqueDomain(dom string) string {
	if s.seq == 0 {
		s.seq = s.h.nextSeq()
	}
	parts := strings.SplitN(dom, ".", 2)
	if len(parts) != 2 {
		return dom
	}
	return fmt.Sprintf("%s%d.%s", parts[0], s.seq, parts[1])
}

func (s *hostingSteps) loginIdentifier(identifier, password string) (apiSession, error) {
	payload, err := json.Marshal(map[string]string{
		"identifier": identifier,
		"password":   password,
	})
	if err != nil {
		return apiSession{}, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(s.h.panelURL+"/api/v1/auth/login", "application/json", bytes.NewReader(payload))
	if err != nil {
		return apiSession{}, fmt.Errorf("POST /api/v1/auth/login (%s): %w", identifier, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return apiSession{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return apiSession{}, fmt.Errorf("login %s failed: status=%d body=%s", identifier, resp.StatusCode, string(raw))
	}
	if err := s.h.assertNoStore(resp.Header, "POST /api/v1/auth/login"); err != nil {
		return apiSession{}, err
	}
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "session" {
			sessCookie = c
			break
		}
	}
	if sessCookie == nil || sessCookie.Value == "" {
		return apiSession{}, fmt.Errorf("login %s missing session cookie", identifier)
	}
	var parsed struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return apiSession{}, err
	}
	return apiSession{
		cookie:    sessCookie,
		csrfToken: parsed.CSRFToken,
		userID:    parsed.User.ID,
		email:     identifier,
	}, nil
}

func (s *hostingSteps) createReseller(logicalName string) error {
	username := s.uniqueUsername(logicalName)
	password := "ResellerBDD!2027"
	st, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/whm/resellers", nil, s.h.adminBearer, map[string]any{
		"username":              username,
		"email":                 username + "@reseller.bdd.test",
		"password":              password,
		"company_name":          "BDD " + logicalName,
		"max_accounts":          10,
		"disk_quota_mb":         50000,
		"bandwidth_quota_mb":    500000,
		"max_inodes":            250000,
		"max_databases":         20,
		"overselling_disk":      false,
		"overselling_bandwidth": false,
		"allowed_node_ids":      []string{s.h.primaryNodeID},
		"allowed_runtimes":      []string{"static", "php", "nodejs"},
		"acl": map[string]bool{
			"create_acct":     true,
			"suspend_acct":    true,
			"kill_acct":       true,
			"upgrade_acct":    true,
			"modify_acct":     true,
			"passwd":          true,
			"quota":           true,
			"add_pkg":         true,
			"edit_pkg":        true,
			"delete_pkg":      true,
			"list_accts":      true,
			"show_bandwidth":  true,
			"manage_features": true,
			"ssl_manage":      true,
			"backup_manage":   true,
			"custom_branding": true,
		},
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("create reseller %s: status=%d body=%s", logicalName, st, string(body))
	}
	var res hosting.Reseller
	if err := json.Unmarshal(body, &res); err != nil {
		return err
	}
	s.resellers[logicalName] = res
	s.resellerCreds[logicalName] = [2]string{username, password}

	sess, err := s.loginIdentifier(username, password)
	if err != nil {
		return err
	}
	s.resellerSession[logicalName] = sess
	return nil
}

func (s *hostingSteps) createPackageForReseller(resellerName, pkgName string) (hosting.Package, error) {
	sess, ok := s.resellerSession[resellerName]
	if !ok {
		return hosting.Package{}, fmt.Errorf("reseller %q not found", resellerName)
	}
	st, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/reseller/packages", &sess, "", map[string]any{
		"name":            pkgName,
		"feature_list_id": "fl_root_default",
		"limits": map[string]any{
			"disk_quota_mb":      2048,
			"bandwidth_quota_mb": 20480,
			"max_inodes":         100000,
			"cpu_millicores":     1000,
			"memory_mb":          512,
			"io_mbps":            50,
			"max_processes":      64,
			"max_addon_domains":  5,
			"max_subdomains":     10,
			"max_parked_domains": 2,
			"max_databases":      5,
			"max_db_connections": 15,
			"max_ftp_accounts":   5,
			"max_cron_jobs":      5,
			"shell_access":       "disabled",
			"allowed_runtimes":   []string{"static", "php"},
		},
	})
	if err != nil {
		return hosting.Package{}, err
	}
	if st != http.StatusCreated {
		return hosting.Package{}, fmt.Errorf("create package %s: status=%d body=%s", pkgName, st, string(body))
	}
	var pkg hosting.Package
	if err := json.Unmarshal(body, &pkg); err != nil {
		return hosting.Package{}, err
	}
	s.packages[resellerName+":"+pkgName] = pkg
	return pkg, nil
}

func (s *hostingSteps) createAccountForReseller(resellerName, pkgID, logicalAcct, domain string) (hosting.Account, error) {
	sess, ok := s.resellerSession[resellerName]
	if !ok {
		return hosting.Account{}, fmt.Errorf("reseller %q session missing", resellerName)
	}
	username := s.uniqueUsername(logicalAcct)
	password := "EndUserBDD!2027"
	st, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/reseller/accounts", &sess, "", map[string]any{
		"username":       username,
		"primary_domain": domain,
		"contact_email":  logicalAcct + "@customer.bdd.test",
		"password":       password,
		"package_id":     pkgID,
		"node_id":        s.h.primaryNodeID,
	})
	if err != nil {
		return hosting.Account{}, err
	}
	if st != http.StatusCreated {
		return hosting.Account{}, fmt.Errorf("create account %s (%s): status=%d body=%s", logicalAcct, domain, st, string(body))
	}
	var acct hosting.Account
	if err := json.Unmarshal(body, &acct); err != nil {
		return hosting.Account{}, err
	}
	s.accounts[logicalAcct] = acct
	s.accountCreds[logicalAcct] = [2]string{username, password}
	return acct, nil
}

func (s *hostingSteps) givenRootCreatesReseller(name string) error {
	return s.createReseller(name)
}

func (s *hostingSteps) whenResellerCreatesPkgAndAcct(resellerName, pkgName, acctName, domain string) error {
	pkg, err := s.createPackageForReseller(resellerName, pkgName)
	if err != nil {
		return err
	}
	_, err = s.createAccountForReseller(resellerName, pkg.ID, acctName, domain)
	return err
}

func (s *hostingSteps) whenEndUserLogsIn(acctName string) error {
	creds, ok := s.accountCreds[acctName]
	if !ok {
		return fmt.Errorf("account %q credentials not found", acctName)
	}
	sess, err := s.loginIdentifier(creds[0], creds[1])
	if err != nil {
		return err
	}
	s.accountSession[acctName] = sess
	return nil
}

func (s *hostingSteps) whenEndUserCreatesResources(acctName, addonDomain, subdomain, dbName string) error {
	sess, ok := s.accountSession[acctName]
	if !ok {
		return fmt.Errorf("end-user %q not logged in", acctName)
	}
	acct := s.accounts[acctName]

	// Resolve primary domain ID.
	st, _, body, err := s.h.doJSON(http.MethodGet, "/api/v1/cpanel/domains", &sess, "", nil)
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("list cpanel domains: status=%d err=%v body=%s", st, err, string(body))
	}
	var doms struct {
		Items []hosting.Domain `json:"items"`
	}
	_ = json.Unmarshal(body, &doms)
	if len(doms.Items) == 0 {
		return fmt.Errorf("expected primary domain for %s", acctName)
	}
	primaryID := doms.Items[0].ID

	// Addon domain
	st, _, body, err = s.h.doJSON(http.MethodPost, "/api/v1/cpanel/domains", &sess, "", map[string]any{
		"domain":          addonDomain,
		"kind":            "addon",
		"docroot_relpath": "domains/" + addonDomain + "/public_html",
		"runtime_type":    "static",
	})
	if err != nil || st != http.StatusCreated {
		return fmt.Errorf("create addon domain %s: status=%d err=%v body=%s", addonDomain, st, err, string(body))
	}

	// Subdomain
	st, _, body, err = s.h.doJSON(http.MethodPost, "/api/v1/cpanel/domains", &sess, "", map[string]any{
		"domain":           subdomain,
		"kind":             "subdomain",
		"parent_domain_id": primaryID,
		"docroot_relpath":  "subdomains/blog",
		"runtime_type":     "php",
		"runtime_version":  "8.3",
	})
	if err != nil || st != http.StatusCreated {
		return fmt.Errorf("create subdomain %s: status=%d err=%v body=%s", subdomain, st, err, string(body))
	}

	// Database (strip logical prefix if present so it matches actual unique username prefix cleanly)
	suffix := dbName
	if idx := strings.IndexByte(dbName, '_'); idx >= 0 {
		suffix = dbName[idx+1:]
	}
	actualDBName := acct.Username + "_" + suffix
	st, _, body, err = s.h.doJSON(http.MethodPost, "/api/v1/cpanel/databases", &sess, "", map[string]any{
		"engine": "postgres",
		"name":   actualDBName,
	})
	if err != nil || st != http.StatusCreated {
		return fmt.Errorf("create database %s: status=%d err=%v body=%s", actualDBName, st, err, string(body))
	}
	return nil
}

func (s *hostingSteps) thenEndUserSeesDomainsAndDB(acctName string, wantDomains int, dbName string) error {
	sess := s.accountSession[acctName]
	acct := s.accounts[acctName]

	st, _, body, err := s.h.doJSON(http.MethodGet, "/api/v1/cpanel/domains", &sess, "", nil)
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("list domains: status=%d err=%v body=%s", st, err, string(body))
	}
	var doms struct {
		Items []hosting.Domain `json:"items"`
	}
	_ = json.Unmarshal(body, &doms)
	if len(doms.Items) != wantDomains {
		return fmt.Errorf("expected %d domains for %s, got %d (%+v)", wantDomains, acctName, len(doms.Items), doms.Items)
	}

	st, _, body, err = s.h.doJSON(http.MethodGet, "/api/v1/cpanel/databases", &sess, "", nil)
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("list databases: status=%d err=%v body=%s", st, err, string(body))
	}
	suffix := dbName
	if idx := strings.IndexByte(dbName, '_'); idx >= 0 {
		suffix = dbName[idx+1:]
	}
	wantActualDB := acct.Username + "_" + suffix
	if !strings.Contains(string(body), wantActualDB) {
		return fmt.Errorf("expected database %q in %s", wantActualDB, string(body))
	}
	return nil
}

func (s *hostingSteps) givenRootCreatesTwoResellers(r1, r2 string) error {
	if err := s.createReseller(r1); err != nil {
		return err
	}
	return s.createReseller(r2)
}

func (s *hostingSteps) givenResellerProvisionsAccount(resellerName, acctName, domain string) error {
	pkgKey := resellerName + ":defaultpkg"
	pkg, exists := s.packages[pkgKey]
	if !exists {
		var err error
		pkg, err = s.createPackageForReseller(resellerName, "defaultpkg")
		if err != nil {
			return err
		}
	}
	_, err := s.createAccountForReseller(resellerName, pkg.ID, acctName, domain)
	return err
}

func (s *hostingSteps) thenResellerCannotAccessOtherAccount(resellerName, targetAcctName string) error {
	sess := s.resellerSession[resellerName]
	target := s.accounts[targetAcctName]

	st, _, body, err := s.h.doJSON(http.MethodGet, "/api/v1/reseller/accounts", &sess, "", nil)
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("reseller %s list accounts failed: status=%d err=%v", resellerName, st, err)
	}
	if strings.Contains(string(body), target.ID) || strings.Contains(string(body), target.Username) {
		return fmt.Errorf("cross-reseller leak: reseller %s saw %s in account list: %s", resellerName, targetAcctName, string(body))
	}

	probes := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/reseller/accounts/" + target.ID, nil},
		{http.MethodPost, "/api/v1/reseller/accounts/" + target.ID + "/suspend", map[string]string{"reason": "idor"}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + target.ID + "/sso", nil},
	}
	for _, p := range probes {
		st, _, respBody, err := s.h.doJSON(p.method, p.path, &sess, "", p.body)
		if err != nil {
			return err
		}
		if st != http.StatusNotFound {
			return fmt.Errorf("expected 404 on cross-reseller %s %s, got %d: %s", p.method, p.path, st, string(respBody))
		}
	}
	return nil
}

func (s *hostingSteps) thenEndUserClaimDomainRejected(acctName string, wantStatus int, domain string) error {
	if _, ok := s.accountSession[acctName]; !ok {
		if err := s.whenEndUserLogsIn(acctName); err != nil {
			return err
		}
	}
	sess := s.accountSession[acctName]
	st, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/cpanel/domains", &sess, "", map[string]any{
		"domain":          domain,
		"kind":            "addon",
		"docroot_relpath": "domains/" + domain + "/public_html",
		"runtime_type":    "static",
	})
	if err != nil {
		return err
	}
	if st != wantStatus {
		return fmt.Errorf("expected HTTP %d when %s claims %s, got %d: %s", wantStatus, acctName, domain, st, string(body))
	}
	return nil
}

func (s *hostingSteps) givenRootAndResellerProvisionAccount(resellerName, sameReseller, acctName, domain string) error {
	if err := s.createReseller(resellerName); err != nil {
		return err
	}
	return s.givenResellerProvisionsAccount(sameReseller, acctName, domain)
}

func (s *hostingSteps) doJarJSON(method, path string, payload any) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, s.h.panelURL+path, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.ssoJar.csrfToken != "" && (method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete) {
		req.Header.Set("X-CSRF-Token", s.ssoJar.csrfToken)
	}
	resp, err := s.ssoJar.client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header.Clone(), raw, nil
}

func (s *hostingSteps) whenRootSSOIntoReseller(resellerName string) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	s.ssoJar = &hostingJarSession{
		jar:    jar,
		client: &http.Client{Jar: jar, Timeout: 10 * time.Second},
	}

	// Interactive Root login inside cookie jar so sso_return_session cookie works end-to-end.
	st, hdr, body, err := s.doJarJSON(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    bddAdminEmail,
		"password": bddAdminPassword,
	})
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("jar root login failed: status=%d err=%v body=%s", st, err, string(body))
	}
	if err := s.h.assertNoStore(hdr, "jar root login"); err != nil {
		return err
	}
	var loginParsed struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(body, &loginParsed)
	s.ssoJar.csrfToken = loginParsed.CSRFToken

	res := s.resellers[resellerName]
	st, hdr, body, err = s.doJarJSON(http.MethodPost, "/api/v1/whm/resellers/"+res.ID+"/sso", nil)
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("Root SSO into reseller %s failed: status=%d err=%v body=%s", resellerName, st, err, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST /api/v1/whm/resellers/{id}/sso"); err != nil {
		return err
	}
	var ssoParsed struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(body, &ssoParsed)
	s.ssoJar.csrfToken = ssoParsed.CSRFToken
	return nil
}

func (s *hostingSteps) thenNestedSSORejected(acctName string, wantStatus int) error {
	acct := s.accounts[acctName]
	st, _, body, err := s.doJarJSON(http.MethodPost, "/api/v1/reseller/accounts/"+acct.ID+"/sso", nil)
	if err != nil {
		return err
	}
	if st != wantStatus {
		return fmt.Errorf("expected HTTP %d on nested SSO into %s, got %d: %s", wantStatus, acctName, st, string(body))
	}
	return nil
}

func (s *hostingSteps) whenImpersonatedExitsSSO() error {
	st, hdr, body, err := s.doJarJSON(http.MethodPost, "/api/v1/auth/sso/exit", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("SSO exit failed: status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST /api/v1/auth/sso/exit"); err != nil {
		return err
	}
	var parsed struct {
		Restored  bool   `json:"restored"`
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(body, &parsed)
	s.lastExitOK = parsed.Restored
	s.ssoJar.csrfToken = parsed.CSRFToken
	return nil
}

func (s *hostingSteps) thenRootSessionRestored() error {
	if !s.lastExitOK {
		return fmt.Errorf("expected SSO exit restored=true")
	}
	st, _, body, err := s.doJarJSON(http.MethodGet, "/api/v1/whm/resellers", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("restored WHM Root session failed GET /api/v1/whm/resellers: status=%d body=%s", st, string(body))
	}
	return nil
}

func (s *hostingSteps) givenRootCreatesResellerWithTwoAccounts(resellerName, acct1, acct2 string) error {
	if err := s.createReseller(resellerName); err != nil {
		return err
	}
	if err := s.givenResellerProvisionsAccount(resellerName, acct1, acct1+"-cascade.test"); err != nil {
		return err
	}
	return s.givenResellerProvisionsAccount(resellerName, acct2, acct2+"-cascade.test")
}

func (s *hostingSteps) givenResellerSuspendsAccount(resellerName, acctName, reason string) error {
	sess := s.resellerSession[resellerName]
	acct := s.accounts[acctName]
	st, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/reseller/accounts/"+acct.ID+"/suspend", &sess, "", map[string]string{
		"reason": reason,
	})
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("reseller suspend %s failed: status=%d err=%v body=%s", acctName, st, err, string(body))
	}
	return nil
}

func (s *hostingSteps) whenRootSuspendsResellerCascade(resellerName string) error {
	res := s.resellers[resellerName]
	st, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/whm/resellers/"+res.ID+"/suspend", nil, s.h.adminBearer, map[string]any{
		"reason":           "BDD root cascade",
		"cascade_accounts": true,
	})
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("root suspend reseller %s failed: status=%d err=%v body=%s", resellerName, st, err, string(body))
	}
	return nil
}

func (s *hostingSteps) whenRootUnsuspendsReseller(resellerName string) error {
	res := s.resellers[resellerName]
	st, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/whm/resellers/"+res.ID+"/unsuspend", nil, s.h.adminBearer, nil)
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("root unsuspend reseller %s failed: status=%d err=%v body=%s", resellerName, st, err, string(body))
	}
	return nil
}

func (s *hostingSteps) fetchAccountAsRoot(acctName string) (hosting.Account, error) {
	acct := s.accounts[acctName]
	st, _, body, err := s.h.doJSON(http.MethodGet, "/api/v1/whm/accounts/"+acct.ID, nil, s.h.adminBearer, nil)
	if err != nil || st != http.StatusOK {
		return hosting.Account{}, fmt.Errorf("GET /api/v1/whm/accounts/%s: status=%d err=%v body=%s", acct.ID, st, err, string(body))
	}
	var detail struct {
		hosting.Account
	}
	if err := json.Unmarshal(body, &detail); err != nil {
		return hosting.Account{}, err
	}
	return detail.Account, nil
}

func (s *hostingSteps) thenAccountSuspendedBy(acctName, wantSuspendedBy string) error {
	got, err := s.fetchAccountAsRoot(acctName)
	if err != nil {
		return err
	}
	if got.Status != hosting.AccountStatusSuspended || string(got.SuspendedBy) != wantSuspendedBy {
		return fmt.Errorf("account %s: got status=%q suspended_by=%q, want suspended/%q", acctName, got.Status, got.SuspendedBy, wantSuspendedBy)
	}
	return nil
}

func (s *hostingSteps) thenAccountHasStatus(acctName, wantStatus string) error {
	got, err := s.fetchAccountAsRoot(acctName)
	if err != nil {
		return err
	}
	if string(got.Status) != wantStatus {
		return fmt.Errorf("account %s: got status=%q suspended_by=%q, want %q", acctName, got.Status, got.SuspendedBy, wantStatus)
	}
	return nil
}
