package bdd_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cucumber/godog"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
)

func bddBoolPtr(b bool) *bool { return &b }

func bddIntPtr(i int) *int { return &i }

func bddGenerateSelfSignedECDSAPEM(domain string) (certPEM, keyPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("GenerateKey(%s): %w", domain, err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return "", "", fmt.Errorf("serial rand: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", fmt.Errorf("CreateCertificate(%s): %w", domain, err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("MarshalECPrivateKey(%s): %w", domain, err)
	}
	certBuf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBuf := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBuf), string(keyBuf), nil
}

// bddComputeTOTPCode implements RFC 6238 (HMAC-SHA1, 30s period, 6 digits) using Go stdlib.
func bddComputeTOTPCode(secretBase32 string, at time.Time) (string, error) {
	cleaned := strings.ToUpper(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""), "="))
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		return "", fmt.Errorf("decode base32 TOTP secret: %w", err)
	}
	counter := uint64(at.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000), nil
}

type panelModulesSteps struct {
	h *bddHarness

	app       applications.AppSpec
	zone      tenancy.Zone
	subOwner  tenancy.Subzone
	appDir    string
	ownerSess apiSession
	otherSess apiSession

	// Cleanup trackers
	createdCertIDs     []string
	createdRedirIDs    []string
	createdCronIDs     []string
	createdDBIDs       []string
	createdSnapIDs     []string
	createdTargetIDs   []string
	createdFWIDs       []string
	createdSiteRuleIDs []string
	createdTokenIDs    []string
	outsideBackupDir   string

	// Domains / TLS / Nginx Studio state
	lastRedir         domains.Redirect
	lastCert          domains.Certificate
	lastCertPEM       string
	lastCertKeyPEM    string
	lastCertUploadHdr http.Header
	lastCertUploadSt  int
	lastCertUploadB   []byte
	mismatchProbe     httpProbeResult
	nginxValProbe     httpProbeResult
	nginxValRes       domains.NginxValidationResult
	nginxBreakoutVal  httpProbeResult
	nginxBreakoutPut  httpProbeResult
	nginxLastBody     int
	nginxLastDir      string
	otherProbes       []httpProbeResult
	unauthProbes      []httpProbeResult
	nonAdminStatus    int

	// Cron / Databases / Backups state
	cronRejectProbes   []httpProbeResult
	lastCronJob        cron.CronJob
	lastCronRun        cron.CronRun
	lastCronRunHdr     http.Header
	lastCronRunSt      int
	lastDB             databases.ProvisionedDatabase
	lastDBCreateHdr    http.Header
	lastDBCreateSt     int
	lastDBRot          databases.RotatedDatabaseCredentials
	lastDBRotHdr       http.Header
	lastDBRotSt        int
	lastDump           databases.DumpDatabaseResult
	lastDumpHdr        http.Header
	lastDumpSt         int
	dumpTravProbe      httpProbeResult
	dumpOutRootProbe   httpProbeResult
	canaryFile         string
	canaryOriginal     string
	backupTravProbe    httpProbeResult
	backupOutRootProbe httpProbeResult
	lastSnap           backups.BackupSnapshot
	lastSnapHdr        http.Header
	lastSnapSt         int
	lastRestoreHdr     http.Header
	lastRestoreSt      int
	lastRestoreRes     backups.RestoreBackupResult

	// Security / Host Services / 2FA / Tokens state
	lastFWRule        security.FirewallRule
	lastFWCreateHdr   http.Header
	lastFWCreateSt    int
	fwDenyProbes      []httpProbeResult
	lastFWDelHdr      http.Header
	lastFWDelSt       int
	siteCreateProbes  []httpProbeResult
	basicAuthPass     string
	basicAuthRuleID   string
	servicesProbe     httpProbeResult
	servicesSnap      security.HostServicesStatus
	fail2banProbe     httpProbeResult
	fail2banSnap      security.Fail2BanStatus
	unlistedSvcProbe  httpProbeResult
	totpEmail         string
	totpPassword      string
	totpSess          apiSession
	totpSetup         security.TOTPSetupResponse
	totpSetupProbe    httpProbeResult
	totpBadVerify     httpProbeResult
	totpGoodVerify    httpProbeResult
	totpStatus        security.TOTPStatus
	totpEnabled       bool
	totpBadLoginCodes []httpProbeResult
	totpGoodLogin     httpProbeResult
	totpDisableProbe  httpProbeResult
	mintedTokenID     string
	mintedRawToken    string
	tokenCreateProbe  httpProbeResult
	tokenBearerProbe  httpProbeResult
	tokenRevokeProbe  httpProbeResult
	tokenRevokedProbe httpProbeResult

	// Staging & Runtimes state
	prodApp          applications.AppSpec
	stagingApp       applications.AppSpec
	stagingCloneHdr  http.Header
	stagingCloneSt   int
	promoteBadProbe  httpProbeResult
	promoteGoodProbe httpProbeResult
	promoteWF        workflows.Workflow
	rtRegistry       *runtimes.Registry
	pyValidReport    runtimes.ValidationReport
	pySysReport      runtimes.ValidationReport
	pyEnvRes         runtimes.EnvConfigResult
	dnSCDReport      runtimes.ValidationReport
	dnFDDReport      runtimes.ValidationReport
	dnSrcReport      runtimes.ValidationReport
	stValidReport    runtimes.ValidationReport
	stUnitSpec       runtimes.ServiceUnitSpec
	stNginxSpec      runtimes.NginxSiteSpec
	pxValidReport    runtimes.ValidationReport
	pxNoUpReport     runtimes.ValidationReport
	pxUnitSpec       runtimes.ServiceUnitSpec
	pxNginxSpec      runtimes.NginxSiteSpec
	rtAvailProbe     httpProbeResult
	rtMatrixProbe    httpProbeResult
	rtUninstallProbe httpProbeResult
}

func newPanelModulesSteps(h *bddHarness) *panelModulesSteps {
	return &panelModulesSteps{h: h}
}

func (s *panelModulesSteps) cleanup() {
	if s.totpEnabled && s.totpSess.cookie != nil && s.totpSetup.Secret != "" {
		if code, err := bddComputeTOTPCode(s.totpSetup.Secret, time.Now()); err == nil {
			_, _, _, _ = s.h.doJSON(http.MethodPost, "/api/v1/auth/2fa/disable", &s.totpSess, "", security.TOTPDisableRequest{Code: code})
			s.totpEnabled = false
		}
	}
	for _, id := range s.createdTokenIDs {
		_, _, _, _ = s.h.doJSON(http.MethodDelete, "/api/v1/auth/tokens/"+id, &s.h.adminSess, "", nil)
	}
	s.createdTokenIDs = nil

	for _, id := range s.createdFWIDs {
		_, _, _, _ = s.h.doJSON(http.MethodDelete, "/api/v1/nodes/"+s.h.primaryNodeID+"/firewall/"+id, nil, s.h.adminBearer, nil)
	}
	s.createdFWIDs = nil

	if s.app.ID != "" {
		base := "/api/v1/apps/" + s.app.ID
		for _, id := range s.createdSiteRuleIDs {
			_, _, _, _ = s.h.doJSON(http.MethodDelete, base+"/security/rules/"+id, nil, s.h.adminBearer, nil)
		}
		for _, id := range s.createdCronIDs {
			_, _, _, _ = s.h.doJSON(http.MethodDelete, base+"/cron/"+id, nil, s.h.adminBearer, nil)
		}
		for _, id := range s.createdDBIDs {
			_, _, _, _ = s.h.doJSON(http.MethodDelete, base+"/databases/"+id, nil, s.h.adminBearer, nil)
		}
		for _, id := range s.createdSnapIDs {
			_, _, _, _ = s.h.doJSON(http.MethodDelete, base+"/backups/"+id, nil, s.h.adminBearer, nil)
		}
		for _, id := range s.createdCertIDs {
			_, _, _, _ = s.h.doJSON(http.MethodDelete, base+"/certificates/"+id, nil, s.h.adminBearer, nil)
		}
		for _, id := range s.createdRedirIDs {
			_, _, _, _ = s.h.doJSON(http.MethodDelete, base+"/redirects/"+id, nil, s.h.adminBearer, nil)
		}
	}
	s.createdSiteRuleIDs = nil
	s.createdCronIDs = nil
	s.createdDBIDs = nil
	s.createdSnapIDs = nil
	s.createdCertIDs = nil
	s.createdRedirIDs = nil

	for _, id := range s.createdTargetIDs {
		_, _, _, _ = s.h.doJSON(http.MethodDelete, "/api/v1/backup-targets/"+id, nil, s.h.adminBearer, nil)
	}
	s.createdTargetIDs = nil

	if s.outsideBackupDir != "" {
		_ = os.RemoveAll(s.outsideBackupDir)
		s.outsideBackupDir = ""
	}
	if s.appDir != "" {
		_ = os.RemoveAll(s.appDir)
		s.appDir = ""
	}
}

func removeID(list []string, target string) []string {
	out := list[:0]
	for _, id := range list {
		if id != target {
			out = append(out, id)
		}
	}
	return out
}

func (s *panelModulesSteps) register(ctx *godog.ScenarioContext) {
	// Shared background
	ctx.Step(`^a panel-module application "([^"]*)" with a jailed root directory and an out-of-scope sibling tenant$`, s.givenPanelModuleApp)

	// Domains, TLS & Nginx Studio
	ctx.Step(`^I create a (\d+) redirect from "([^"]*)" to "([^"]*)" with query preservation for "([^"]*)"$`, s.whenCreateRedirect)
	ctx.Step(`^the redirect appears in the redirect listing for "([^"]*)"$`, s.thenRedirectAppearsInListing)
	ctx.Step(`^I delete the created redirect for "([^"]*)"$`, s.whenDeleteRedirect)
	ctx.Step(`^the redirect listing for "([^"]*)" is empty$`, s.thenRedirectListingEmpty)
	ctx.Step(`^I upload a valid self-signed ECDSA certificate and matching private key for "([^"]*)"$`, s.whenUploadValidCert)
	ctx.Step(`^the certificate upload succeeds with HTTP (\d+) and Cache-Control no-store while omitting private key material$`, s.thenCertUploadSucceededMasked)
	ctx.Step(`^the certificate listing for "([^"]*)" records metadata without exposing private key material$`, s.thenCertListingMasked)
	ctx.Step(`^I upload a certificate paired with a mismatched private key for "([^"]*)"$`, s.whenUploadMismatchedCert)
	ctx.Step(`^the mismatched TLS certificate request is rejected with HTTP (\d+) and Cache-Control no-store$`, s.thenMismatchedCertRejected)
	ctx.Step(`^I delete the uploaded certificate for "([^"]*)"$`, s.whenDeleteCert)
	ctx.Step(`^the certificate listing for "([^"]*)" is empty$`, s.thenCertListingEmpty)
	ctx.Step(`^I validate Nginx Studio directive "(.+)" with client_max_body_mb (\d+) for "([^"]*)"$`, s.whenValidateNginxDirective)
	ctx.Step(`^Nginx Studio validation succeeds with Cache-Control no-store and returns a diff preview containing "([^"]*)"$`, s.thenNginxValidationSucceeded)
	ctx.Step(`^I persist those valid Nginx Studio settings for "([^"]*)"$`, s.whenPersistNginxSettings)
	ctx.Step(`^reading Nginx Studio settings for "([^"]*)" reports client_max_body_mb (\d+) and directive "(.+)"$`, s.thenNginxSettingsReport)
	ctx.Step(`^I submit Nginx directive breakout "([^"]*)" to both validate and persist for "([^"]*)"$`, s.whenSubmitNginxBreakout)
	ctx.Step(`^both Nginx directive breakout requests are rejected with HTTP (\d+) and validation emits Cache-Control no-store$`, s.thenNginxBreakoutRejected)
	ctx.Step(`^the out-of-scope tenant and an unauthenticated caller probe certificates, redirects, and Nginx Studio for "([^"]*)"$`, s.whenProbeDomainsAuth)
	ctx.Step(`^every out-of-scope domains probe returns HTTP (\d+) and every unauthenticated probe returns HTTP (\d+)$`, s.thenOtherAndUnauthProbesMatch)

	// Cron, Databases & Backups
	ctx.Step(`^I attempt to create cron jobs using shell interpreters, env wrappers, metacharacters, and relative binaries for "([^"]*)"$`, s.whenAttemptForbiddenCronJobs)
	ctx.Step(`^every forbidden cron command is rejected with HTTP (\d+)$`, s.thenForbiddenCronRejected)
	ctx.Step(`^I create a safe argv cron job running "([^"]*)" with argument "([^"]*)" on schedule "([^"]*)"$`, s.whenCreateSafeCronJob)
	ctx.Step(`^the node-agent renders a systemd service unit containing ExecStart "([^"]*)" and "([^"]*)"$`, s.thenSystemdUnitRenderedForCron)
	ctx.Step(`^I trigger Run Now for the created cron job$`, s.whenTriggerCronRunNow)
	ctx.Step(`^the cron Run Now response succeeds with HTTP (\d+), Cache-Control no-store, exit_code (\d+), and dry-run output$`, s.thenCronRunNowSucceeded)
	ctx.Step(`^the cron runs history records the manual execution with exit_code (\d+) and Cache-Control no-store$`, s.thenCronRunsHistoryRecorded)
	ctx.Step(`^I delete the created cron job$`, s.whenDeleteCronJob)
	ctx.Step(`^the cron job listing for "([^"]*)" is empty$`, s.thenCronJobListingEmpty)

	ctx.Step(`^I provision a managed "([^"]*)" database named "([^"]*)" with user "([^"]*)" for "([^"]*)"$`, s.whenProvisionManagedDB)
	ctx.Step(`^the database provisioning response succeeds with HTTP (\d+), Cache-Control no-store, and a masked DSN$`, s.thenDBProvisionSucceeded)
	ctx.Step(`^the managed database listing omits the plaintext password$`, s.thenDBListingMasksPassword)
	ctx.Step(`^I rotate the password of the managed database$`, s.whenRotateDBPassword)
	ctx.Step(`^password rotation succeeds with HTTP (\d+), Cache-Control no-store, and a new password$`, s.thenDBRotationSucceeded)
	ctx.Step(`^I dump the managed database using the default delegated path$`, s.whenDumpDBDefaultPath)
	ctx.Step(`^the database dump succeeds with HTTP (\d+), Cache-Control no-store, and writes a non-empty file inside the app dumps root$`, s.thenDBDumpSucceeded)
	ctx.Step(`^I attempt database dumps to a traversal path and an out-of-root path$`, s.whenAttemptEscapedDBDumps)
	ctx.Step(`^the traversal dump is rejected with HTTP (\d+) and the out-of-root dump is rejected with HTTP (\d+) and both emit Cache-Control no-store$`, s.thenEscapedDBDumpsRejected)

	ctx.Step(`^a canary file "([^"]*)" containing "([^"]*)" exists on disk for "([^"]*)"$`, s.givenCanaryFileOnDisk)
	ctx.Step(`^I attempt to register a traversal local backup target "([^"]*)"$`, s.whenAttemptTraversalBackupTarget)
	ctx.Step(`^the traversal backup target request is rejected with HTTP (\d+) and Cache-Control no-store$`, s.thenTraversalBackupTargetRejected)
	ctx.Step(`^I register an out-of-root local backup target and trigger an encrypted backup snapshot for "([^"]*)"$`, s.whenTriggerOutOfRootBackup)
	ctx.Step(`^the out-of-root backup attempt fails closed with HTTP (\d+) and Cache-Control no-store$`, s.thenOutOfRootBackupRejected)
	ctx.Step(`^I register an allowed local backup target and trigger an encrypted backup snapshot for "([^"]*)"$`, s.whenTriggerAllowedEncryptedBackup)
	ctx.Step(`^the encrypted backup snapshot succeeds with HTTP (\d+), Cache-Control no-store, a \.tar\.gz\.enc artifact, and zero plaintext canary bytes$`, s.thenEncryptedBackupSucceeded)
	ctx.Step(`^I corrupt "([^"]*)" and restore the encrypted backup snapshot$`, s.whenCorruptAndRestoreBackup)
	ctx.Step(`^the backup restore succeeds with HTTP (\d+), Cache-Control no-store, and restores "([^"]*)"$`, s.thenBackupRestoreSucceeded)
	ctx.Step(`^the out-of-scope tenant and an unauthenticated caller probe cron, database, and backup endpoints for "([^"]*)"$`, s.whenProbeOpsAuth)
	ctx.Step(`^every out-of-scope ops probe returns HTTP (\d+), every unauthenticated probe returns HTTP (\d+), and non-admin backup-targets returns HTTP (\d+)$`, s.thenOpsAuthProbesMatch)

	// Security, Host Services, 2FA & API Tokens
	ctx.Step(`^I create an inbound firewall allow rule for TCP port "([^"]*)"$`, s.whenCreateFirewallAllowRule)
	ctx.Step(`^the firewall rule is created with HTTP (\d+), Cache-Control no-store, and appears in the firewall snapshot$`, s.thenFirewallRuleCreatedAndListed)
	ctx.Step(`^I attempt inbound deny rules covering ports "([^"]*)", "([^"]*)", "([^"]*)", and "([^"]*)" plus reject on port "([^"]*)"$`, s.whenAttemptAntiLockoutRules)
	ctx.Step(`^every anti-lockout and invalid firewall rule is rejected with HTTP (\d+) and Cache-Control no-store$`, s.thenAntiLockoutRulesRejected)
	ctx.Step(`^a non-admin caller requesting the firewall snapshot receives HTTP (\d+)$`, s.thenNonAdminFirewallForbidden)
	ctx.Step(`^I delete the created firewall allow rule$`, s.whenDeleteFirewallRule)
	ctx.Step(`^the firewall deletion succeeds with HTTP (\d+) and Cache-Control no-store$`, s.thenFirewallRuleDeleted)

	ctx.Step(`^I create site security rules for ip_allow "([^"]*)", ip_deny "([^"]*)", and basic_auth "([^"]*)" with user "([^"]*)" and password "([^"]*)"$`, s.whenCreateSiteRules)
	ctx.Step(`^every site rule creation succeeds with HTTP (\d+), Cache-Control no-store, and omits the plaintext Basic Auth password$`, s.thenSiteRulesCreatedMasked)
	ctx.Step(`^the site rules listing masks credentials and omits raw bcrypt hashes$`, s.thenSiteRulesListingMasked)
	ctx.Step(`^the stored PostgreSQL basic_auth ciphertext decrypts to an "([^"]*)" bcrypt entry$`, s.thenBasicAuthCiphertextDecrypts)
	ctx.Step(`^the out-of-scope tenant and an unauthenticated caller probe site security rules for "([^"]*)"$`, s.whenProbeSiteRulesAuth)
	ctx.Step(`^every out-of-scope site security probe returns HTTP (\d+) and every unauthenticated probe returns HTTP (\d+)$`, s.thenOtherAndUnauthProbesMatch)

	ctx.Step(`^I query the primary node host services and fail2ban status$`, s.whenQueryHostServicesAndFail2Ban)
	ctx.Step(`^the host services response returns HTTP (\d+), Cache-Control no-store, and exactly (\d+) allowlisted services$`, s.thenHostServicesReturned)
	ctx.Step(`^fail2ban status returns HTTP (\d+), Cache-Control no-store, available true, and jail "([^"]*)"$`, s.thenFail2BanReturned)
	ctx.Step(`^I attempt to restart unlisted host service "([^"]*)"$`, s.whenAttemptRestartUnlistedService)
	ctx.Step(`^the unlisted host service restart is rejected with HTTP (\d+) and Cache-Control no-store$`, s.thenUnlistedServiceRejected)

	ctx.Step(`^a dedicated panel user exists for 2FA enrollment$`, s.givenDedicated2FAUser)
	ctx.Step(`^I enroll the user in 2FA TOTP setup$`, s.whenEnroll2FASetup)
	ctx.Step(`^2FA setup returns HTTP (\d+), Cache-Control no-store, an otpauth URI, and (\d+) recovery codes$`, s.then2FASetupReturned)
	ctx.Step(`^I verify 2FA with an invalid TOTP code$`, s.whenVerify2FAInvalid)
	ctx.Step(`^2FA verification fails with HTTP (\d+) and Cache-Control no-store$`, s.then2FAInvalidVerifyRejected)
	ctx.Step(`^I verify 2FA with a valid RFC 6238 TOTP code$`, s.whenVerify2FAValid)
	ctx.Step(`^2FA is enabled with Cache-Control no-store and (\d+) recovery codes remaining$`, s.then2FAEnabled)
	ctx.Step(`^I attempt to login without a TOTP code and with an invalid TOTP code$`, s.whenAttemptIncomplete2FALogins)
	ctx.Step(`^both incomplete 2FA logins are rejected with HTTP (\d+) and Cache-Control no-store$`, s.thenIncomplete2FALoginsRejected)
	ctx.Step(`^I login with the valid RFC 6238 TOTP code$`, s.whenLoginValid2FA)
	ctx.Step(`^the 2FA login succeeds with HTTP (\d+) and Cache-Control no-store$`, s.thenValid2FALoginSucceeded)
	ctx.Step(`^I disable 2FA with a valid RFC 6238 TOTP code$`, s.whenDisable2FAValid)
	ctx.Step(`^2FA is disabled with Cache-Control no-store$`, s.then2FADisabled)
	ctx.Step(`^the audit trail records "([^"]*)", "([^"]*)", and "([^"]*)" with Cache-Control no-store$`, s.thenAuditTrailRecordsThree)

	ctx.Step(`^I mint a scoped API token named "([^"]*)" with scope "([^"]*)"$`, s.whenMintAPIToken)
	ctx.Step(`^the API token creation returns HTTP (\d+), Cache-Control no-store, and the token listing omits the raw token$`, s.thenAPITokenCreatedAndMasked)
	ctx.Step(`^I authenticate GET session using the minted API bearer token$`, s.whenAuthSessionWithBearer)
	ctx.Step(`^the bearer session check returns HTTP (\d+), Cache-Control no-store, and auth method "([^"]*)"$`, s.thenBearerSessionOK)
	ctx.Step(`^I revoke the minted API token$`, s.whenRevokeAPIToken)
	ctx.Step(`^the revocation returns HTTP (\d+) and Cache-Control no-store$`, s.thenTokenRevoked)
	ctx.Step(`^re-authenticating with the revoked bearer token returns HTTP (\d+) and Cache-Control no-store$`, s.thenRevokedBearerRejected)
	ctx.Step(`^the audit trail records "([^"]*)" and "([^"]*)" with Cache-Control no-store$`, s.thenAuditTrailRecordsTwo)

	// Staging & Runtimes
	ctx.Step(`^a production "([^"]*)" application "([^"]*)" bound to runtime version "([^"]*)"$`, s.givenProductionAppWithRuntime)
	ctx.Step(`^I clone "([^"]*)" to a staging application "([^"]*)"$`, s.whenCloneAppToStaging)
	ctx.Step(`^the staging clone succeeds with HTTP (\d+), Cache-Control no-store, and references "([^"]*)"$`, s.thenStagingCloneSucceeded)
	ctx.Step(`^I attempt to promote "([^"]*)" before any active verified staging release exists$`, s.whenAttemptPrematurePromote)
	ctx.Step(`^the premature promotion fails closed with HTTP (\d+) and Cache-Control no-store$`, s.thenPrematurePromoteRejected)
	ctx.Step(`^a verified active staging release exists for "([^"]*)" and I promote it$`, s.whenSeedVerifiedReleaseAndPromote)
	ctx.Step(`^staging promotion succeeds with HTTP (\d+), Cache-Control no-store, and enqueues a "([^"]*)" workflow targeting "([^"]*)"$`, s.thenStagingPromoteSucceeded)

	ctx.Step(`^all 7 built-in runtime providers are registered$`, s.givenAllBuiltInProvidersRegistered)
	ctx.Step(`^I validate requirements and generate specs for "([^"]*)", "([^"]*)", "([^"]*)", and "([^"]*)"$`, s.whenValidateAndGenerateSpecsForProviders)
	ctx.Step(`^the Python provider accepts isolated "([^"]*)", rejects system Python, and requires virtualenv$`, s.thenPythonProviderValidated)
	ctx.Step(`^the ASP\.NET Core provider accepts SCD with zero runtime, accepts FDD with runtime only, and rejects source builds without SDK$`, s.thenDotNetProviderValidated)
	ctx.Step(`^the Static provider enables SPA fallback with zero background service unit$`, s.thenStaticProviderValidated)
	ctx.Step(`^the Reverse Proxy provider validates pool_addresses, rejects missing upstream, enables WebSocket and gRPC, and emits zero background service unit$`, s.thenProxyProviderValidated)

	ctx.Step(`^I query available runtimes and the compatibility matrix$`, s.whenQueryRuntimeCatalog)
	ctx.Step(`^both runtime catalog endpoints return HTTP (\d+) with non-empty results$`, s.thenRuntimeCatalogNonEmpty)
	ctx.Step(`^I attempt to uninstall runtime "([^"]*)" version "([^"]*)" from the primary node$`, s.whenAttemptUninstallRuntime)
	ctx.Step(`^the runtime uninstall is blocked with HTTP (\d+) referencing "([^"]*)"$`, s.thenRuntimeUninstallBlocked)
}

func (s *panelModulesSteps) createScopedSession(label string, binding tenancy.CreateRoleBindingRequest) (apiSession, string, string, error) {
	email := fmt.Sprintf("%s-%d@pm.bdd.test", label, s.h.nextSeq())
	password := "PanelModPass!2026"
	u, err := s.h.identitySvc.CreateUser(context.Background(), identity.CreateUserInput{
		Email:       email,
		DisplayName: label,
		Password:    password,
	})
	if err != nil {
		return apiSession{}, "", "", fmt.Errorf("CreateUser(%s): %w", email, err)
	}
	binding.UserID = u.ID
	st, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/role-bindings", nil, s.h.adminBearer, binding)
	if err != nil {
		return apiSession{}, "", "", err
	}
	if st != http.StatusCreated {
		return apiSession{}, "", "", fmt.Errorf("POST /api/v1/role-bindings (%s): status=%d body=%s", label, st, string(body))
	}
	sess, err := s.h.login(email, password)
	return sess, email, password, err
}

func (s *panelModulesSteps) givenPanelModuleApp(appName string) error {
	seq := s.h.nextSeq()
	zoneSlug := fmt.Sprintf("pm-%s-%d", appName, seq)
	domainRoot := fmt.Sprintf("%s.bdd.test", zoneSlug)

	zone, err := s.h.createZone(zoneSlug, "PanelMod Zone "+appName, []string{domainRoot, "*." + domainRoot})
	if err != nil {
		return err
	}
	subOwner, err := s.h.createSubzone(zone.ID, "sub-a", "Owner Subzone", []string{"*.a." + domainRoot})
	if err != nil {
		return err
	}
	subSibling, err := s.h.createSubzone(zone.ID, "sub-b", "Sibling Subzone", []string{"*.b." + domainRoot})
	if err != nil {
		return err
	}

	port, err := s.h.allocateManagedPort()
	if err != nil {
		return err
	}
	app, err := s.h.createApp(applications.CreateAppRequest{
		Name:          appName,
		Slug:          appName,
		ZoneID:        zone.ID,
		SubzoneID:     strPtr(subOwner.ID),
		BuildNodeID:   s.h.primaryNodeID,
		TargetNodeID:  s.h.primaryNodeID,
		ProviderID:    "static",
		Port:          int(port),
		PrimaryDomain: fmt.Sprintf("%s.a.%s", appName, domainRoot),
		Resources: applications.ResourceLimits{
			CPUMillicores: 500,
			MemoryMB:      512,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if err != nil {
		return err
	}
	s.zone = zone
	s.subOwner = subOwner
	s.app = app

	appDir := filepath.Join(s.h.primaryNode.appsRoot, app.ID)
	if err := os.MkdirAll(filepath.Join(appDir, "current"), 0o750); err != nil {
		return fmt.Errorf("mkdir app root %s: %w", appDir, err)
	}
	s.appDir = appDir

	ownerSess, _, _, err := s.createScopedSession("owner-"+appName, tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(subOwner.ID),
		Role:      tenancy.RoleOwner,
	})
	if err != nil {
		return err
	}
	s.ownerSess = ownerSess

	otherSess, _, _, err := s.createScopedSession("sibling-"+appName, tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(subSibling.ID),
		Role:      tenancy.RoleOwner,
	})
	if err != nil {
		return err
	}
	s.otherSess = otherSess
	return nil
}

func (s *panelModulesSteps) appBase() string {
	return "/api/v1/apps/" + s.app.ID
}

func (s *panelModulesSteps) nodeBase() string {
	return "/api/v1/nodes/" + s.h.primaryNodeID
}

// --- Domains, TLS & Nginx Studio Steps ---

func (s *panelModulesSteps) whenCreateRedirect(statusCode int, srcPath, dstPath, _ string) error {
	st, _, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/redirects", &s.ownerSess, "", domains.CreateRedirectRequest{
		SourceHost:    s.app.PrimaryDomain,
		SourcePath:    srcPath,
		TargetURL:     "https://" + s.app.PrimaryDomain + dstPath,
		StatusCode:    statusCode,
		PreserveQuery: bddBoolPtr(true),
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST redirects: status=%d body=%s", st, string(body))
	}
	var redir domains.Redirect
	if err := json.Unmarshal(body, &redir); err != nil {
		return err
	}
	s.lastRedir = redir
	s.createdRedirIDs = append(s.createdRedirIDs, redir.ID)
	return nil
}

func (s *panelModulesSteps) thenRedirectAppearsInListing(_ string) error {
	st, _, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/redirects", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET redirects: status=%d body=%s", st, string(body))
	}
	var list []domains.Redirect
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	for _, r := range list {
		if r.ID == s.lastRedir.ID && r.StatusCode == s.lastRedir.StatusCode && r.PreserveQuery {
			return nil
		}
	}
	return fmt.Errorf("created redirect %s not found in listing: %+v", s.lastRedir.ID, list)
}

func (s *panelModulesSteps) whenDeleteRedirect(_ string) error {
	st, _, body, err := s.h.doJSON(http.MethodDelete, s.appBase()+"/redirects/"+s.lastRedir.ID, &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusNoContent {
		return fmt.Errorf("DELETE redirect: status=%d body=%s", st, string(body))
	}
	s.createdRedirIDs = removeID(s.createdRedirIDs, s.lastRedir.ID)
	return nil
}

func (s *panelModulesSteps) thenRedirectListingEmpty(_ string) error {
	st, _, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/redirects", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET redirects: status=%d body=%s", st, string(body))
	}
	var list []domains.Redirect
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	if len(list) != 0 {
		return fmt.Errorf("expected empty redirect listing, got %+v", list)
	}
	return nil
}

func (s *panelModulesSteps) whenUploadValidCert(_ string) error {
	certPEM, keyPEM, err := bddGenerateSelfSignedECDSAPEM(s.app.PrimaryDomain)
	if err != nil {
		return err
	}
	s.lastCertPEM = certPEM
	s.lastCertKeyPEM = keyPEM

	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/certificates", &s.ownerSess, "", domains.UploadCertificateRequest{
		Domain:         s.app.PrimaryDomain,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
		ForceHTTPS:     bddBoolPtr(true),
		HSTSEnabled:    bddBoolPtr(true),
	})
	if err != nil {
		return err
	}
	s.lastCertUploadSt = st
	s.lastCertUploadHdr = hdr
	s.lastCertUploadB = body
	if st == http.StatusCreated {
		var cert domains.Certificate
		if err := json.Unmarshal(body, &cert); err != nil {
			return err
		}
		s.lastCert = cert
		s.createdCertIDs = append(s.createdCertIDs, cert.ID)
	}
	return nil
}

func (s *panelModulesSteps) thenCertUploadSucceededMasked(wantStatus int) error {
	if s.lastCertUploadSt != wantStatus {
		return fmt.Errorf("POST certificates status=%d, want %d (body=%s)", s.lastCertUploadSt, wantStatus, string(s.lastCertUploadB))
	}
	if err := s.h.assertNoStore(s.lastCertUploadHdr, "POST certificates"); err != nil {
		return err
	}
	raw := string(s.lastCertUploadB)
	if strings.Contains(raw, "PRIVATE KEY") || strings.Contains(raw, "private_key_pem") {
		return fmt.Errorf("POST certificates leaked private key material: %s", raw)
	}
	if s.lastCert.ID == "" || !s.lastCert.IsCustom || !s.lastCert.HasPrivateKey || s.lastCert.Domain != s.app.PrimaryDomain {
		return fmt.Errorf("unexpected uploaded certificate metadata: %+v", s.lastCert)
	}
	return nil
}

func (s *panelModulesSteps) thenCertListingMasked(_ string) error {
	st, _, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/certificates", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET certificates status=%d body=%s", st, string(body))
	}
	raw := string(body)
	if strings.Contains(raw, "PRIVATE KEY") || strings.Contains(raw, "private_key_pem") {
		return fmt.Errorf("GET certificates leaked private key material: %s", raw)
	}
	var list []domains.Certificate
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	if len(list) != 1 || list[0].ID != s.lastCert.ID || !list[0].HasPrivateKey {
		return fmt.Errorf("unexpected certificate listing: %+v", list)
	}
	return nil
}

func (s *panelModulesSteps) whenUploadMismatchedCert(_ string) error {
	_, otherKeyPEM, err := bddGenerateSelfSignedECDSAPEM(s.app.PrimaryDomain)
	if err != nil {
		return err
	}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/certificates", &s.ownerSess, "", domains.UploadCertificateRequest{
		Domain:         s.app.PrimaryDomain,
		CertificatePEM: s.lastCertPEM,
		PrivateKeyPEM:  otherKeyPEM,
	})
	if err != nil {
		return err
	}
	s.mismatchProbe = httpProbeResult{name: "POST mismatched certificates", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenMismatchedCertRejected(wantStatus int) error {
	if s.mismatchProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.mismatchProbe.name, s.mismatchProbe.status, wantStatus, string(s.mismatchProbe.body))
	}
	return s.h.assertNoStore(s.mismatchProbe.hdr, s.mismatchProbe.name)
}

func (s *panelModulesSteps) whenDeleteCert(_ string) error {
	st, _, body, err := s.h.doJSON(http.MethodDelete, s.appBase()+"/certificates/"+s.lastCert.ID, &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusNoContent {
		return fmt.Errorf("DELETE certificate status=%d body=%s", st, string(body))
	}
	s.createdCertIDs = removeID(s.createdCertIDs, s.lastCert.ID)
	return nil
}

func (s *panelModulesSteps) thenCertListingEmpty(_ string) error {
	st, _, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/certificates", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET certificates status=%d body=%s", st, string(body))
	}
	var list []domains.Certificate
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	if len(list) != 0 {
		return fmt.Errorf("expected empty certificate listing, got %+v", list)
	}
	return nil
}

func unescapeGherkinQuotes(s string) string {
	return strings.ReplaceAll(s, `\"`, `"`)
}

func (s *panelModulesSteps) whenValidateNginxDirective(directive string, maxBodyMB int, _ string) error {
	cleanDir := unescapeGherkinQuotes(directive)
	s.nginxLastBody = maxBodyMB
	s.nginxLastDir = cleanDir

	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/nginx/validate", &s.ownerSess, "", domains.UpdateNginxSettingsRequest{
		ClientMaxBodyMB:  bddIntPtr(maxBodyMB),
		CustomDirectives: strPtr(cleanDir),
	})
	if err != nil {
		return err
	}
	s.nginxValProbe = httpProbeResult{name: "POST nginx/validate", status: st, hdr: hdr, body: body}
	if st == http.StatusOK {
		var res domains.NginxValidationResult
		if err := json.Unmarshal(body, &res); err != nil {
			return err
		}
		s.nginxValRes = res
	}
	return nil
}

func (s *panelModulesSteps) thenNginxValidationSucceeded(diffToken string) error {
	if s.nginxValProbe.status != http.StatusOK {
		return fmt.Errorf("POST nginx/validate status=%d body=%s", s.nginxValProbe.status, string(s.nginxValProbe.body))
	}
	if err := s.h.assertNoStore(s.nginxValProbe.hdr, "POST nginx/validate"); err != nil {
		return err
	}
	if !s.nginxValRes.Valid {
		return fmt.Errorf("expected valid=true from nginx/validate, got %+v", s.nginxValRes)
	}
	if !strings.Contains(s.nginxValRes.DiffPreview, diffToken) {
		return fmt.Errorf("expected diff_preview containing %q, got %q", diffToken, s.nginxValRes.DiffPreview)
	}
	return nil
}

func (s *panelModulesSteps) whenPersistNginxSettings(_ string) error {
	st, _, body, err := s.h.doJSON(http.MethodPut, s.appBase()+"/nginx", &s.ownerSess, "", domains.UpdateNginxSettingsRequest{
		ClientMaxBodyMB:  bddIntPtr(s.nginxLastBody),
		CustomDirectives: strPtr(s.nginxLastDir),
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("PUT nginx status=%d body=%s", st, string(body))
	}
	return nil
}

func (s *panelModulesSteps) thenNginxSettingsReport(_ string, wantBodyMB int, wantDir string) error {
	cleanDir := unescapeGherkinQuotes(wantDir)
	st, _, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/nginx", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET nginx status=%d body=%s", st, string(body))
	}
	var cfg domains.NginxSettings
	if err := json.Unmarshal(body, &cfg); err != nil {
		return err
	}
	if cfg.ClientMaxBodyMB != wantBodyMB || cfg.CustomDirectives != cleanDir {
		return fmt.Errorf("GET nginx = {maxBody:%d dir:%q}, want {maxBody:%d dir:%q}", cfg.ClientMaxBodyMB, cfg.CustomDirectives, wantBodyMB, cleanDir)
	}
	return nil
}

func (s *panelModulesSteps) whenSubmitNginxBreakout(breakout, _ string) error {
	req := domains.UpdateNginxSettingsRequest{CustomDirectives: strPtr(breakout)}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/nginx/validate", &s.ownerSess, "", req)
	if err != nil {
		return err
	}
	s.nginxBreakoutVal = httpProbeResult{name: "POST nginx/validate breakout", status: st, hdr: hdr, body: body}

	st, hdr, body, err = s.h.doJSON(http.MethodPut, s.appBase()+"/nginx", &s.ownerSess, "", req)
	if err != nil {
		return err
	}
	s.nginxBreakoutPut = httpProbeResult{name: "PUT nginx breakout", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenNginxBreakoutRejected(wantStatus int) error {
	if s.nginxBreakoutVal.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.nginxBreakoutVal.name, s.nginxBreakoutVal.status, wantStatus, string(s.nginxBreakoutVal.body))
	}
	if err := s.h.assertNoStore(s.nginxBreakoutVal.hdr, s.nginxBreakoutVal.name); err != nil {
		return err
	}
	if s.nginxBreakoutPut.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.nginxBreakoutPut.name, s.nginxBreakoutPut.status, wantStatus, string(s.nginxBreakoutPut.body))
	}
	return nil
}

func (s *panelModulesSteps) probeEndpoints(probes []struct {
	name   string
	method string
	path   string
	body   any
}) error {
	s.otherProbes = nil
	s.unauthProbes = nil
	for _, p := range probes {
		st, hdr, body, err := s.h.doJSON(p.method, p.path, &s.otherSess, "", p.body)
		if err != nil {
			return err
		}
		s.otherProbes = append(s.otherProbes, httpProbeResult{name: "other " + p.name, status: st, hdr: hdr, body: body})

		st, hdr, body, err = s.h.doJSON(p.method, p.path, nil, "", p.body)
		if err != nil {
			return err
		}
		s.unauthProbes = append(s.unauthProbes, httpProbeResult{name: "unauth " + p.name, status: st, hdr: hdr, body: body})
	}
	return nil
}

func (s *panelModulesSteps) whenProbeDomainsAuth(_ string) error {
	base := s.appBase()
	return s.probeEndpoints([]struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"GET certificates", http.MethodGet, base + "/certificates", nil},
		{"POST certificates", http.MethodPost, base + "/certificates", domains.UploadCertificateRequest{Domain: s.app.PrimaryDomain, CertificatePEM: "x", PrivateKeyPEM: "y"}},
		{"DELETE certificate", http.MethodDelete, base + "/certificates/cert_missing", nil},
		{"GET redirects", http.MethodGet, base + "/redirects", nil},
		{"POST redirects", http.MethodPost, base + "/redirects", domains.CreateRedirectRequest{SourcePath: "/a", TargetURL: "/b", StatusCode: 302}},
		{"DELETE redirect", http.MethodDelete, base + "/redirects/redir_missing", nil},
		{"GET nginx", http.MethodGet, base + "/nginx", nil},
		{"PUT nginx", http.MethodPut, base + "/nginx", domains.UpdateNginxSettingsRequest{ClientMaxBodyMB: bddIntPtr(32)}},
		{"POST nginx/validate", http.MethodPost, base + "/nginx/validate", domains.UpdateNginxSettingsRequest{ClientMaxBodyMB: bddIntPtr(32)}},
	})
}

func (s *panelModulesSteps) thenOtherAndUnauthProbesMatch(wantOther, wantUnauth int) error {
	if len(s.otherProbes) == 0 || len(s.unauthProbes) == 0 {
		return errors.New("no auth probes recorded")
	}
	for _, p := range s.otherProbes {
		if p.status != wantOther {
			return fmt.Errorf("%s status=%d, want %d (body=%s)", p.name, p.status, wantOther, string(p.body))
		}
	}
	for _, p := range s.unauthProbes {
		if p.status != wantUnauth {
			return fmt.Errorf("%s status=%d, want %d (body=%s)", p.name, p.status, wantUnauth, string(p.body))
		}
	}
	return nil
}

// --- Cron, Databases & Backups Steps ---

func (s *panelModulesSteps) whenAttemptForbiddenCronJobs(_ string) error {
	s.cronRejectProbes = nil
	forbidden := [][]string{
		{"/bin/sh", "-c", "id"},
		{"/usr/bin/bash", "-c", "id"},
		{"/usr/bin/env", "bash", "-c", "id"},
		{"/bin/echo;id", "oops"},
		{"echo", "relative-forbidden"},
	}
	for _, argv := range forbidden {
		st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/cron", &s.ownerSess, "", cron.CreateJobRequest{
			Name:        "bad-job",
			Schedule:    "*/5 * * * *",
			CommandArgv: argv,
		})
		if err != nil {
			return err
		}
		s.cronRejectProbes = append(s.cronRejectProbes, httpProbeResult{
			name:   fmt.Sprintf("POST cron %v", argv),
			status: st,
			hdr:    hdr,
			body:   body,
		})
	}
	return nil
}

func (s *panelModulesSteps) thenForbiddenCronRejected(wantStatus int) error {
	if len(s.cronRejectProbes) == 0 {
		return errors.New("no forbidden cron probes recorded")
	}
	for _, p := range s.cronRejectProbes {
		if p.status != wantStatus {
			return fmt.Errorf("%s status=%d, want %d (body=%s)", p.name, p.status, wantStatus, string(p.body))
		}
	}
	return nil
}

func (s *panelModulesSteps) whenCreateSafeCronJob(bin, arg, schedule string) error {
	st, _, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/cron", &s.ownerSess, "", cron.CreateJobRequest{
		Name:        "echo-check",
		Schedule:    schedule,
		CommandArgv: []string{bin, arg},
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST valid cron status=%d body=%s", st, string(body))
	}
	var job cron.CronJob
	if err := json.Unmarshal(body, &job); err != nil {
		return err
	}
	s.lastCronJob = job
	s.createdCronIDs = append(s.createdCronIDs, job.ID)
	return nil
}

func (s *panelModulesSteps) thenSystemdUnitRenderedForCron(bin, arg string) error {
	matches, err := filepath.Glob(filepath.Join(s.h.primaryNode.systemdDir, "*"+s.lastCronJob.ID+"*.service"))
	if err != nil || len(matches) != 1 {
		return fmt.Errorf("expected 1 rendered systemd unit for cron %s in %s, got %v err=%v", s.lastCronJob.ID, s.h.primaryNode.systemdDir, matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		return err
	}
	unitStr := string(raw)
	if !strings.Contains(unitStr, "ExecStart="+bin) || !strings.Contains(unitStr, arg) {
		return fmt.Errorf("systemd unit %s missing ExecStart=%s / %s: %s", matches[0], bin, arg, unitStr)
	}
	return nil
}

func (s *panelModulesSteps) whenTriggerCronRunNow() error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/cron/"+s.lastCronJob.ID+"/run", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	s.lastCronRunSt = st
	s.lastCronRunHdr = hdr
	if st == http.StatusOK {
		var run cron.CronRun
		if err := json.Unmarshal(body, &run); err != nil {
			return err
		}
		s.lastCronRun = run
	}
	return nil
}

func (s *panelModulesSteps) thenCronRunNowSucceeded(wantStatus, wantExit int) error {
	if s.lastCronRunSt != wantStatus {
		return fmt.Errorf("POST cron/run status=%d, want %d", s.lastCronRunSt, wantStatus)
	}
	if err := s.h.assertNoStore(s.lastCronRunHdr, "POST cron/run"); err != nil {
		return err
	}
	if s.lastCronRun.ExitCode == nil || *s.lastCronRun.ExitCode != wantExit {
		return fmt.Errorf("cron run exit_code=%v, want %d", s.lastCronRun.ExitCode, wantExit)
	}
	if !strings.Contains(s.lastCronRun.Output, "dry-run ok") {
		return fmt.Errorf("expected dry-run output containing 'dry-run ok', got %q", s.lastCronRun.Output)
	}
	return nil
}

func (s *panelModulesSteps) thenCronRunsHistoryRecorded(wantExit int) error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/cron/"+s.lastCronJob.ID+"/runs", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET cron/runs status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET cron/runs"); err != nil {
		return err
	}
	var runs []cron.CronRun
	if err := json.Unmarshal(body, &runs); err != nil {
		return err
	}
	if len(runs) != 1 || runs[0].ID != s.lastCronRun.ID || runs[0].TriggeredBy != "manual" || runs[0].ExitCode == nil || *runs[0].ExitCode != wantExit {
		return fmt.Errorf("unexpected cron runs history: %+v", runs)
	}
	return nil
}

func (s *panelModulesSteps) whenDeleteCronJob() error {
	st, _, body, err := s.h.doJSON(http.MethodDelete, s.appBase()+"/cron/"+s.lastCronJob.ID, &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusNoContent {
		return fmt.Errorf("DELETE cron status=%d body=%s", st, string(body))
	}
	s.createdCronIDs = removeID(s.createdCronIDs, s.lastCronJob.ID)
	return nil
}

func (s *panelModulesSteps) thenCronJobListingEmpty(_ string) error {
	st, _, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/cron", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET cron status=%d body=%s", st, string(body))
	}
	var list []cron.CronJob
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	if len(list) != 0 {
		return fmt.Errorf("expected empty cron listing, got %+v", list)
	}
	return nil
}

func (s *panelModulesSteps) whenProvisionManagedDB(engine, dbName, user, _ string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/databases", &s.ownerSess, "", databases.CreateDatabaseRequest{
		Engine:       engine,
		DatabaseName: dbName,
		Username:     user,
	})
	if err != nil {
		return err
	}
	s.lastDBCreateSt = st
	s.lastDBCreateHdr = hdr
	if st == http.StatusCreated {
		var created databases.ProvisionedDatabase
		if err := json.Unmarshal(body, &created); err != nil {
			return err
		}
		s.lastDB = created
		s.createdDBIDs = append(s.createdDBIDs, created.ID)
	}
	return nil
}

func (s *panelModulesSteps) thenDBProvisionSucceeded(wantStatus int) error {
	if s.lastDBCreateSt != wantStatus {
		return fmt.Errorf("POST databases status=%d, want %d", s.lastDBCreateSt, wantStatus)
	}
	if err := s.h.assertNoStore(s.lastDBCreateHdr, "POST databases"); err != nil {
		return err
	}
	if s.lastDB.ID == "" || s.lastDB.Password == "" || !strings.Contains(s.lastDB.MaskedDSN, databases.MaskedPasswordToken) {
		return fmt.Errorf("unexpected provisioned database: %+v", s.lastDB)
	}
	return nil
}

func (s *panelModulesSteps) thenDBListingMasksPassword() error {
	st, _, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/databases", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET databases status=%d body=%s", st, string(body))
	}
	if strings.Contains(string(body), s.lastDB.Password) {
		return errors.New("GET databases leaked plaintext password")
	}
	var list []databases.DatabaseAttachment
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	if len(list) != 1 || list[0].ID != s.lastDB.ID {
		return fmt.Errorf("unexpected databases listing: %+v", list)
	}
	return nil
}

func (s *panelModulesSteps) whenRotateDBPassword() error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/databases/"+s.lastDB.ID+"/rotate-password", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	s.lastDBRotSt = st
	s.lastDBRotHdr = hdr
	if st == http.StatusOK {
		var rot databases.RotatedDatabaseCredentials
		if err := json.Unmarshal(body, &rot); err != nil {
			return err
		}
		s.lastDBRot = rot
	}
	return nil
}

func (s *panelModulesSteps) thenDBRotationSucceeded(wantStatus int) error {
	if s.lastDBRotSt != wantStatus {
		return fmt.Errorf("POST rotate-password status=%d, want %d", s.lastDBRotSt, wantStatus)
	}
	if err := s.h.assertNoStore(s.lastDBRotHdr, "POST databases/rotate-password"); err != nil {
		return err
	}
	if s.lastDBRot.Password == "" || s.lastDBRot.Password == s.lastDB.Password {
		return errors.New("rotated database password must be non-empty and differ from initial password")
	}
	return nil
}

func (s *panelModulesSteps) whenDumpDBDefaultPath() error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/databases/"+s.lastDB.ID+"/dump", &s.ownerSess, "", databases.DumpDatabaseRequest{})
	if err != nil {
		return err
	}
	s.lastDumpSt = st
	s.lastDumpHdr = hdr
	if st == http.StatusOK {
		var res databases.DumpDatabaseResult
		if err := json.Unmarshal(body, &res); err != nil {
			return err
		}
		s.lastDump = res
	}
	return nil
}

func (s *panelModulesSteps) thenDBDumpSucceeded(wantStatus int) error {
	if s.lastDumpSt != wantStatus {
		return fmt.Errorf("POST databases/dump status=%d, want %d", s.lastDumpSt, wantStatus)
	}
	if err := s.h.assertNoStore(s.lastDumpHdr, "POST databases/dump"); err != nil {
		return err
	}
	wantPrefix := filepath.Join(s.h.primaryNode.dumpsDir, s.app.ID) + string(filepath.Separator)
	if s.lastDump.SizeBytes <= 0 || s.lastDump.SHA256 == "" || !strings.HasPrefix(s.lastDump.OutputPath, wantPrefix) {
		return fmt.Errorf("unexpected dump result: %+v (want prefix %s)", s.lastDump, wantPrefix)
	}
	if _, err := os.Stat(s.lastDump.OutputPath); err != nil {
		return fmt.Errorf("dump file missing on disk at %s: %w", s.lastDump.OutputPath, err)
	}
	return nil
}

func (s *panelModulesSteps) whenAttemptEscapedDBDumps() error {
	dumpURL := s.appBase() + "/databases/" + s.lastDB.ID + "/dump"
	st, hdr, body, err := s.h.doJSON(http.MethodPost, dumpURL, &s.ownerSess, "", databases.DumpDatabaseRequest{
		OutputPath: s.h.primaryNode.dumpsDir + "/" + s.app.ID + "/../other/escape.sql.gz",
	})
	if err != nil {
		return err
	}
	s.dumpTravProbe = httpProbeResult{name: "POST databases/dump traversal", status: st, hdr: hdr, body: body}

	st, hdr, body, err = s.h.doJSON(http.MethodPost, dumpURL, &s.ownerSess, "", databases.DumpDatabaseRequest{
		OutputPath: "/tmp/outside-dumps/evil.sql.gz",
	})
	if err != nil {
		return err
	}
	s.dumpOutRootProbe = httpProbeResult{name: "POST databases/dump out-of-root", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenEscapedDBDumpsRejected(wantTrav, wantOutRoot int) error {
	if s.dumpTravProbe.status != wantTrav {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.dumpTravProbe.name, s.dumpTravProbe.status, wantTrav, string(s.dumpTravProbe.body))
	}
	if err := s.h.assertNoStore(s.dumpTravProbe.hdr, s.dumpTravProbe.name); err != nil {
		return err
	}
	if s.dumpOutRootProbe.status != wantOutRoot {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.dumpOutRootProbe.name, s.dumpOutRootProbe.status, wantOutRoot, string(s.dumpOutRootProbe.body))
	}
	return s.h.assertNoStore(s.dumpOutRootProbe.hdr, s.dumpOutRootProbe.name)
}

func (s *panelModulesSteps) givenCanaryFileOnDisk(relPath, content, _ string) error {
	full := filepath.Join(s.appDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(full, []byte(content), 0o640); err != nil {
		return err
	}
	s.canaryFile = full
	s.canaryOriginal = content
	return nil
}

func (s *panelModulesSteps) whenAttemptTraversalBackupTarget(localPath string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/backup-targets", nil, s.h.adminBearer, backups.CreateTargetRequest{
		Name:   "bdd-bad-traversal-" + fmt.Sprint(s.h.nextSeq()),
		Kind:   backups.TargetKindLocal,
		Config: backups.TargetConfig{LocalPath: localPath},
	})
	if err != nil {
		return err
	}
	s.backupTravProbe = httpProbeResult{name: "POST traversal backup-target", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenTraversalBackupTargetRejected(wantStatus int) error {
	if s.backupTravProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.backupTravProbe.name, s.backupTravProbe.status, wantStatus, string(s.backupTravProbe.body))
	}
	return s.h.assertNoStore(s.backupTravProbe.hdr, s.backupTravProbe.name)
}

func (s *panelModulesSteps) whenTriggerOutOfRootBackup(_ string) error {
	outsideDir, err := os.MkdirTemp("", "hpbdd-outside-bkp-*")
	if err != nil {
		return err
	}
	s.outsideBackupDir = outsideDir

	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/backup-targets", nil, s.h.adminBearer, backups.CreateTargetRequest{
		Name:   fmt.Sprintf("bdd-outside-%d", s.h.nextSeq()),
		Kind:   backups.TargetKindLocal,
		Config: backups.TargetConfig{LocalPath: outsideDir},
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST outside backup-target status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST outside backup-target"); err != nil {
		return err
	}
	var tgt backups.BackupTarget
	if err := json.Unmarshal(body, &tgt); err != nil {
		return err
	}
	s.createdTargetIDs = append(s.createdTargetIDs, tgt.ID)

	st, hdr, body, err = s.h.doJSON(http.MethodPost, s.appBase()+"/backups", &s.ownerSess, "", backups.TriggerBackupRequest{
		TargetID:         tgt.ID,
		IncludeFiles:     bddBoolPtr(true),
		IncludeDatabases: bddBoolPtr(false),
		Encrypt:          bddBoolPtr(true),
	})
	if err != nil {
		return err
	}
	s.backupOutRootProbe = httpProbeResult{name: "POST backups out-of-root", status: st, hdr: hdr, body: body}

	_, _, _, _ = s.h.doJSON(http.MethodDelete, "/api/v1/backup-targets/"+tgt.ID, nil, s.h.adminBearer, nil)
	s.createdTargetIDs = removeID(s.createdTargetIDs, tgt.ID)
	return nil
}

func (s *panelModulesSteps) thenOutOfRootBackupRejected(wantStatus int) error {
	if s.backupOutRootProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.backupOutRootProbe.name, s.backupOutRootProbe.status, wantStatus, string(s.backupOutRootProbe.body))
	}
	return s.h.assertNoStore(s.backupOutRootProbe.hdr, s.backupOutRootProbe.name)
}

func (s *panelModulesSteps) whenTriggerAllowedEncryptedBackup(_ string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/backup-targets", nil, s.h.adminBearer, backups.CreateTargetRequest{
		Name:   fmt.Sprintf("bdd-local-%d", s.h.nextSeq()),
		Kind:   backups.TargetKindLocal,
		Config: backups.TargetConfig{LocalPath: s.h.primaryNode.backupsDir},
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST local backup-target status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST local backup-target"); err != nil {
		return err
	}
	var tgt backups.BackupTarget
	if err := json.Unmarshal(body, &tgt); err != nil {
		return err
	}
	s.createdTargetIDs = append(s.createdTargetIDs, tgt.ID)

	st, hdr, body, err = s.h.doJSON(http.MethodPost, s.appBase()+"/backups", &s.ownerSess, "", backups.TriggerBackupRequest{
		TargetID:         tgt.ID,
		IncludeFiles:     bddBoolPtr(true),
		IncludeDatabases: bddBoolPtr(false),
		Encrypt:          bddBoolPtr(true),
	})
	if err != nil {
		return err
	}
	s.lastSnapSt = st
	s.lastSnapHdr = hdr
	if st == http.StatusCreated {
		var snap backups.BackupSnapshot
		if err := json.Unmarshal(body, &snap); err != nil {
			return err
		}
		s.lastSnap = snap
		s.createdSnapIDs = append(s.createdSnapIDs, snap.ID)
	}
	return nil
}

func (s *panelModulesSteps) thenEncryptedBackupSucceeded(wantStatus int) error {
	if s.lastSnapSt != wantStatus {
		return fmt.Errorf("POST backups status=%d, want %d", s.lastSnapSt, wantStatus)
	}
	if err := s.h.assertNoStore(s.lastSnapHdr, "POST backups"); err != nil {
		return err
	}
	if s.lastSnap.ID == "" || s.lastSnap.Status != backups.SnapshotStatusCompleted || !s.lastSnap.Encrypted || s.lastSnap.SizeBytes <= 0 {
		return fmt.Errorf("unexpected backup snapshot: %+v", s.lastSnap)
	}
	if !strings.HasSuffix(s.lastSnap.StoragePath, ".tar.gz.enc") {
		return fmt.Errorf("expected .tar.gz.enc storage_path, got %q", s.lastSnap.StoragePath)
	}
	encBytes, err := os.ReadFile(s.lastSnap.StoragePath)
	if err != nil {
		return fmt.Errorf("read encrypted snapshot %s: %w", s.lastSnap.StoragePath, err)
	}
	if bytes.Contains(encBytes, []byte(s.canaryOriginal)) {
		return errors.New("encrypted backup snapshot contains plaintext canary bytes on disk")
	}
	return nil
}

func (s *panelModulesSteps) whenCorruptAndRestoreBackup(_ string) error {
	if err := os.WriteFile(s.canaryFile, []byte("CORRUPTED_BY_BDD\n"), 0o640); err != nil {
		return err
	}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/backups/"+s.lastSnap.ID+"/restore", &s.ownerSess, "", backups.RestoreBackupRequest{
		RestoreFiles:     bddBoolPtr(true),
		RestoreDatabases: bddBoolPtr(false),
	})
	if err != nil {
		return err
	}
	s.lastRestoreSt = st
	s.lastRestoreHdr = hdr
	if st == http.StatusOK {
		var res backups.RestoreBackupResult
		if err := json.Unmarshal(body, &res); err != nil {
			return err
		}
		s.lastRestoreRes = res
	}
	return nil
}

func (s *panelModulesSteps) thenBackupRestoreSucceeded(wantStatus int, wantContent string) error {
	if s.lastRestoreSt != wantStatus {
		return fmt.Errorf("POST backup restore status=%d, want %d", s.lastRestoreSt, wantStatus)
	}
	if err := s.h.assertNoStore(s.lastRestoreHdr, "POST backup restore"); err != nil {
		return err
	}
	if !s.lastRestoreRes.Restored || s.lastRestoreRes.FilesRestored < 1 {
		return fmt.Errorf("unexpected restore result: %+v", s.lastRestoreRes)
	}
	got, err := os.ReadFile(s.canaryFile)
	if err != nil {
		return err
	}
	if string(got) != wantContent {
		return fmt.Errorf("restored canary = %q, want %q", string(got), wantContent)
	}
	return nil
}

func (s *panelModulesSteps) whenProbeOpsAuth(_ string) error {
	base := s.appBase()
	if err := s.probeEndpoints([]struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"GET cron", http.MethodGet, base + "/cron", nil},
		{"POST cron", http.MethodPost, base + "/cron", cron.CreateJobRequest{Name: "x", Schedule: "@hourly", CommandArgv: []string{"/bin/true"}}},
		{"GET databases", http.MethodGet, base + "/databases", nil},
		{"POST databases", http.MethodPost, base + "/databases", databases.CreateDatabaseRequest{Engine: "postgres", DatabaseName: "idor_db", Username: "idor_user"}},
		{"GET backup-policy", http.MethodGet, base + "/backup-policy", nil},
		{"GET backups", http.MethodGet, base + "/backups", nil},
		{"POST backups", http.MethodPost, base + "/backups", backups.TriggerBackupRequest{TargetID: "tgt_missing", IncludeFiles: bddBoolPtr(true), IncludeDatabases: bddBoolPtr(false)}},
	}); err != nil {
		return err
	}
	st, _, _, err := s.h.doJSON(http.MethodGet, "/api/v1/backup-targets", &s.otherSess, "", nil)
	if err != nil {
		return err
	}
	s.nonAdminStatus = st
	return nil
}

func (s *panelModulesSteps) thenOpsAuthProbesMatch(wantOther, wantUnauth, wantNonAdmin int) error {
	if err := s.thenOtherAndUnauthProbesMatch(wantOther, wantUnauth); err != nil {
		return err
	}
	if s.nonAdminStatus != wantNonAdmin {
		return fmt.Errorf("non-admin GET /api/v1/backup-targets status=%d, want %d", s.nonAdminStatus, wantNonAdmin)
	}
	return nil
}

// --- Security, Host Services, 2FA & API Tokens Steps ---

func (s *panelModulesSteps) whenCreateFirewallAllowRule(port string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.nodeBase()+"/firewall", nil, s.h.adminBearer, security.CreateFirewallRuleRequest{
		Direction:  "in",
		Action:     "allow",
		Protocol:   "tcp",
		PortRange:  port,
		SourceCIDR: "Anywhere",
		Comment:    "bdd allow https",
	})
	if err != nil {
		return err
	}
	s.lastFWCreateSt = st
	s.lastFWCreateHdr = hdr
	if st == http.StatusCreated {
		var rule security.FirewallRule
		if err := json.Unmarshal(body, &rule); err != nil {
			return err
		}
		s.lastFWRule = rule
		s.createdFWIDs = append(s.createdFWIDs, rule.ID)
	}
	return nil
}

func (s *panelModulesSteps) thenFirewallRuleCreatedAndListed(wantStatus int) error {
	if s.lastFWCreateSt != wantStatus {
		return fmt.Errorf("POST firewall status=%d, want %d", s.lastFWCreateSt, wantStatus)
	}
	if err := s.h.assertNoStore(s.lastFWCreateHdr, "POST firewall"); err != nil {
		return err
	}
	st, _, body, err := s.h.doJSON(http.MethodGet, s.nodeBase()+"/firewall", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET firewall status=%d body=%s", st, string(body))
	}
	var snap security.FirewallRulesSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return err
	}
	for _, r := range snap.Rules {
		if r.ID == s.lastFWRule.ID {
			return nil
		}
	}
	return fmt.Errorf("created firewall rule %s not found in snapshot: %+v", s.lastFWRule.ID, snap.Rules)
}

func (s *panelModulesSteps) whenAttemptAntiLockoutRules(p1, p2, p3, p4, pReject string) error {
	s.fwDenyProbes = nil
	reqs := []security.CreateFirewallRuleRequest{
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: p1, SourceCIDR: "Anywhere", Comment: "anti-lockout"},
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: p2, SourceCIDR: "Anywhere", Comment: "anti-lockout"},
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: p3, SourceCIDR: "Anywhere", Comment: "anti-lockout"},
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: p4, SourceCIDR: "Anywhere", Comment: "anti-lockout"},
		{Direction: "in", Action: "reject", Protocol: "tcp", PortRange: pReject, SourceCIDR: "Anywhere", Comment: "reject-probe"},
	}
	for _, req := range reqs {
		st, hdr, body, err := s.h.doJSON(http.MethodPost, s.nodeBase()+"/firewall", nil, s.h.adminBearer, req)
		if err != nil {
			return err
		}
		s.fwDenyProbes = append(s.fwDenyProbes, httpProbeResult{
			name:   fmt.Sprintf("POST firewall %s tcp/%s", req.Action, req.PortRange),
			status: st,
			hdr:    hdr,
			body:   body,
		})
	}
	return nil
}

func (s *panelModulesSteps) thenAntiLockoutRulesRejected(wantStatus int) error {
	if len(s.fwDenyProbes) == 0 {
		return errors.New("no firewall anti-lockout probes recorded")
	}
	for _, p := range s.fwDenyProbes {
		if p.status != wantStatus {
			return fmt.Errorf("%s status=%d, want %d (body=%s)", p.name, p.status, wantStatus, string(p.body))
		}
		if err := s.h.assertNoStore(p.hdr, p.name); err != nil {
			return err
		}
	}
	return nil
}

func (s *panelModulesSteps) thenNonAdminFirewallForbidden(wantStatus int) error {
	st, _, _, err := s.h.doJSON(http.MethodGet, s.nodeBase()+"/firewall", &s.otherSess, "", nil)
	if err != nil {
		return err
	}
	if st != wantStatus {
		return fmt.Errorf("non-admin GET firewall status=%d, want %d", st, wantStatus)
	}
	return nil
}

func (s *panelModulesSteps) whenDeleteFirewallRule() error {
	st, hdr, _, err := s.h.doJSON(http.MethodDelete, s.nodeBase()+"/firewall/"+s.lastFWRule.ID, nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	s.lastFWDelSt = st
	s.lastFWDelHdr = hdr
	if st == http.StatusNoContent {
		s.createdFWIDs = removeID(s.createdFWIDs, s.lastFWRule.ID)
	}
	return nil
}

func (s *panelModulesSteps) thenFirewallRuleDeleted(wantStatus int) error {
	if s.lastFWDelSt != wantStatus {
		return fmt.Errorf("DELETE firewall status=%d, want %d", s.lastFWDelSt, wantStatus)
	}
	return s.h.assertNoStore(s.lastFWDelHdr, "DELETE firewall")
}

func (s *panelModulesSteps) whenCreateSiteRules(allowPath, denyPath, basicPath, user, pass string) error {
	s.siteCreateProbes = nil
	s.basicAuthPass = pass
	reqs := []security.CreateSiteRuleRequest{
		{Kind: security.SiteRuleIPAllow, PathPrefix: allowPath, CIDR: "203.0.113.10/32", Label: "office"},
		{Kind: security.SiteRuleIPDeny, PathPrefix: denyPath, CIDR: "198.51.100.0/24", Label: "blocked"},
		{Kind: security.SiteRuleBasicAuth, PathPrefix: basicPath, Username: user, Password: pass, Label: "ops"},
	}
	for _, req := range reqs {
		st, hdr, body, err := s.h.doJSON(http.MethodPost, s.appBase()+"/security/rules", &s.ownerSess, "", req)
		if err != nil {
			return err
		}
		s.siteCreateProbes = append(s.siteCreateProbes, httpProbeResult{
			name:   "POST site rule " + string(req.Kind),
			status: st,
			hdr:    hdr,
			body:   body,
		})
		if st == http.StatusCreated {
			var rule security.SiteRule
			if err := json.Unmarshal(body, &rule); err != nil {
				return err
			}
			s.createdSiteRuleIDs = append(s.createdSiteRuleIDs, rule.ID)
			if req.Kind == security.SiteRuleBasicAuth {
				s.basicAuthRuleID = rule.ID
				if rule.MaskedValue != security.MaskedCredentialValue {
					return fmt.Errorf("basic_auth masked_value=%q, want %q", rule.MaskedValue, security.MaskedCredentialValue)
				}
			}
		}
	}
	return nil
}

func (s *panelModulesSteps) thenSiteRulesCreatedMasked(wantStatus int) error {
	if len(s.siteCreateProbes) != 3 {
		return fmt.Errorf("expected 3 site rule creation probes, got %d", len(s.siteCreateProbes))
	}
	for _, p := range s.siteCreateProbes {
		if p.status != wantStatus {
			return fmt.Errorf("%s status=%d, want %d (body=%s)", p.name, p.status, wantStatus, string(p.body))
		}
		if err := s.h.assertNoStore(p.hdr, p.name); err != nil {
			return err
		}
		if strings.Contains(string(p.body), s.basicAuthPass) {
			return fmt.Errorf("%s leaked plaintext basic_auth password", p.name)
		}
	}
	return nil
}

func (s *panelModulesSteps) thenSiteRulesListingMasked() error {
	st, _, body, err := s.h.doJSON(http.MethodGet, s.appBase()+"/security/rules", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET security/rules status=%d body=%s", st, string(body))
	}
	raw := string(body)
	if strings.Contains(raw, s.basicAuthPass) || strings.Contains(raw, "$2y$") {
		return errors.New("GET security/rules leaked plaintext password or raw bcrypt hash")
	}
	var snap security.SiteRulesSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return err
	}
	if len(snap.Rules) != 3 {
		return fmt.Errorf("expected 3 site rules, got %d", len(snap.Rules))
	}
	return nil
}

func (s *panelModulesSteps) thenBasicAuthCiphertextDecrypts(wantPrefix string) error {
	var ct []byte
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.h.pgPool.QueryRow(ctx, `SELECT value_ciphertext FROM security_site_rules WHERE id = $1`, s.basicAuthRuleID).Scan(&ct); err != nil {
		return fmt.Errorf("query basic_auth ciphertext: %w", err)
	}
	pt, err := s.h.encryptor.Decrypt(ct)
	if err != nil {
		return fmt.Errorf("decrypt basic_auth ciphertext: %w", err)
	}
	if !strings.HasPrefix(string(pt), wantPrefix) {
		return fmt.Errorf("decrypted basic_auth entry = %q, want prefix %q", string(pt), wantPrefix)
	}
	return nil
}

func (s *panelModulesSteps) whenProbeSiteRulesAuth(_ string) error {
	base := s.appBase() + "/security/rules"
	return s.probeEndpoints([]struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"GET site rules", http.MethodGet, base, nil},
		{"POST site rule", http.MethodPost, base, security.CreateSiteRuleRequest{Kind: security.SiteRuleIPDeny, PathPrefix: "/", CIDR: "192.0.2.1/32"}},
		{"DELETE site rule", http.MethodDelete, base + "/" + s.basicAuthRuleID, nil},
	})
}

func (s *panelModulesSteps) whenQueryHostServicesAndFail2Ban() error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, s.nodeBase()+"/services", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	s.servicesProbe = httpProbeResult{name: "GET services", status: st, hdr: hdr, body: body}
	if st == http.StatusOK {
		if err := json.Unmarshal(body, &s.servicesSnap); err != nil {
			return err
		}
	}

	st, hdr, body, err = s.h.doJSON(http.MethodGet, s.nodeBase()+"/fail2ban", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	s.fail2banProbe = httpProbeResult{name: "GET fail2ban", status: st, hdr: hdr, body: body}
	if st == http.StatusOK {
		if err := json.Unmarshal(body, &s.fail2banSnap); err != nil {
			return err
		}
	}
	return nil
}

func (s *panelModulesSteps) thenHostServicesReturned(wantStatus, wantCount int) error {
	if s.servicesProbe.status != wantStatus {
		return fmt.Errorf("GET services status=%d, want %d (body=%s)", s.servicesProbe.status, wantStatus, string(s.servicesProbe.body))
	}
	if err := s.h.assertNoStore(s.servicesProbe.hdr, "GET services"); err != nil {
		return err
	}
	if len(s.servicesSnap.Services) != wantCount {
		return fmt.Errorf("expected %d allowlisted services, got %d", wantCount, len(s.servicesSnap.Services))
	}
	return nil
}

func (s *panelModulesSteps) thenFail2BanReturned(wantStatus int, wantJail string) error {
	if s.fail2banProbe.status != wantStatus {
		return fmt.Errorf("GET fail2ban status=%d, want %d (body=%s)", s.fail2banProbe.status, wantStatus, string(s.fail2banProbe.body))
	}
	if err := s.h.assertNoStore(s.fail2banProbe.hdr, "GET fail2ban"); err != nil {
		return err
	}
	if !s.fail2banSnap.Available || len(s.fail2banSnap.Jails) == 0 || s.fail2banSnap.Jails[0].Name != wantJail {
		return fmt.Errorf("unexpected fail2ban snapshot: %+v", s.fail2banSnap)
	}
	return nil
}

func (s *panelModulesSteps) whenAttemptRestartUnlistedService(svcName string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.nodeBase()+"/services/"+svcName+"/restart", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	s.unlistedSvcProbe = httpProbeResult{name: "POST unlisted service restart", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenUnlistedServiceRejected(wantStatus int) error {
	if s.unlistedSvcProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.unlistedSvcProbe.name, s.unlistedSvcProbe.status, wantStatus, string(s.unlistedSvcProbe.body))
	}
	return s.h.assertNoStore(s.unlistedSvcProbe.hdr, s.unlistedSvcProbe.name)
}

func (s *panelModulesSteps) givenDedicated2FAUser() error {
	sess, email, pass, err := s.createScopedSession("totp-bdd", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(s.zone.ID),
		SubzoneID: strPtr(s.subOwner.ID),
		Role:      tenancy.RoleOwner,
	})
	if err != nil {
		return err
	}
	s.totpSess = sess
	s.totpEmail = email
	s.totpPassword = pass

	st, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/auth/2fa/status", &s.totpSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET 2fa/status status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET 2fa/status"); err != nil {
		return err
	}
	var status security.TOTPStatus
	if err := json.Unmarshal(body, &status); err != nil {
		return err
	}
	if status.Enabled {
		return fmt.Errorf("expected fresh user 2FA enabled=false, got %+v", status)
	}
	return nil
}

func (s *panelModulesSteps) whenEnroll2FASetup() error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/auth/2fa/setup", &s.totpSess, "", nil)
	if err != nil {
		return err
	}
	s.totpSetupProbe = httpProbeResult{name: "POST 2fa/setup", status: st, hdr: hdr, body: body}
	if st == http.StatusOK {
		if err := json.Unmarshal(body, &s.totpSetup); err != nil {
			return err
		}
	}
	return nil
}

func (s *panelModulesSteps) then2FASetupReturned(wantStatus, wantCodes int) error {
	if s.totpSetupProbe.status != wantStatus {
		return fmt.Errorf("POST 2fa/setup status=%d, want %d (body=%s)", s.totpSetupProbe.status, wantStatus, string(s.totpSetupProbe.body))
	}
	if err := s.h.assertNoStore(s.totpSetupProbe.hdr, "POST 2fa/setup"); err != nil {
		return err
	}
	if s.totpSetup.Secret == "" || !strings.HasPrefix(s.totpSetup.OTPAuthURI, "otpauth://totp/") || len(s.totpSetup.RecoveryCodes) != wantCodes {
		return fmt.Errorf("unexpected 2FA setup response: secret_len=%d uri=%q codes=%d", len(s.totpSetup.Secret), s.totpSetup.OTPAuthURI, len(s.totpSetup.RecoveryCodes))
	}
	return nil
}

func (s *panelModulesSteps) invalidTOTPCode() (string, error) {
	realCode, err := bddComputeTOTPCode(s.totpSetup.Secret, time.Now())
	if err != nil {
		return "", err
	}
	if realCode == "000000" {
		return "111111", nil
	}
	return "000000", nil
}

func (s *panelModulesSteps) whenVerify2FAInvalid() error {
	badCode, err := s.invalidTOTPCode()
	if err != nil {
		return err
	}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/auth/2fa/verify", &s.totpSess, "", security.TOTPVerifyRequest{Code: badCode})
	if err != nil {
		return err
	}
	s.totpBadVerify = httpProbeResult{name: "POST 2fa/verify invalid", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) then2FAInvalidVerifyRejected(wantStatus int) error {
	if s.totpBadVerify.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.totpBadVerify.name, s.totpBadVerify.status, wantStatus, string(s.totpBadVerify.body))
	}
	return s.h.assertNoStore(s.totpBadVerify.hdr, s.totpBadVerify.name)
}

func (s *panelModulesSteps) whenVerify2FAValid() error {
	realCode, err := bddComputeTOTPCode(s.totpSetup.Secret, time.Now())
	if err != nil {
		return err
	}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/auth/2fa/verify", &s.totpSess, "", security.TOTPVerifyRequest{Code: realCode})
	if err != nil {
		return err
	}
	s.totpGoodVerify = httpProbeResult{name: "POST 2fa/verify valid", status: st, hdr: hdr, body: body}
	if st == http.StatusOK {
		if err := json.Unmarshal(body, &s.totpStatus); err != nil {
			return err
		}
		s.totpEnabled = s.totpStatus.Enabled
	}
	return nil
}

func (s *panelModulesSteps) then2FAEnabled(wantCodes int) error {
	if s.totpGoodVerify.status != http.StatusOK {
		return fmt.Errorf("POST 2fa/verify valid status=%d body=%s", s.totpGoodVerify.status, string(s.totpGoodVerify.body))
	}
	if err := s.h.assertNoStore(s.totpGoodVerify.hdr, "POST 2fa/verify valid"); err != nil {
		return err
	}
	if !s.totpStatus.Enabled || s.totpStatus.RecoveryCodesRemaining != wantCodes {
		return fmt.Errorf("expected 2FA enabled=true and %d recovery codes, got %+v", wantCodes, s.totpStatus)
	}
	return nil
}

func (s *panelModulesSteps) whenAttemptIncomplete2FALogins() error {
	badCode, err := s.invalidTOTPCode()
	if err != nil {
		return err
	}
	s.totpBadLoginCodes = nil
	for _, tc := range []struct {
		name    string
		payload map[string]string
	}{
		{"missing totp_code", map[string]string{"email": s.totpEmail, "password": s.totpPassword}},
		{"invalid totp_code", map[string]string{"email": s.totpEmail, "password": s.totpPassword, "totp_code": badCode}},
	} {
		st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/auth/login", nil, "", tc.payload)
		if err != nil {
			return err
		}
		s.totpBadLoginCodes = append(s.totpBadLoginCodes, httpProbeResult{name: "POST auth/login " + tc.name, status: st, hdr: hdr, body: body})
	}
	return nil
}

func (s *panelModulesSteps) thenIncomplete2FALoginsRejected(wantStatus int) error {
	if len(s.totpBadLoginCodes) != 2 {
		return fmt.Errorf("expected 2 incomplete 2FA login probes, got %d", len(s.totpBadLoginCodes))
	}
	for _, p := range s.totpBadLoginCodes {
		if p.status != wantStatus {
			return fmt.Errorf("%s status=%d, want %d (body=%s)", p.name, p.status, wantStatus, string(p.body))
		}
		if err := s.h.assertNoStore(p.hdr, p.name); err != nil {
			return err
		}
	}
	return nil
}

func (s *panelModulesSteps) whenLoginValid2FA() error {
	code, err := bddComputeTOTPCode(s.totpSetup.Secret, time.Now())
	if err != nil {
		return err
	}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/auth/login", nil, "", map[string]string{
		"email":     s.totpEmail,
		"password":  s.totpPassword,
		"totp_code": code,
	})
	if err != nil {
		return err
	}
	s.totpGoodLogin = httpProbeResult{name: "POST auth/login valid 2FA", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenValid2FALoginSucceeded(wantStatus int) error {
	if s.totpGoodLogin.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.totpGoodLogin.name, s.totpGoodLogin.status, wantStatus, string(s.totpGoodLogin.body))
	}
	return s.h.assertNoStore(s.totpGoodLogin.hdr, s.totpGoodLogin.name)
}

func (s *panelModulesSteps) whenDisable2FAValid() error {
	code, err := bddComputeTOTPCode(s.totpSetup.Secret, time.Now())
	if err != nil {
		return err
	}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/auth/2fa/disable", &s.totpSess, "", security.TOTPDisableRequest{Code: code})
	if err != nil {
		return err
	}
	s.totpDisableProbe = httpProbeResult{name: "POST 2fa/disable", status: st, hdr: hdr, body: body}
	if st == http.StatusOK {
		if err := json.Unmarshal(body, &s.totpStatus); err != nil {
			return err
		}
		s.totpEnabled = s.totpStatus.Enabled
	}
	return nil
}

func (s *panelModulesSteps) then2FADisabled() error {
	if s.totpDisableProbe.status != http.StatusOK {
		return fmt.Errorf("POST 2fa/disable status=%d body=%s", s.totpDisableProbe.status, string(s.totpDisableProbe.body))
	}
	if err := s.h.assertNoStore(s.totpDisableProbe.hdr, "POST 2fa/disable"); err != nil {
		return err
	}
	if s.totpStatus.Enabled {
		return fmt.Errorf("expected 2FA enabled=false after disable, got %+v", s.totpStatus)
	}
	return nil
}

func (s *panelModulesSteps) checkAuditContains(wantActions []string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/audit?limit=100", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET /api/v1/audit status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET /api/v1/audit"); err != nil {
		return err
	}
	var auditResp struct {
		Items []identity.AuditLog `json:"items"`
	}
	if err := json.Unmarshal(body, &auditResp); err != nil {
		return err
	}
	seen := make(map[string]bool, len(auditResp.Items))
	for _, entry := range auditResp.Items {
		seen[entry.Action] = true
	}
	for _, want := range wantActions {
		if !seen[want] {
			return fmt.Errorf("GET /api/v1/audit missing action %q (seen=%v)", want, seen)
		}
	}
	return nil
}

func (s *panelModulesSteps) thenAuditTrailRecordsThree(a1, a2, a3 string) error {
	return s.checkAuditContains([]string{a1, a2, a3})
}

func (s *panelModulesSteps) thenAuditTrailRecordsTwo(a1, a2 string) error {
	return s.checkAuditContains([]string{a1, a2})
}

func (s *panelModulesSteps) whenMintAPIToken(name, scope string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/auth/tokens", &s.h.adminSess, "", map[string]any{
		"name":        name,
		"scopes":      []string{scope},
		"ttl_seconds": 3600,
	})
	if err != nil {
		return err
	}
	s.tokenCreateProbe = httpProbeResult{name: "POST auth/tokens", status: st, hdr: hdr, body: body}
	if st == http.StatusCreated {
		var minted struct {
			Token    identity.APIToken `json:"token"`
			RawToken string            `json:"raw_token"`
		}
		if err := json.Unmarshal(body, &minted); err != nil {
			return err
		}
		s.mintedTokenID = minted.Token.ID
		s.mintedRawToken = minted.RawToken
		s.createdTokenIDs = append(s.createdTokenIDs, minted.Token.ID)
	}
	return nil
}

func (s *panelModulesSteps) thenAPITokenCreatedAndMasked(wantStatus int) error {
	if s.tokenCreateProbe.status != wantStatus {
		return fmt.Errorf("POST auth/tokens status=%d, want %d (body=%s)", s.tokenCreateProbe.status, wantStatus, string(s.tokenCreateProbe.body))
	}
	if err := s.h.assertNoStore(s.tokenCreateProbe.hdr, "POST auth/tokens"); err != nil {
		return err
	}
	if s.mintedTokenID == "" || s.mintedRawToken == "" {
		return errors.New("expected non-empty minted token ID and raw_token")
	}
	st, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/auth/tokens", &s.h.adminSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET auth/tokens status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET auth/tokens"); err != nil {
		return err
	}
	if strings.Contains(string(body), s.mintedRawToken) {
		return errors.New("GET auth/tokens leaked raw_token")
	}
	return nil
}

func (s *panelModulesSteps) whenAuthSessionWithBearer() error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/auth/session", nil, s.mintedRawToken, nil)
	if err != nil {
		return err
	}
	s.tokenBearerProbe = httpProbeResult{name: "bearer GET auth/session", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenBearerSessionOK(wantStatus int, wantMethod string) error {
	if s.tokenBearerProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.tokenBearerProbe.name, s.tokenBearerProbe.status, wantStatus, string(s.tokenBearerProbe.body))
	}
	if err := s.h.assertNoStore(s.tokenBearerProbe.hdr, s.tokenBearerProbe.name); err != nil {
		return err
	}
	if !strings.Contains(string(s.tokenBearerProbe.body), `"`+wantMethod+`"`) {
		return fmt.Errorf("expected auth_method %q, got %s", wantMethod, string(s.tokenBearerProbe.body))
	}
	return nil
}

func (s *panelModulesSteps) whenRevokeAPIToken() error {
	st, hdr, body, err := s.h.doJSON(http.MethodDelete, "/api/v1/auth/tokens/"+s.mintedTokenID, &s.h.adminSess, "", nil)
	if err != nil {
		return err
	}
	s.tokenRevokeProbe = httpProbeResult{name: "DELETE auth/tokens", status: st, hdr: hdr, body: body}
	if st == http.StatusNoContent {
		s.createdTokenIDs = removeID(s.createdTokenIDs, s.mintedTokenID)
	}
	return nil
}

func (s *panelModulesSteps) thenTokenRevoked(wantStatus int) error {
	if s.tokenRevokeProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.tokenRevokeProbe.name, s.tokenRevokeProbe.status, wantStatus, string(s.tokenRevokeProbe.body))
	}
	return s.h.assertNoStore(s.tokenRevokeProbe.hdr, s.tokenRevokeProbe.name)
}

func (s *panelModulesSteps) thenRevokedBearerRejected(wantStatus int) error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/auth/session", nil, s.mintedRawToken, nil)
	if err != nil {
		return err
	}
	s.tokenRevokedProbe = httpProbeResult{name: "revoked bearer GET auth/session", status: st, hdr: hdr, body: body}
	if st != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.tokenRevokedProbe.name, st, wantStatus, string(body))
	}
	return s.h.assertNoStore(hdr, s.tokenRevokedProbe.name)
}

// --- Staging & Runtimes Steps ---

func (s *panelModulesSteps) givenProductionAppWithRuntime(providerID, appSlug, runtimeVer string) error {
	seq := s.h.nextSeq()
	zoneSlug := fmt.Sprintf("stage-%s-%d", appSlug, seq)
	domainRoot := fmt.Sprintf("%s.bdd.test", zoneSlug)

	zone, err := s.h.createZone(zoneSlug, "Staging Zone "+appSlug, []string{domainRoot, "*." + domainRoot})
	if err != nil {
		return err
	}
	sub, err := s.h.createSubzone(zone.ID, "sub-1", "Stage Subzone", []string{"*.st." + domainRoot})
	if err != nil {
		return err
	}
	port, err := s.h.allocateManagedPort()
	if err != nil {
		return err
	}
	app, err := s.h.createApp(applications.CreateAppRequest{
		Name:           appSlug,
		Slug:           appSlug,
		ZoneID:         zone.ID,
		SubzoneID:      strPtr(sub.ID),
		BuildNodeID:    s.h.primaryNodeID,
		TargetNodeID:   s.h.primaryNodeID,
		ProviderID:     providerID,
		RuntimeVersion: runtimeVer,
		Port:           int(port),
		PrimaryDomain:  fmt.Sprintf("%s.st.%s", appSlug, domainRoot),
		Resources: applications.ResourceLimits{
			CPUMillicores: 500,
			MemoryMB:      512,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if err != nil {
		return err
	}
	s.zone = zone
	s.subOwner = sub
	s.prodApp = app
	appDir := filepath.Join(s.h.primaryNode.appsRoot, app.ID)
	if err := os.MkdirAll(filepath.Join(appDir, "current"), 0o750); err != nil {
		return err
	}
	s.appDir = appDir
	return nil
}

func (s *panelModulesSteps) whenCloneAppToStaging(_, cloneSlug string) error {
	port, err := s.h.allocateManagedPort(int32(s.prodApp.Port))
	if err != nil {
		return err
	}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/apps/"+s.prodApp.ID+"/staging/clone", nil, s.h.adminBearer, applications.CloneToStagingRequest{
		Name:          cloneSlug,
		Slug:          cloneSlug,
		PrimaryDomain: fmt.Sprintf("%s.%s", cloneSlug, strings.TrimPrefix(s.prodApp.PrimaryDomain, s.prodApp.Slug+".")),
		Port:          int(port),
	})
	if err != nil {
		return err
	}
	s.stagingCloneSt = st
	s.stagingCloneHdr = hdr
	if st == http.StatusCreated {
		var staging applications.AppSpec
		if err := json.Unmarshal(body, &staging); err != nil {
			return err
		}
		s.stagingApp = staging
	}
	return nil
}

func (s *panelModulesSteps) thenStagingCloneSucceeded(wantStatus int, _ string) error {
	if s.stagingCloneSt != wantStatus {
		return fmt.Errorf("POST staging/clone status=%d, want %d", s.stagingCloneSt, wantStatus)
	}
	if err := s.h.assertNoStore(s.stagingCloneHdr, "POST staging/clone"); err != nil {
		return err
	}
	if s.stagingApp.StagingOfAppID == nil || *s.stagingApp.StagingOfAppID != s.prodApp.ID {
		return fmt.Errorf("expected staging_of_app_id=%q, got %+v", s.prodApp.ID, s.stagingApp.StagingOfAppID)
	}
	return nil
}

func (s *panelModulesSteps) whenAttemptPrematurePromote(_ string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/apps/"+s.stagingApp.ID+"/staging/promote", nil, s.h.adminBearer, workflows.StagingPromoteRequest{
		IdempotencyKey: fmt.Sprintf("bdd-premature-%d", s.h.nextSeq()),
	})
	if err != nil {
		return err
	}
	s.promoteBadProbe = httpProbeResult{name: "POST staging/promote premature", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenPrematurePromoteRejected(wantStatus int) error {
	if s.promoteBadProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.promoteBadProbe.name, s.promoteBadProbe.status, wantStatus, string(s.promoteBadProbe.body))
	}
	return s.h.assertNoStore(s.promoteBadProbe.hdr, s.promoteBadProbe.name)
}

func (s *panelModulesSteps) whenSeedVerifiedReleaseAndPromote(_ string) error {
	seq := s.h.nextSeq()
	archiveBytes, err := buildTarGzArchive(map[string]string{
		"index.html": "<h1>BDD Verified Staging Release</h1>\n",
	})
	if err != nil {
		return err
	}
	blobKey := fmt.Sprintf("blobs/bdd-stage-promote-%d.tar.gz", seq)
	meta, err := s.h.blobStore.Put(context.Background(), blobKey, bytes.NewReader(archiveBytes))
	if err != nil {
		return fmt.Errorf("blobStore.Put %s: %w", blobKey, err)
	}

	relID := fmt.Sprintf("rel_bdd_stage_%d", seq)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, err = s.h.pgPool.Exec(ctx, `
		INSERT INTO deployments_releases (
			id, app_id, version_seq, source_type, source_ref, artifact_key, artifact_sha256,
			status, is_active, created_by
		) VALUES ($1, $2, 1, 'archive', 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef', $3, $4, 'active', TRUE, $5)
	`, relID, s.stagingApp.ID, blobKey, meta.SHA256, s.h.adminSess.userID)
	cancel()
	if err != nil {
		return fmt.Errorf("seed active staging release: %w", err)
	}

	st, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/apps/"+s.stagingApp.ID+"/staging/promote", nil, s.h.adminBearer, workflows.StagingPromoteRequest{
		IdempotencyKey: fmt.Sprintf("bdd-promote-ok-%d", seq),
	})
	if err != nil {
		return err
	}
	s.promoteGoodProbe = httpProbeResult{name: "POST staging/promote verified", status: st, hdr: hdr, body: body}
	if st == http.StatusAccepted {
		var wf workflows.Workflow
		if err := json.Unmarshal(body, &wf); err != nil {
			return err
		}
		s.promoteWF = wf
	}
	return nil
}

func (s *panelModulesSteps) thenStagingPromoteSucceeded(wantStatus int, wantKind, _ string) error {
	if s.promoteGoodProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.promoteGoodProbe.name, s.promoteGoodProbe.status, wantStatus, string(s.promoteGoodProbe.body))
	}
	if err := s.h.assertNoStore(s.promoteGoodProbe.hdr, s.promoteGoodProbe.name); err != nil {
		return err
	}
	if s.promoteWF.ID == "" || string(s.promoteWF.Kind) != wantKind || s.promoteWF.AppID != s.prodApp.ID {
		return fmt.Errorf("unexpected promote workflow: %+v (want kind=%s app=%s)", s.promoteWF, wantKind, s.prodApp.ID)
	}
	return nil
}

func (s *panelModulesSteps) givenAllBuiltInProvidersRegistered() error {
	reg := runtimes.NewRegistry()
	if err := providers.RegisterAll(reg); err != nil {
		return err
	}
	s.rtRegistry = reg
	return nil
}

func hasIssueCode(report runtimes.ValidationReport, code string) bool {
	for _, issue := range report.Issues {
		if issue.Code == code {
			return true
		}
	}
	return false
}

func (s *panelModulesSteps) whenValidateAndGenerateSpecsForProviders(pyID, dnID, stID, pxID string) error {
	ctx := context.Background()
	osInfo := runtimes.OSReleaseInfo{ID: "ubuntu", VersionID: "24.04", Arch: "amd64"}

	// Python
	pyProv, err := s.rtRegistry.Get(runtimes.ProviderID(pyID))
	if err != nil {
		return fmt.Errorf("missing provider %q: %w", pyID, err)
	}
	pyHost := runtimes.HostState{
		OS: osInfo,
		InstalledRuntimes: []runtimes.InstalledVersion{
			{ProviderID: runtimes.ProviderPython, Version: "3.12.9", BinaryPath: "/opt/runtimes/python/3.12.9/bin/python3", InstallDir: "/opt/runtimes/python/3.12.9"},
		},
	}
	pyValid, err := pyProv.ValidateRequirements(ctx, runtimes.AppSpec{
		AppID:          "bdd-py",
		ProviderID:     runtimes.ProviderPython,
		RuntimeVersion: "3.12.9",
		Domains:        []string{"py.bdd.test"},
		Framework:      "fastapi",
		StartCommand:   []string{"/srv/apps/bdd-py/current/.venv/bin/uvicorn", "main:app"},
	}, pyHost)
	if err != nil {
		return err
	}
	s.pyValidReport = pyValid

	pySys, err := pyProv.ValidateRequirements(ctx, runtimes.AppSpec{
		AppID:          "bdd-py-sys",
		ProviderID:     runtimes.ProviderPython,
		RuntimeVersion: "3.12.9",
		Domains:        []string{"pysys.bdd.test"},
		StartCommand:   []string{"/usr/bin/python3", "app.py"},
	}, pyHost)
	if err != nil {
		return err
	}
	s.pySysReport = pySys

	pyEnv, err := pyProv.ConfigureEnvironment(ctx, runtimes.AppContext{
		Spec:   runtimes.AppSpec{AppID: "bdd-py", ProviderID: runtimes.ProviderPython, RuntimeVersion: "3.12.9", Port: 18080},
		AppDir: "/srv/apps/bdd-py",
	})
	if err != nil {
		return err
	}
	s.pyEnvRes = pyEnv

	// ASP.NET Core
	dnProv, err := s.rtRegistry.Get(runtimes.ProviderID(dnID))
	if err != nil {
		return fmt.Errorf("missing provider %q: %w", dnID, err)
	}
	dnSCD, err := dnProv.ValidateRequirements(ctx, runtimes.AppSpec{
		AppID:      "bdd-dn-scd",
		ProviderID: runtimes.ProviderDotNet,
		Domains:    []string{"scd.bdd.test"},
		Options:    map[string]string{"deployment_mode": "scd"},
	}, runtimes.HostState{OS: osInfo})
	if err != nil {
		return err
	}
	s.dnSCDReport = dnSCD

	dnRuntimeOnlyHost := runtimes.HostState{
		OS: osInfo,
		InstalledRuntimes: []runtimes.InstalledVersion{
			{ProviderID: runtimes.ProviderDotNet, Version: "8.0.14", BinaryPath: "/opt/runtimes/dotnet/8.0.14/runtime/dotnet", InstallDir: "/opt/runtimes/dotnet/8.0.14/runtime"},
		},
	}
	dnFDD, err := dnProv.ValidateRequirements(ctx, runtimes.AppSpec{
		AppID:          "bdd-dn-fdd",
		ProviderID:     runtimes.ProviderDotNet,
		RuntimeVersion: "8.0.14",
		Domains:        []string{"fdd.bdd.test"},
		Options:        map[string]string{"deployment_mode": "fdd"},
	}, dnRuntimeOnlyHost)
	if err != nil {
		return err
	}
	s.dnFDDReport = dnFDD

	dnSrc, err := dnProv.ValidateRequirements(ctx, runtimes.AppSpec{
		AppID:          "bdd-dn-src",
		ProviderID:     runtimes.ProviderDotNet,
		RuntimeVersion: "8.0.14",
		Domains:        []string{"src.bdd.test"},
		Options:        map[string]string{"deployment_mode": "source"},
	}, dnRuntimeOnlyHost)
	if err != nil {
		return err
	}
	s.dnSrcReport = dnSrc

	// Static
	stProv, err := s.rtRegistry.Get(runtimes.ProviderID(stID))
	if err != nil {
		return fmt.Errorf("missing provider %q: %w", stID, err)
	}
	stCtx := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "bdd-static",
			ProviderID: runtimes.ProviderStatic,
			Framework:  "vite",
			Domains:    []string{"static.bdd.test"},
		},
		AppDir: "/srv/apps/bdd-static",
	}
	stValid, err := stProv.ValidateRequirements(ctx, stCtx.Spec, runtimes.HostState{OS: osInfo})
	if err != nil {
		return err
	}
	s.stValidReport = stValid
	stUnit, err := stProv.ProvisionService(ctx, stCtx, runtimes.ReleaseContext{})
	if err != nil {
		return err
	}
	s.stUnitSpec = stUnit
	stNginx, err := stProv.GenerateNginxConfig(ctx, stCtx, runtimes.UpstreamTarget{})
	if err != nil {
		return err
	}
	s.stNginxSpec = stNginx

	// Reverse Proxy
	pxProv, err := s.rtRegistry.Get(runtimes.ProviderID(pxID))
	if err != nil {
		return fmt.Errorf("missing provider %q: %w", pxID, err)
	}
	pxCtx := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "bdd-proxy",
			ProviderID: runtimes.ProviderProxy,
			Domains:    []string{"proxy.bdd.test"},
			Options: map[string]string{
				"pool_addresses":    "127.0.0.1:9001,127.0.0.1:9002",
				"websocket_enabled": "true",
				"grpc_enabled":      "true",
			},
		},
	}
	pxValid, err := pxProv.ValidateRequirements(ctx, pxCtx.Spec, runtimes.HostState{OS: osInfo})
	if err != nil {
		return err
	}
	s.pxValidReport = pxValid
	pxNoUp, err := pxProv.ValidateRequirements(ctx, runtimes.AppSpec{
		AppID:      "bdd-proxy-empty",
		ProviderID: runtimes.ProviderProxy,
		Domains:    []string{"proxy-empty.bdd.test"},
	}, runtimes.HostState{OS: osInfo})
	if err != nil {
		return err
	}
	s.pxNoUpReport = pxNoUp
	pxUnit, err := pxProv.ProvisionService(ctx, pxCtx, runtimes.ReleaseContext{})
	if err != nil {
		return err
	}
	s.pxUnitSpec = pxUnit
	pxNginx, err := pxProv.GenerateNginxConfig(ctx, pxCtx, runtimes.UpstreamTarget{})
	if err != nil {
		return err
	}
	s.pxNginxSpec = pxNginx
	return nil
}

func (s *panelModulesSteps) thenPythonProviderValidated(_ string) error {
	if !s.pyValidReport.Valid {
		return fmt.Errorf("expected valid isolated Python report, got %+v", s.pyValidReport)
	}
	if s.pySysReport.Valid || !hasIssueCode(s.pySysReport, "SYSTEM_PYTHON_FORBIDDEN") {
		return fmt.Errorf("expected SYSTEM_PYTHON_FORBIDDEN for system python, got %+v", s.pySysReport)
	}
	if s.pyEnvRes.Environment["PIP_REQUIRE_VIRTUALENV"] != "1" || !strings.HasSuffix(s.pyEnvRes.Environment["VIRTUAL_ENV"], "/current/.venv") {
		return fmt.Errorf("expected virtualenv-enforced Python env, got %+v", s.pyEnvRes.Environment)
	}
	return nil
}

func (s *panelModulesSteps) thenDotNetProviderValidated() error {
	if !s.dnSCDReport.Valid {
		return fmt.Errorf("expected .NET SCD valid with zero runtime, got %+v", s.dnSCDReport)
	}
	if !s.dnFDDReport.Valid {
		return fmt.Errorf("expected .NET FDD valid with runtime only, got %+v", s.dnFDDReport)
	}
	if s.dnSrcReport.Valid || !hasIssueCode(s.dnSrcReport, "MISSING_DOTNET_SDK") {
		return fmt.Errorf("expected MISSING_DOTNET_SDK for source build without SDK, got %+v", s.dnSrcReport)
	}
	return nil
}

func (s *panelModulesSteps) thenStaticProviderValidated() error {
	if !s.stValidReport.Valid {
		return fmt.Errorf("expected valid static provider report, got %+v", s.stValidReport)
	}
	if s.stUnitSpec.UnitName != "" || len(s.stUnitSpec.ExecStart) != 0 {
		return fmt.Errorf("expected empty ServiceUnitSpec for static app, got %+v", s.stUnitSpec)
	}
	if !s.stNginxSpec.SPAFallback || s.stNginxSpec.Upstream.Kind != runtimes.UpstreamStatic {
		return fmt.Errorf("unexpected static NginxSiteSpec: %+v", s.stNginxSpec)
	}
	return nil
}

func (s *panelModulesSteps) thenProxyProviderValidated() error {
	if !s.pxValidReport.Valid {
		return fmt.Errorf("expected valid reverse proxy report, got %+v", s.pxValidReport)
	}
	if s.pxNoUpReport.Valid || !hasIssueCode(s.pxNoUpReport, "MISSING_UPSTREAM") {
		return fmt.Errorf("expected MISSING_UPSTREAM for reverse proxy without upstream, got %+v", s.pxNoUpReport)
	}
	if s.pxUnitSpec.UnitName != "" || len(s.pxUnitSpec.ExecStart) != 0 {
		return fmt.Errorf("expected empty ServiceUnitSpec for reverse proxy app, got %+v", s.pxUnitSpec)
	}
	if s.pxNginxSpec.Upstream.Kind != runtimes.UpstreamProxyPool || !s.pxNginxSpec.WebSocketEnabled || !s.pxNginxSpec.GRPCEnabled {
		return fmt.Errorf("unexpected reverse proxy NginxSiteSpec: %+v", s.pxNginxSpec)
	}
	return nil
}

func (s *panelModulesSteps) whenQueryRuntimeCatalog() error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/runtimes/available", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	s.rtAvailProbe = httpProbeResult{name: "GET runtimes/available", status: st, hdr: hdr, body: body}

	st, hdr, body, err = s.h.doJSON(http.MethodGet, "/api/v1/runtimes/matrix", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	s.rtMatrixProbe = httpProbeResult{name: "GET runtimes/matrix", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenRuntimeCatalogNonEmpty(wantStatus int) error {
	if s.rtAvailProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.rtAvailProbe.name, s.rtAvailProbe.status, wantStatus, string(s.rtAvailProbe.body))
	}
	var availResp struct {
		Versions []runtimes.AvailableVersion `json:"versions"`
	}
	if err := json.Unmarshal(s.rtAvailProbe.body, &availResp); err != nil || len(availResp.Versions) == 0 {
		return fmt.Errorf("expected non-empty runtimes/available versions: err=%v body=%s", err, string(s.rtAvailProbe.body))
	}

	if s.rtMatrixProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.rtMatrixProbe.name, s.rtMatrixProbe.status, wantStatus, string(s.rtMatrixProbe.body))
	}
	var matrixResp struct {
		Entries []runtimes.DistroCompatibilityMatrix `json:"entries"`
	}
	if err := json.Unmarshal(s.rtMatrixProbe.body, &matrixResp); err != nil || len(matrixResp.Entries) == 0 {
		return fmt.Errorf("expected non-empty runtimes/matrix entries: err=%v body=%s", err, string(s.rtMatrixProbe.body))
	}
	return nil
}

func (s *panelModulesSteps) whenAttemptUninstallRuntime(providerID, version string) error {
	path := fmt.Sprintf("/api/v1/nodes/%s/runtimes?provider_id=%s&version=%s", s.h.primaryNodeID, providerID, version)
	st, hdr, body, err := s.h.doJSON(http.MethodDelete, path, nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	s.rtUninstallProbe = httpProbeResult{name: "DELETE in-use runtime", status: st, hdr: hdr, body: body}
	return nil
}

func (s *panelModulesSteps) thenRuntimeUninstallBlocked(wantStatus int, _ string) error {
	if s.rtUninstallProbe.status != wantStatus {
		return fmt.Errorf("%s status=%d, want %d (body=%s)", s.rtUninstallProbe.name, s.rtUninstallProbe.status, wantStatus, string(s.rtUninstallProbe.body))
	}
	if !strings.Contains(string(s.rtUninstallProbe.body), s.prodApp.ID) {
		return fmt.Errorf("DELETE in-use runtime body should reference blocking app %s: %s", s.prodApp.ID, string(s.rtUninstallProbe.body))
	}
	return nil
}
