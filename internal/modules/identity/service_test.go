package identity_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
)

func TestPasswordLoginSessionLifecycleAndRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo, identity.WithClock(clock), identity.WithSessionTTL(2*time.Hour))

	user, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:       "  Admin@Example.COM ",
		DisplayName: "Platform Admin",
		Password:    "correct-horse-battery-staple",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if user.ID == "" {
		t.Fatal("expected generated user ID")
	}
	if user.Email != "admin@example.com" {
		t.Fatalf("expected normalized email admin@example.com, got %q", user.Email)
	}
	if !strings.HasPrefix(user.PasswordHash, "$argon2id$") {
		t.Fatalf("expected Argon2id hash, got %q", user.PasswordHash)
	}
	if user.PasswordHash == "correct-horse-battery-staple" {
		t.Fatal("password hash must not store plaintext")
	}

	// Duplicate email must be rejected.
	if _, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "admin@example.com",
		Password: "another-password",
	}); !errors.Is(err, identity.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists for duplicate email, got %v", err)
	}

	// Wrong password fails with ErrInvalidCredentials.
	if _, err := svc.AuthenticatePassword(ctx, "admin@example.com", "wrong-password"); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}

	// Unknown user fails with ErrInvalidCredentials (no user enumeration).
	if _, err := svc.AuthenticatePassword(ctx, "nobody@example.com", "anything"); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for unknown email, got %v", err)
	}

	// Correct password authenticates (case-insensitive email).
	authed, err := svc.AuthenticatePassword(ctx, "ADMIN@example.com", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("AuthenticatePassword: %v", err)
	}
	if authed.ID != user.ID {
		t.Fatalf("expected user ID %s, got %s", user.ID, authed.ID)
	}

	// Create session and verify SHA-256 hash stored at rest.
	created, err := svc.CreateSession(ctx, identity.CreateSessionInput{
		UserID:    user.ID,
		UserAgent: "test-agent/1.0",
		IPAddress: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if created.RawToken == "" {
		t.Fatal("expected non-empty raw session token")
	}
	if created.Session.CSRFToken == "" {
		t.Fatal("expected non-empty CSRF token")
	}
	if created.Session.TokenHash == created.RawToken {
		t.Fatal("session token hash must not equal raw token")
	}
	sum := sha256.Sum256([]byte(created.RawToken))
	expectedHash := hex.EncodeToString(sum[:])
	if created.Session.TokenHash != expectedHash {
		t.Fatalf("expected SHA-256 hash %s, got %s", expectedHash, created.Session.TokenHash)
	}

	// Validate active session.
	validated, err := svc.ValidateSession(ctx, created.RawToken)
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if validated.User.ID != user.ID || validated.Session.ID != created.Session.ID {
		t.Fatalf("unexpected validated session: %+v", validated)
	}
	if validated.Session.CSRFToken != created.Session.CSRFToken {
		t.Fatalf("CSRF token mismatch: want %s, got %s", created.Session.CSRFToken, validated.Session.CSRFToken)
	}

	// Revoke session and verify validation fails.
	if err := svc.RevokeSession(ctx, created.Session.ID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if _, err := svc.ValidateSession(ctx, created.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid after revocation, got %v", err)
	}

	// Create a second session and verify expiration.
	expiring, err := svc.CreateSession(ctx, identity.CreateSessionInput{
		UserID: user.ID,
		TTL:    10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("CreateSession (expiring): %v", err)
	}
	mu.Lock()
	now = now.Add(11 * time.Minute)
	mu.Unlock()
	if _, err := svc.ValidateSession(ctx, expiring.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid after expiry, got %v", err)
	}
}

func TestScopedAPITokenHashedAtRestAndValidated(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo, identity.WithClock(clock))

	user, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:       "ci@example.com",
		DisplayName: "CI Bot",
		Password:    "ci-secret-password",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Explicit scopes are required.
	if _, err := svc.CreateAPIToken(ctx, identity.CreateAPITokenInput{
		UserID: user.ID,
		Name:   "empty-scopes",
		Scopes: nil,
	}); !errors.Is(err, identity.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty scopes, got %v", err)
	}

	inputScopes := []string{"deployments:write", "apps:read", "apps:read"}
	created, err := svc.CreateAPIToken(ctx, identity.CreateAPITokenInput{
		UserID: user.ID,
		Name:   "github-actions",
		Scopes: inputScopes,
		TTL:    time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	if created.RawToken == "" {
		t.Fatal("expected non-empty raw API token returned once")
	}
	if created.Token.TokenHash == created.RawToken {
		t.Fatal("API token must be hashed at rest")
	}

	// Mutating caller slice must not affect stored scopes.
	inputScopes[0] = "global:admin"

	sum := sha256.Sum256([]byte(created.RawToken))
	expectedHash := hex.EncodeToString(sum[:])
	stored, err := repo.GetAPITokenByHash(ctx, expectedHash)
	if err != nil {
		t.Fatalf("GetAPITokenByHash: %v", err)
	}
	if stored.ID != created.Token.ID {
		t.Fatalf("expected stored token ID %s, got %s", created.Token.ID, stored.ID)
	}
	if stored.TokenHash != expectedHash {
		t.Fatalf("expected SHA-256 hash %s, got %s", expectedHash, stored.TokenHash)
	}

	// Raw token authenticates and preserves deduplicated scopes.
	validated, err := svc.ValidateAPIToken(ctx, created.RawToken)
	if err != nil {
		t.Fatalf("ValidateAPIToken: %v", err)
	}
	if validated.User.ID != user.ID {
		t.Fatalf("expected user ID %s, got %s", user.ID, validated.User.ID)
	}
	if len(validated.Token.Scopes) != 2 || validated.Token.Scopes[0] != "apps:read" || validated.Token.Scopes[1] != "deployments:write" {
		t.Fatalf("unexpected scopes: %v", validated.Token.Scopes)
	}

	// Mutating returned scopes must not pollute stored token.
	validated.Token.Scopes[0] = "mutated:scope"
	revalidated, err := svc.ValidateAPIToken(ctx, created.RawToken)
	if err != nil {
		t.Fatalf("ValidateAPIToken (second): %v", err)
	}
	if revalidated.Token.Scopes[0] != "apps:read" {
		t.Fatalf("stored scopes mutated via returned slice: %v", revalidated.Token.Scopes)
	}

	// Revoke token and verify it fails validation.
	if err := svc.RevokeAPIToken(ctx, created.Token.ID); err != nil {
		t.Fatalf("RevokeAPIToken: %v", err)
	}
	if _, err := svc.ValidateAPIToken(ctx, created.RawToken); !errors.Is(err, identity.ErrTokenInvalid) {
		t.Fatalf("expected ErrTokenInvalid after revocation, got %v", err)
	}

	// Verify expired token fails validation.
	shortLived, err := svc.CreateAPIToken(ctx, identity.CreateAPITokenInput{
		UserID: user.ID,
		Name:   "short-lived",
		Scopes: []string{"apps:read"},
		TTL:    5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("CreateAPIToken (short): %v", err)
	}
	mu.Lock()
	now = now.Add(6 * time.Minute)
	mu.Unlock()
	if _, err := svc.ValidateAPIToken(ctx, shortLived.RawToken); !errors.Is(err, identity.ErrTokenInvalid) {
		t.Fatalf("expected ErrTokenInvalid after expiry, got %v", err)
	}
}

func TestAuditLogRecordingAndFiltering(t *testing.T) {
	ctx := context.Background()
	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo)

	meta := map[string]string{"method": "password", "zone": "z-1"}
	first, err := svc.RecordAudit(ctx, identity.RecordAuditInput{
		ActorUserID:  "user-1",
		ActorEmail:   "u1@example.com",
		Action:       "auth.login",
		ResourceType: "session",
		ResourceID:   "sess-1",
		IPAddress:    "10.0.0.1",
		UserAgent:    "browser/1.0",
		Metadata:     meta,
	})
	if err != nil {
		t.Fatalf("RecordAudit (1): %v", err)
	}
	// Mutating caller metadata must not mutate stored audit entry.
	meta["zone"] = "tampered"

	if _, err := svc.RecordAudit(ctx, identity.RecordAuditInput{
		ActorUserID:  "user-2",
		ActorEmail:   "u2@example.com",
		Action:       "auth.api_token.created",
		ResourceType: "api_token",
		ResourceID:   "tok-1",
	}); err != nil {
		t.Fatalf("RecordAudit (2): %v", err)
	}

	all, err := svc.ListAuditLogs(ctx, identity.AuditLogFilter{})
	if err != nil {
		t.Fatalf("ListAuditLogs (all): %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 audit logs, got %d", len(all))
	}

	filtered, err := svc.ListAuditLogs(ctx, identity.AuditLogFilter{
		ActorUserID: "user-1",
		Action:      "auth.login",
	})
	if err != nil {
		t.Fatalf("ListAuditLogs (filtered): %v", err)
	}
	if len(filtered) != 1 || filtered[0].ID != first.ID {
		t.Fatalf("unexpected filtered audit logs: %+v", filtered)
	}
	if filtered[0].Metadata["zone"] != "z-1" {
		t.Fatalf("expected immutable metadata zone=z-1, got %q", filtered[0].Metadata["zone"])
	}
	filtered[0].Metadata["zone"] = "mutated-output"

	again, err := svc.ListAuditLogs(ctx, identity.AuditLogFilter{ActorUserID: "user-1"})
	if err != nil {
		t.Fatalf("ListAuditLogs (again): %v", err)
	}
	if again[0].Metadata["zone"] != "z-1" {
		t.Fatalf("stored metadata mutated via returned map: %+v", again[0].Metadata)
	}
}

func TestMemoryRepositoryConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo)

	user, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "concurrent@example.com",
		Password: "concurrent-password",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers*3)

	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: user.ID})
			if err != nil {
				errCh <- fmt.Errorf("CreateSession %d: %w", i, err)
				return
			}
			if _, err := svc.ValidateSession(ctx, sess.RawToken); err != nil {
				errCh <- fmt.Errorf("ValidateSession %d: %w", i, err)
				return
			}
			tok, err := svc.CreateAPIToken(ctx, identity.CreateAPITokenInput{
				UserID: user.ID,
				Name:   fmt.Sprintf("tok-%d", i),
				Scopes: []string{"apps:read"},
			})
			if err != nil {
				errCh <- fmt.Errorf("CreateAPIToken %d: %w", i, err)
				return
			}
			if _, err := svc.ValidateAPIToken(ctx, tok.RawToken); err != nil {
				errCh <- fmt.Errorf("ValidateAPIToken %d: %w", i, err)
				return
			}
			if _, err := svc.RecordAudit(ctx, identity.RecordAuditInput{
				ActorUserID: user.ID,
				Action:      "test.concurrent",
				Metadata:    map[string]string{"worker": fmt.Sprintf("%d", i)},
			}); err != nil {
				errCh <- fmt.Errorf("RecordAudit %d: %w", i, err)
				return
			}
			if err := svc.RevokeSession(ctx, sess.Session.ID); err != nil {
				errCh <- fmt.Errorf("RevokeSession %d: %w", i, err)
				return
			}
			if err := svc.RevokeAPIToken(ctx, tok.Token.ID); err != nil {
				errCh <- fmt.Errorf("RevokeAPIToken %d: %w", i, err)
				return
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

// baseOnlyRepository intentionally implements only identity.Repository without
// identity.APITokenStoreExt to verify fail-closed ownership checks.
type baseOnlyRepository struct {
	inner identity.Repository
}

func (b baseOnlyRepository) CreateUser(ctx context.Context, user identity.User) error {
	return b.inner.CreateUser(ctx, user)
}
func (b baseOnlyRepository) GetUserByEmail(ctx context.Context, email string) (identity.User, error) {
	return b.inner.GetUserByEmail(ctx, email)
}
func (b baseOnlyRepository) GetUserByUsername(ctx context.Context, username string) (identity.User, error) {
	return b.inner.GetUserByUsername(ctx, username)
}
func (b baseOnlyRepository) GetUserByID(ctx context.Context, id string) (identity.User, error) {
	return b.inner.GetUserByID(ctx, id)
}
func (b baseOnlyRepository) CreateSession(ctx context.Context, session identity.Session) error {
	return b.inner.CreateSession(ctx, session)
}
func (b baseOnlyRepository) GetSessionByHash(ctx context.Context, tokenHash string) (identity.Session, error) {
	return b.inner.GetSessionByHash(ctx, tokenHash)
}
func (b baseOnlyRepository) RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	return b.inner.RevokeSession(ctx, sessionID, revokedAt)
}
func (b baseOnlyRepository) RevokeUserSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	return b.inner.RevokeUserSessions(ctx, userID, revokedAt)
}
func (b baseOnlyRepository) CreateAPIToken(ctx context.Context, token identity.APIToken) error {
	return b.inner.CreateAPIToken(ctx, token)
}
func (b baseOnlyRepository) GetAPITokenByHash(ctx context.Context, tokenHash string) (identity.APIToken, error) {
	return b.inner.GetAPITokenByHash(ctx, tokenHash)
}
func (b baseOnlyRepository) RevokeAPIToken(ctx context.Context, tokenID string, revokedAt time.Time) error {
	return b.inner.RevokeAPIToken(ctx, tokenID, revokedAt)
}
func (b baseOnlyRepository) InsertAuditLog(ctx context.Context, entry identity.AuditLog) error {
	return b.inner.InsertAuditLog(ctx, entry)
}
func (b baseOnlyRepository) ListAuditLogs(ctx context.Context, filter identity.AuditLogFilter) ([]identity.AuditLog, error) {
	return b.inner.ListAuditLogs(ctx, filter)
}

func TestRevokeUserAPITokenFailsClosedWithoutOwnershipStore(t *testing.T) {
	ctx := context.Background()
	mem := identity.NewMemoryRepository()
	svc := identity.NewService(baseOnlyRepository{inner: mem})

	userA, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "a@example.com",
		Password: "password-a",
	})
	if err != nil {
		t.Fatalf("CreateUser A: %v", err)
	}
	userB, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "b@example.com",
		Password: "password-b",
	})
	if err != nil {
		t.Fatalf("CreateUser B: %v", err)
	}
	tokA, err := svc.CreateAPIToken(ctx, identity.CreateAPITokenInput{
		UserID: userA.ID,
		Name:   "a-token",
		Scopes: []string{"apps:read"},
	})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	if err := svc.RevokeUserAPIToken(ctx, userB.ID, tokA.Token.ID); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when repo lacks ownership verification, got %v", err)
	}
	// Token must remain active (fail closed).
	if _, err := svc.ValidateAPIToken(ctx, tokA.RawToken); err != nil {
		t.Fatalf("expected token A to remain valid after failed revocation, got %v", err)
	}
}

func TestEndUserAuthenticatesByUsernameOnlyAndNestedImpersonationRejected(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo, identity.WithClock(func() time.Time { return now }))

	rootUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:       "root@example.com",
		Username:    "rootadm",
		Persona:     identity.PersonaRootAdmin,
		DisplayName: "Root Admin",
		Password:    "root-secret-password",
	})
	if err != nil {
		t.Fatalf("CreateUser(root): %v", err)
	}

	resellerUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:       "reseller@example.com",
		Username:    "reseller1",
		Persona:     identity.PersonaReseller,
		DisplayName: "Reseller One",
		Password:    "reseller-secret-password",
	})
	if err != nil {
		t.Fatalf("CreateUser(reseller): %v", err)
	}

	resellerID := "res_1"
	aliceUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:           "alice@alice.test",
		Username:        "alice",
		Persona:         identity.PersonaEndUser,
		OwnerResellerID: &resellerID,
		DisplayName:     "Alice Hosting",
		Password:        "alice-secret-password",
	})
	if err != nil {
		t.Fatalf("CreateUser(alice): %v", err)
	}
	if aliceUser.Username != "alice" || aliceUser.Persona != identity.PersonaEndUser || aliceUser.OwnerResellerID == nil || *aliceUser.OwnerResellerID != resellerID {
		t.Fatalf("unexpected alice user fields: %+v", aliceUser)
	}

	// End user authenticates strictly by username (case-insensitive).
	authedAlice, err := svc.AuthenticateIdentifier(ctx, "ALICE", "alice-secret-password")
	if err != nil {
		t.Fatalf("AuthenticateIdentifier(end_user by username): %v", err)
	}
	if authedAlice.ID != aliceUser.ID {
		t.Fatalf("expected alice ID %s, got %s", aliceUser.ID, authedAlice.ID)
	}

	// End user login by internal email or duplicate contact_email MUST fail.
	for _, rejectedID := range []string{"alice@alice.test", "shared-contact@agency.test"} {
		if _, err := svc.AuthenticateIdentifier(ctx, rejectedID, "alice-secret-password"); !errors.Is(err, identity.ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials for end_user email %q, got %v", rejectedID, err)
		}
	}
	if _, err := svc.AuthenticatePassword(ctx, "alice@alice.test", "alice-secret-password"); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for end_user AuthenticatePassword by email, got %v", err)
	}

	// Reseller authenticates by both email and username.
	if u, err := svc.AuthenticateIdentifier(ctx, "reseller@example.com", "reseller-secret-password"); err != nil || u.ID != resellerUser.ID {
		t.Fatalf("reseller auth by email failed: user=%+v err=%v", u, err)
	}
	if u, err := svc.AuthenticateIdentifier(ctx, "reseller1", "reseller-secret-password"); err != nil || u.ID != resellerUser.ID {
		t.Fatalf("reseller auth by username failed: user=%+v err=%v", u, err)
	}

	// Root creates normal session, then impersonates alice.
	rootSess, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: rootUser.ID})
	if err != nil {
		t.Fatalf("CreateSession(root): %v", err)
	}

	acctID := "acct_alice"
	impSess, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:          rootSess.Session,
		ImpersonatorUserID:     rootUser.ID,
		TargetUserID:           aliceUser.ID,
		ImpersonatedResellerID: &resellerID,
		ImpersonatedAccountID:  &acctID,
		TTL:                    2 * time.Hour, // must be capped to 30m max
		IPAddress:              "127.0.0.1",
		UserAgent:              "whm-sso-test",
	})
	if err != nil {
		t.Fatalf("CreateImpersonationSession(root -> alice): %v", err)
	}
	if gotTTL := impSess.Session.ExpiresAt.Sub(impSess.Session.CreatedAt); gotTTL > 30*time.Minute {
		t.Fatalf("expected impersonation TTL <= 30m, got %v", gotTTL)
	}

	validated, err := svc.ValidateSession(ctx, impSess.RawToken)
	if err != nil {
		t.Fatalf("ValidateSession(impersonation): %v", err)
	}
	if validated.ImpersonatorUserID == nil || *validated.ImpersonatorUserID != rootUser.ID {
		t.Fatalf("expected ImpersonatorUserID=%s, got %v", rootUser.ID, validated.ImpersonatorUserID)
	}
	if validated.ImpersonatedResellerID == nil || *validated.ImpersonatedResellerID != resellerID {
		t.Fatalf("expected ImpersonatedResellerID=%s, got %v", resellerID, validated.ImpersonatedResellerID)
	}
	if validated.ImpersonatedAccountID == nil || *validated.ImpersonatedAccountID != acctID {
		t.Fatalf("expected ImpersonatedAccountID=%s, got %v", acctID, validated.ImpersonatedAccountID)
	}

	// Nested impersonation from an already-impersonated session MUST fail with ErrForbidden.
	if _, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:      impSess.Session,
		ImpersonatorUserID: aliceUser.ID,
		TargetUserID:       resellerUser.ID,
	}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for nested impersonation, got %v", err)
	}

	// Impersonating a root_admin target MUST fail with ErrForbidden.
	resSess, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: resellerUser.ID})
	if err != nil {
		t.Fatalf("CreateSession(reseller): %v", err)
	}
	if _, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:      resSess.Session,
		ImpersonatorUserID: resellerUser.ID,
		TargetUserID:       rootUser.ID,
	}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when targeting root_admin, got %v", err)
	}

	// RevokeUserSessions revokes all active sessions for alice while keeping root's session active.
	aliceSess2, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: aliceUser.ID})
	if err != nil {
		t.Fatalf("CreateSession(alice 2): %v", err)
	}
	if err := svc.RevokeUserSessions(ctx, aliceUser.ID); err != nil {
		t.Fatalf("RevokeUserSessions(alice): %v", err)
	}
	if _, err := svc.ValidateSession(ctx, impSess.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected alice impersonation session invalidated, got %v", err)
	}
	if _, err := svc.ValidateSession(ctx, aliceSess2.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected alice session 2 invalidated, got %v", err)
	}
	if _, err := svc.ValidateSession(ctx, rootSess.RawToken); err != nil {
		t.Fatalf("expected root session to remain valid, got %v", err)
	}

	// Username validation rejects reserved OS/panel names, bad syntax, and missing end_user username.
	for _, badUsername := range []string{"root", "admin", "www-data", "hoist", "1bad", "ab", "bad_name"} {
		if _, err := svc.CreateUser(ctx, identity.CreateUserInput{
			Email:    badUsername + "@bad.test",
			Username: badUsername,
			Persona:  identity.PersonaEndUser,
			Password: "valid-password-123",
		}); !errors.Is(err, identity.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for username %q, got %v", badUsername, err)
		}
	}
	if _, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "nousername@bad.test",
		Persona:  identity.PersonaEndUser,
		Password: "valid-password-123",
	}); !errors.Is(err, identity.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for end_user without username, got %v", err)
	}
}

type statusOverrideRepo struct {
	identity.Repository
	mu        sync.RWMutex
	overrides map[string]string // userID -> status ("" means simulate ErrNotFound)
}

func (r *statusOverrideRepo) GetUserByID(ctx context.Context, id string) (identity.User, error) {
	r.mu.RLock()
	st, ok := r.overrides[id]
	r.mu.RUnlock()
	if ok && st == "" {
		return identity.User{}, identity.ErrNotFound
	}
	u, err := r.Repository.GetUserByID(ctx, id)
	if err != nil {
		return identity.User{}, err
	}
	if ok {
		u.Status = st
	}
	return u, nil
}

func TestImpersonatorRevocationAndDisabledImpersonatorInvalidatesSSOSession(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 13, 0, 0, 0, time.UTC)
	base := identity.NewMemoryRepository()
	repo := &statusOverrideRepo{
		Repository: base,
		overrides:  make(map[string]string),
	}
	svc := identity.NewService(repo, identity.WithClock(func() time.Time { return now }))

	reseller, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "reseller-imp@example.com",
		Username: "resimp1",
		Persona:  identity.PersonaReseller,
		Password: "reseller-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser(reseller): %v", err)
	}
	alice, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "alice-imp@alice.test",
		Username: "aliceimp",
		Persona:  identity.PersonaEndUser,
		Password: "alice-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser(alice): %v", err)
	}

	resSess, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: reseller.ID})
	if err != nil {
		t.Fatalf("CreateSession(reseller): %v", err)
	}
	aliceDirectSess, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: alice.ID})
	if err != nil {
		t.Fatalf("CreateSession(alice direct): %v", err)
	}
	impSess1, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:      resSess.Session,
		ImpersonatorUserID: reseller.ID,
		TargetUserID:       alice.ID,
	})
	if err != nil {
		t.Fatalf("CreateImpersonationSession(1): %v", err)
	}

	// 1. Revoking the impersonator's sessions must revoke both their direct session AND active SSO sessions,
	//    without affecting the target user's own direct session.
	if err := svc.RevokeUserSessions(ctx, reseller.ID); err != nil {
		t.Fatalf("RevokeUserSessions(reseller): %v", err)
	}
	if _, err := svc.ValidateSession(ctx, resSess.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected reseller direct session invalidated, got %v", err)
	}
	if _, err := svc.ValidateSession(ctx, impSess1.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected impersonation session invalidated when impersonator sessions revoked, got %v", err)
	}
	if _, err := svc.ValidateSession(ctx, aliceDirectSess.RawToken); err != nil {
		t.Fatalf("expected alice direct session to remain valid, got %v", err)
	}

	// 2. Disabling or removing the impersonator must immediately fail ValidateSession on active SSO sessions.
	resSess2, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: reseller.ID})
	if err != nil {
		t.Fatalf("CreateSession(reseller 2): %v", err)
	}
	impSess2, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:      resSess2.Session,
		ImpersonatorUserID: reseller.ID,
		TargetUserID:       alice.ID,
	})
	if err != nil {
		t.Fatalf("CreateImpersonationSession(2): %v", err)
	}
	if _, err := svc.ValidateSession(ctx, impSess2.RawToken); err != nil {
		t.Fatalf("expected impSess2 valid before disabling impersonator, got %v", err)
	}

	repo.mu.Lock()
	repo.overrides[reseller.ID] = identity.UserStatusDisabled
	repo.mu.Unlock()
	if _, err := svc.ValidateSession(ctx, impSess2.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid when impersonator is disabled, got %v", err)
	}

	repo.mu.Lock()
	repo.overrides[reseller.ID] = "" // simulate missing impersonator user
	repo.mu.Unlock()
	if _, err := svc.ValidateSession(ctx, impSess2.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid when impersonator is missing, got %v", err)
	}
}

func TestCreateImpersonationSessionRejectsExpiredOrRevokedCallerSession(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 14, 0, 0, 0, time.UTC)
	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo, identity.WithClock(func() time.Time { return now }))

	rootUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "root-exp@example.com",
		Username: "rootexp",
		Persona:  identity.PersonaRootAdmin,
		Password: "root-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser(root): %v", err)
	}
	aliceUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:    "alice-exp@alice.test",
		Username: "aliceexp",
		Persona:  identity.PersonaEndUser,
		Password: "alice-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser(alice): %v", err)
	}

	rootSess, err := svc.CreateSession(ctx, identity.CreateSessionInput{
		UserID: rootUser.ID,
		TTL:    time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateSession(root): %v", err)
	}

	// Revoked caller session MUST fail with ErrSessionInvalid.
	revokedSess := rootSess.Session.Clone()
	revAt := now.Add(-time.Minute)
	revokedSess.RevokedAt = &revAt
	if _, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:      revokedSess,
		ImpersonatorUserID: rootUser.ID,
		TargetUserID:       aliceUser.ID,
	}); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for revoked caller session, got %v", err)
	}

	// Expired caller session (advancing clock past ExpiresAt) MUST fail with ErrSessionInvalid.
	now = now.Add(2 * time.Hour)
	if _, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:      rootSess.Session,
		ImpersonatorUserID: rootUser.ID,
		TargetUserID:       aliceUser.ID,
	}); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for expired caller session, got %v", err)
	}
}
