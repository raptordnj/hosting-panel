package repo_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityrepo "github.com/hosting-panel/hosting-panel/internal/modules/identity/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for real PostgreSQL tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir, err := os.MkdirTemp("/tmp", "hp-pg-*")
	if err != nil {
		t.Fatalf("create short socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	startCmd := exec.Command("pg_ctl", "-D", dataDir, "-l", logFile, "-o", opts, "start")
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop")
		_ = stopCmd.Run()
	})

	dsn := "postgres://postgres@127.0.0.1:" + strconv.Itoa(port) + "/postgres?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	return pool
}

func TestIdentityPostgresRepository(t *testing.T) {
	pool := startEphemeralPostgres(t)
	repo := identityrepo.NewPostgresRepository(pool)
	ctx := context.Background()

	// Verify runtime APITokenStoreExt implementation.
	if _, ok := any(repo).(identity.APITokenStoreExt); !ok {
		t.Fatal("PostgresRepository must implement identity.APITokenStoreExt")
	}

	t.Run("UserCRUDAndConstraints", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		u := identity.User{
			ID:           "usr-1",
			Email:        "Admin@Example.COM ",
			DisplayName:  "Platform Admin",
			PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$salt$hash",
			Status:       identity.UserStatusActive,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := repo.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser failed: %v", err)
		}

		// Duplicate ID or email -> ErrAlreadyExists.
		if err := repo.CreateUser(ctx, u); !errors.Is(err, identity.ErrAlreadyExists) {
			t.Fatalf("expected ErrAlreadyExists on duplicate user, got %v", err)
		}
		dupEmail := u
		dupEmail.ID = "usr-dup-email"
		if err := repo.CreateUser(ctx, dupEmail); !errors.Is(err, identity.ErrAlreadyExists) {
			t.Fatalf("expected ErrAlreadyExists on duplicate email, got %v", err)
		}

		// Invalid status violates SQL CHECK -> ErrInvalidInput.
		badStatus := u
		badStatus.ID = "usr-bad-status"
		badStatus.Email = "badstatus@example.com"
		badStatus.Status = "deleted"
		if err := repo.CreateUser(ctx, badStatus); !errors.Is(err, identity.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput on invalid status, got %v", err)
		}

		gotByEmail, err := repo.GetUserByEmail(ctx, "  ADMIN@example.com")
		if err != nil {
			t.Fatalf("GetUserByEmail failed: %v", err)
		}
		if gotByEmail.ID != u.ID || gotByEmail.Email != "admin@example.com" || gotByEmail.DisplayName != u.DisplayName {
			t.Fatalf("unexpected user by email: %+v", gotByEmail)
		}

		gotByID, err := repo.GetUserByID(ctx, u.ID)
		if err != nil {
			t.Fatalf("GetUserByID failed: %v", err)
		}
		if gotByID.Email != "admin@example.com" || gotByID.PasswordHash != u.PasswordHash {
			t.Fatalf("unexpected user by id: %+v", gotByID)
		}

		if _, err := repo.GetUserByID(ctx, "missing"); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for missing user id, got %v", err)
		}
		if _, err := repo.GetUserByEmail(ctx, "nobody@example.com"); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for missing email, got %v", err)
		}
	})

	t.Run("SessionCRUDAndIdempotentRevoke", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		sess := identity.Session{
			ID:        "sess-1",
			UserID:    "usr-1",
			TokenHash: "sha256-session-hash-1",
			CSRFToken: "csrf-token-1",
			IPAddress: "203.0.113.10",
			UserAgent: "Mozilla/5.0",
			ExpiresAt: now.Add(24 * time.Hour),
			CreatedAt: now,
		}
		if err := repo.CreateSession(ctx, sess); err != nil {
			t.Fatalf("CreateSession failed: %v", err)
		}
		if err := repo.CreateSession(ctx, sess); !errors.Is(err, identity.ErrAlreadyExists) {
			t.Fatalf("expected ErrAlreadyExists on duplicate session, got %v", err)
		}

		orphan := sess
		orphan.ID = "sess-orphan"
		orphan.UserID = "non-existent-user"
		orphan.TokenHash = "sha256-orphan"
		if err := repo.CreateSession(ctx, orphan); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("expected ErrNotFound on missing user FK, got %v", err)
		}

		got, err := repo.GetSessionByHash(ctx, sess.TokenHash)
		if err != nil {
			t.Fatalf("GetSessionByHash failed: %v", err)
		}
		if got.ID != sess.ID || got.CSRFToken != sess.CSRFToken || got.RevokedAt != nil || got.UserAgent != sess.UserAgent {
			t.Fatalf("unexpected session: %+v", got)
		}

		rev1 := now.Add(10 * time.Minute)
		if err := repo.RevokeSession(ctx, sess.ID, rev1); err != nil {
			t.Fatalf("RevokeSession failed: %v", err)
		}
		// Second revoke must be idempotent and preserve rev1.
		if err := repo.RevokeSession(ctx, sess.ID, rev1.Add(time.Hour)); err != nil {
			t.Fatalf("second RevokeSession failed: %v", err)
		}
		gotRevoked, err := repo.GetSessionByHash(ctx, sess.TokenHash)
		if err != nil {
			t.Fatalf("GetSessionByHash after revoke failed: %v", err)
		}
		if gotRevoked.RevokedAt == nil || !gotRevoked.RevokedAt.Equal(rev1) {
			t.Fatalf("expected RevokedAt=%v, got %v", rev1, gotRevoked.RevokedAt)
		}

		if err := repo.RevokeSession(ctx, "missing-session", now); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("expected ErrNotFound revoking missing session, got %v", err)
		}
	})

	t.Run("APITokenExtAndServiceOwnershipChecks", func(t *testing.T) {
		svc := identity.NewService(repo)
		alice, err := svc.CreateUser(ctx, identity.CreateUserInput{
			Email:       "alice@example.com",
			DisplayName: "Alice",
			Password:    "correct-horse-battery-staple",
		})
		if err != nil {
			t.Fatalf("CreateUser(alice): %v", err)
		}
		bob, err := svc.CreateUser(ctx, identity.CreateUserInput{
			Email:       "bob@example.com",
			DisplayName: "Bob",
			Password:    "another-strong-password-123",
		})
		if err != nil {
			t.Fatalf("CreateUser(bob): %v", err)
		}

		// Password authentication round-trip.
		if _, err := svc.AuthenticatePassword(ctx, "ALICE@example.com", "correct-horse-battery-staple"); err != nil {
			t.Fatalf("AuthenticatePassword(alice): %v", err)
		}
		if _, err := svc.AuthenticatePassword(ctx, "alice@example.com", "wrong"); !errors.Is(err, identity.ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials, got %v", err)
		}

		tokA1, err := svc.CreateAPIToken(ctx, identity.CreateAPITokenInput{
			UserID: alice.ID,
			Name:   "ci-deploy",
			Scopes: []string{"apps:deploy", "apps:read"},
			TTL:    2 * time.Hour,
		})
		if err != nil {
			t.Fatalf("CreateAPIToken(alice 1): %v", err)
		}
		tokA2, err := svc.CreateAPIToken(ctx, identity.CreateAPITokenInput{
			UserID: alice.ID,
			Name:   "readonly-bot",
			Scopes: []string{"apps:read"},
		})
		if err != nil {
			t.Fatalf("CreateAPIToken(alice 2): %v", err)
		}
		_, err = svc.CreateAPIToken(ctx, identity.CreateAPITokenInput{
			UserID: bob.ID,
			Name:   "bob-token",
			Scopes: []string{"apps:read"},
		})
		if err != nil {
			t.Fatalf("CreateAPIToken(bob): %v", err)
		}

		// ListAPITokens uses APITokenStoreExt.ListAPITokensByUser.
		aliceTokens, err := svc.ListAPITokens(ctx, alice.ID)
		if err != nil {
			t.Fatalf("ListAPITokens(alice): %v", err)
		}
		if len(aliceTokens) != 2 {
			t.Fatalf("expected 2 tokens for alice, got %d", len(aliceTokens))
		}

		// GetAPITokenByID direct check.
		fetched, err := repo.GetAPITokenByID(ctx, tokA1.Token.ID)
		if err != nil {
			t.Fatalf("GetAPITokenByID: %v", err)
		}
		if fetched.UserID != alice.ID || len(fetched.Scopes) != 2 {
			t.Fatalf("unexpected fetched token: %+v", fetched)
		}

		// Cross-user revocation MUST fail closed with ErrNotFound (uses APITokenStoreExt.GetAPITokenByID).
		if err := svc.RevokeUserAPIToken(ctx, bob.ID, tokA1.Token.ID); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("expected ErrNotFound when bob tries to revoke alice's token, got %v", err)
		}
		// Alice's token must still validate.
		validated, err := svc.ValidateAPIToken(ctx, tokA1.RawToken)
		if err != nil {
			t.Fatalf("ValidateAPIToken after failed cross-user revoke: %v", err)
		}
		if validated.User.ID != alice.ID || validated.Token.ID != tokA1.Token.ID {
			t.Fatalf("unexpected validated token: %+v", validated)
		}

		// Owner revocation succeeds and invalidates token.
		if err := svc.RevokeUserAPIToken(ctx, alice.ID, tokA1.Token.ID); err != nil {
			t.Fatalf("RevokeUserAPIToken(alice): %v", err)
		}
		if _, err := svc.ValidateAPIToken(ctx, tokA1.RawToken); !errors.Is(err, identity.ErrTokenInvalid) {
			t.Fatalf("expected ErrTokenInvalid after owner revoke, got %v", err)
		}
		// Second token remains active.
		if _, err := svc.ValidateAPIToken(ctx, tokA2.RawToken); err != nil {
			t.Fatalf("expected tokA2 to remain valid, got %v", err)
		}
	})

	t.Run("AuditLogFilteringPaginationAndMetadata", func(t *testing.T) {
		base := time.Now().UTC().Truncate(time.Microsecond)
		entries := []identity.AuditLog{
			{
				ID:           "aud-1",
				ActorUserID:  "usr-1",
				ActorEmail:   "admin@example.com",
				Action:       "auth.login",
				ResourceType: "session",
				ResourceID:   "sess-1",
				IPAddress:    "198.51.100.1",
				UserAgent:    "curl/8.0",
				Metadata:     map[string]string{"method": "password"},
				CreatedAt:    base,
			},
			{
				ID:           "aud-2",
				ActorUserID:  "",
				ActorEmail:   "anon@example.com",
				Action:       "auth.login_failed",
				ResourceType: "session",
				IPAddress:    "198.51.100.2",
				UserAgent:    "bot/1.0",
				CreatedAt:    base.Add(time.Second),
			},
			{
				ID:           "aud-3",
				ActorUserID:  "usr-1",
				ActorEmail:   "admin@example.com",
				Action:       "auth.api_token.created",
				ResourceType: "api_token",
				ResourceID:   "tok-1",
				IPAddress:    "198.51.100.1",
				Metadata:     map[string]string{"token_name": "ci"},
				CreatedAt:    base.Add(2 * time.Second),
			},
		}
		for _, e := range entries {
			if err := repo.InsertAuditLog(ctx, e); err != nil {
				t.Fatalf("InsertAuditLog(%s): %v", e.ID, err)
			}
		}

		// Newest-first ordering.
		all, err := repo.ListAuditLogs(ctx, identity.AuditLogFilter{Limit: 10})
		if err != nil {
			t.Fatalf("ListAuditLogs(all): %v", err)
		}
		if len(all) != 3 || all[0].ID != "aud-3" || all[1].ID != "aud-2" || all[2].ID != "aud-1" {
			t.Fatalf("expected newest-first [aud-3 aud-2 aud-1], got %+v", all)
		}
		if all[2].UserAgent != "curl/8.0" || all[2].Metadata["method"] != "password" {
			t.Fatalf("expected lossless UserAgent+Metadata round-trip on aud-1, got %+v", all[2])
		}
		if _, leaked := all[2].Metadata["_user_agent"]; leaked {
			t.Fatalf("internal _user_agent key leaked into Metadata: %+v", all[2].Metadata)
		}
		if all[1].ActorUserID != "" || all[1].UserAgent != "bot/1.0" || all[1].Metadata != nil {
			t.Fatalf("unexpected aud-2 round-trip: %+v", all[1])
		}

		// Filtered + paginated query.
		filtered, err := repo.ListAuditLogs(ctx, identity.AuditLogFilter{
			ActorUserID:  "usr-1",
			ResourceType: "api_token",
			Limit:        1,
			Offset:       0,
		})
		if err != nil {
			t.Fatalf("ListAuditLogs(filtered): %v", err)
		}
		if len(filtered) != 1 || filtered[0].ID != "aud-3" {
			t.Fatalf("unexpected filtered audit logs: %+v", filtered)
		}

		paged, err := repo.ListAuditLogs(ctx, identity.AuditLogFilter{
			ActorUserID: "usr-1",
			Limit:       1,
			Offset:      1,
		})
		if err != nil {
			t.Fatalf("ListAuditLogs(paged): %v", err)
		}
		if len(paged) != 1 || paged[0].ID != "aud-1" {
			t.Fatalf("unexpected paged audit logs: %+v", paged)
		}
	})

	t.Run("PersonaUsernameImpersonationAndAuditColumns", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		resID := "res_pg_1"
		acctID := "acct_pg_1"

		eu := identity.User{
			ID:              "usr-eu-1",
			Email:           "charlie@charlie.test",
			Username:        "charlie",
			Persona:         identity.PersonaEndUser,
			OwnerResellerID: &resID,
			DisplayName:     "Charlie",
			PasswordHash:    "$argon2id$v=19$m=65536,t=3,p=1$salt$hash",
			Status:          identity.UserStatusActive,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if err := repo.CreateUser(ctx, eu); err != nil {
			t.Fatalf("CreateUser(eu): %v", err)
		}

		// Case-insensitive username lookup.
		got, err := repo.GetUserByUsername(ctx, "CHARLIE")
		if err != nil {
			t.Fatalf("GetUserByUsername: %v", err)
		}
		if got.ID != eu.ID || got.Username != "charlie" || got.Persona != identity.PersonaEndUser || got.OwnerResellerID == nil || *got.OwnerResellerID != resID {
			t.Fatalf("unexpected GetUserByUsername result: %+v", got)
		}

		// Duplicate username (case-insensitive) -> ErrAlreadyExists.
		dupUser := eu
		dupUser.ID = "usr-eu-dup"
		dupUser.Email = "charlie2@charlie.test"
		dupUser.Username = "ChArLiE"
		if err := repo.CreateUser(ctx, dupUser); !errors.Is(err, identity.ErrAlreadyExists) {
			t.Fatalf("expected ErrAlreadyExists on duplicate username, got %v", err)
		}

		// Impersonation session columns round-trip and RevokeUserSessions works.
		impBy := "usr-1"
		impSess := identity.Session{
			ID:                     "sess-imp-1",
			UserID:                 eu.ID,
			TokenHash:              "sha256-imp-hash-1",
			CSRFToken:              "csrf-imp-1",
			ImpersonatorUserID:     &impBy,
			ImpersonatedResellerID: &resID,
			ImpersonatedAccountID:  &acctID,
			ExpiresAt:              now.Add(30 * time.Minute),
			CreatedAt:              now,
		}
		if err := repo.CreateSession(ctx, impSess); err != nil {
			t.Fatalf("CreateSession(impersonated): %v", err)
		}
		gotSess, err := repo.GetSessionByHash(ctx, impSess.TokenHash)
		if err != nil {
			t.Fatalf("GetSessionByHash(impersonated): %v", err)
		}
		if gotSess.ImpersonatorUserID == nil || *gotSess.ImpersonatorUserID != impBy ||
			gotSess.ImpersonatedResellerID == nil || *gotSess.ImpersonatedResellerID != resID ||
			gotSess.ImpersonatedAccountID == nil || *gotSess.ImpersonatedAccountID != acctID {
			t.Fatalf("unexpected impersonated session round-trip: %+v", gotSess)
		}

		if err := repo.RevokeUserSessions(ctx, eu.ID, now.Add(5*time.Minute)); err != nil {
			t.Fatalf("RevokeUserSessions: %v", err)
		}
		gotSessAfter, err := repo.GetSessionByHash(ctx, impSess.TokenHash)
		if err != nil {
			t.Fatalf("GetSessionByHash after RevokeUserSessions: %v", err)
		}
		if gotSessAfter.RevokedAt == nil {
			t.Fatal("expected RevokedAt to be set by RevokeUserSessions")
		}

		// Audit columns impersonator_user_id, reseller_id, account_id round-trip and filter.
		impAudit := identity.AuditLog{
			ID:                 "aud-imp-1",
			ActorUserID:        eu.ID,
			ActorEmail:         eu.Email,
			ImpersonatorUserID: impBy,
			ResellerID:         resID,
			AccountID:          acctID,
			Action:             "hosting.domain.created",
			ResourceType:       "hosting_domain",
			ResourceID:         "dom-1",
			CreatedAt:          now.Add(10 * time.Second),
		}
		if err := repo.InsertAuditLog(ctx, impAudit); err != nil {
			t.Fatalf("InsertAuditLog(imp): %v", err)
		}
		listed, err := repo.ListAuditLogs(ctx, identity.AuditLogFilter{
			ImpersonatorUserID: impBy,
			ResellerID:         resID,
			AccountID:          acctID,
			Limit:              5,
		})
		if err != nil {
			t.Fatalf("ListAuditLogs(imp filter): %v", err)
		}
		if len(listed) != 1 || listed[0].ID != impAudit.ID || listed[0].ImpersonatorUserID != impBy || listed[0].ResellerID != resID || listed[0].AccountID != acctID {
			t.Fatalf("unexpected impersonated audit logs: %+v", listed)
		}

		// Verify GetUserByUsername query uses partial index idx_identity_users_username_lower (Index Scan).
		src, err := os.ReadFile("postgres.go")
		if err != nil {
			t.Fatalf("read postgres.go: %v", err)
		}
		if !strings.Contains(string(src), "AND username IS NOT NULL") || !strings.Contains(string(src), "AND length(trim(username)) > 0") {
			t.Fatal("GetUserByUsername must include partial index predicate (username IS NOT NULL AND length(trim(username)) > 0)")
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin tx for EXPLAIN: %v", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
			t.Fatalf("SET LOCAL enable_seqscan = off: %v", err)
		}
		planRows, err := tx.Query(ctx, `
			EXPLAIN (FORMAT TEXT)
			SELECT id, email, username, persona, owner_reseller_id, password_hash, display_name, status, created_at, updated_at
			FROM identity_users
			WHERE LOWER(username) = $1
			  AND username IS NOT NULL
			  AND length(trim(username)) > 0
		`, "charlie")
		if err != nil {
			t.Fatalf("EXPLAIN GetUserByUsername: %v", err)
		}
		var planLines []string
		for planRows.Next() {
			var line string
			if err := planRows.Scan(&line); err != nil {
				t.Fatalf("scan EXPLAIN line: %v", err)
			}
			planLines = append(planLines, line)
		}
		planRows.Close()
		planText := strings.Join(planLines, "\n")
		if !strings.Contains(planText, "idx_identity_users_username_lower") {
			t.Fatalf("expected EXPLAIN to use idx_identity_users_username_lower, got:\n%s", planText)
		}
		_ = tx.Rollback(ctx)

		// Verify RevokeUserSessions revokes impersonator's active SSO sessions AND disabled impersonator fails ValidateSession.
		svc := identity.NewService(repo)
		impAdmin, err := svc.CreateUser(ctx, identity.CreateUserInput{
			Email:    "impadmin-pg@example.com",
			Username: "impadminpg",
			Persona:  identity.PersonaReseller,
			Password: "impadmin-password-123",
		})
		if err != nil {
			t.Fatalf("CreateUser(impAdmin): %v", err)
		}
		impTarget, err := svc.CreateUser(ctx, identity.CreateUserInput{
			Email:    "imptarget-pg@target.test",
			Username: "imptargetpg",
			Persona:  identity.PersonaEndUser,
			Password: "imptarget-password-123",
		})
		if err != nil {
			t.Fatalf("CreateUser(impTarget): %v", err)
		}
		adminDirect, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: impAdmin.ID})
		if err != nil {
			t.Fatalf("CreateSession(impAdmin): %v", err)
		}
		targetDirect, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: impTarget.ID})
		if err != nil {
			t.Fatalf("CreateSession(impTarget): %v", err)
		}
		sso1, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
			CallerSession:      adminDirect.Session,
			ImpersonatorUserID: impAdmin.ID,
			TargetUserID:       impTarget.ID,
		})
		if err != nil {
			t.Fatalf("CreateImpersonationSession(sso1): %v", err)
		}

		// RevokeUserSessions(impAdmin) must revoke both adminDirect and sso1, while keeping targetDirect active.
		if err := svc.RevokeUserSessions(ctx, impAdmin.ID); err != nil {
			t.Fatalf("RevokeUserSessions(impAdmin): %v", err)
		}
		if _, err := svc.ValidateSession(ctx, adminDirect.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("expected adminDirect invalidated, got %v", err)
		}
		if _, err := svc.ValidateSession(ctx, sso1.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("expected sso1 invalidated on impersonator revocation, got %v", err)
		}
		if _, err := svc.ValidateSession(ctx, targetDirect.RawToken); err != nil {
			t.Fatalf("expected targetDirect to remain active, got %v", err)
		}

		// Disabling impAdmin in DB must immediately invalidate active sso2 during ValidateSession.
		adminDirect2, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: impAdmin.ID})
		if err != nil {
			t.Fatalf("CreateSession(impAdmin 2): %v", err)
		}
		sso2, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
			CallerSession:      adminDirect2.Session,
			ImpersonatorUserID: impAdmin.ID,
			TargetUserID:       impTarget.ID,
		})
		if err != nil {
			t.Fatalf("CreateImpersonationSession(sso2): %v", err)
		}
		if _, err := pool.Exec(ctx, `UPDATE identity_users SET status = 'disabled' WHERE id = $1`, impAdmin.ID); err != nil {
			t.Fatalf("disable impAdmin: %v", err)
		}
		if _, err := svc.ValidateSession(ctx, sso2.RawToken); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("expected sso2 invalidated when impersonator status='disabled', got %v", err)
		}
	})

	t.Run("CreateUserParticipatesInAmbientTransactionRollback", func(t *testing.T) {
		txMgr := db.NewTxManager(pool, nil, nil)
		rollbackSentinel := errors.New("simulated downstream FK failure")
		now := time.Now().UTC().Truncate(time.Microsecond)

		err := txMgr.RunInTx(ctx, func(txCtx context.Context, _ *db.UnitOfWork) error {
			if err := repo.CreateUser(txCtx, identity.User{
				ID:           "usr-tx-rollback",
				Email:        "orphan-guard@example.com",
				Username:     "orphanguard",
				Persona:      identity.PersonaEndUser,
				DisplayName:  "Orphan Guard",
				PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$salt$hash",
				Status:       identity.UserStatusActive,
				CreatedAt:    now,
				UpdatedAt:    now,
			}); err != nil {
				return err
			}
			return rollbackSentinel
		})
		if !errors.Is(err, rollbackSentinel) {
			t.Fatalf("expected rollback sentinel error, got %v", err)
		}
		if _, err := repo.GetUserByEmail(ctx, "orphan-guard@example.com"); !errors.Is(err, identity.ErrNotFound) {
			t.Fatalf("expected CreateUser to roll back with ambient transaction (identity.ErrNotFound), got %v", err)
		}
	})

	t.Run("NoCrossModuleSQLReferences", func(t *testing.T) {
		src, err := os.ReadFile("postgres.go")
		if err != nil {
			t.Fatalf("read postgres.go: %v", err)
		}
		text := string(src)
		forbidden := []string{
			"tenancy_", "nodes_", "runtimes_", "apps_",
			"deployments_", "orchestrator_", "telemetry_", "hosting_", " JOIN ",
		}
		for _, tok := range forbidden {
			if strings.Contains(text, tok) {
				t.Fatalf("identity/repo/postgres.go contains forbidden cross-module SQL reference %q", tok)
			}
		}
	})
}
