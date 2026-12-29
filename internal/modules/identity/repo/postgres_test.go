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
	sockDir := t.TempDir()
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

	t.Run("NoCrossModuleSQLReferences", func(t *testing.T) {
		src, err := os.ReadFile("postgres.go")
		if err != nil {
			t.Fatalf("read postgres.go: %v", err)
		}
		text := string(src)
		forbidden := []string{
			"tenancy_", "nodes_", "runtimes_", "apps_",
			"deployments_", "orchestrator_", "telemetry_", " JOIN ",
		}
		for _, tok := range forbidden {
			if strings.Contains(text, tok) {
				t.Fatalf("identity/repo/postgres.go contains forbidden cross-module SQL reference %q", tok)
			}
		}
	})
}
