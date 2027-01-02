package identity

import (
	"context"
	"strings"
	"sync"
	"time"
)

// Repository is the narrow persistence boundary for the identity module.
type Repository interface {
	CreateUser(ctx context.Context, user User) error
	GetUserByEmail(ctx context.Context, email string) (User, error)
	GetUserByUsername(ctx context.Context, username string) (User, error)
	GetUserByID(ctx context.Context, id string) (User, error)

	CreateSession(ctx context.Context, session Session) error
	GetSessionByHash(ctx context.Context, tokenHash string) (Session, error)
	RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error
	RevokeUserSessions(ctx context.Context, userID string, revokedAt time.Time) error

	CreateAPIToken(ctx context.Context, token APIToken) error
	GetAPITokenByHash(ctx context.Context, tokenHash string) (APIToken, error)
	RevokeAPIToken(ctx context.Context, tokenID string, revokedAt time.Time) error

	InsertAuditLog(ctx context.Context, entry AuditLog) error
	ListAuditLogs(ctx context.Context, filter AuditLogFilter) ([]AuditLog, error)
}

// APITokenStoreExt is an optional repository extension for user-scoped token listing
// and ownership verification.
type APITokenStoreExt interface {
	GetAPITokenByID(ctx context.Context, tokenID string) (APIToken, error)
	ListAPITokensByUser(ctx context.Context, userID string) ([]APIToken, error)
}

// PasswordStoreExt is an optional repository extension for updating a user's password hash.
type PasswordStoreExt interface {
	UpdateUserPasswordHash(ctx context.Context, userID, passwordHash string, updatedAt time.Time) error
}

// MemoryRepository is a thread-safe, defensive-copying in-memory Repository
// implementation intended for unit and HTTP tests.
type MemoryRepository struct {
	mu               sync.RWMutex
	usersByID        map[string]User
	userIDByEmail    map[string]string
	userIDByUsername map[string]string
	sessionsByID     map[string]Session
	sessionByHash    map[string]string
	tokensByID       map[string]APIToken
	tokenByHash      map[string]string
	auditLogs        []AuditLog
}

// NewMemoryRepository creates an initialized, empty MemoryRepository.
func NewMemoryRepository() *MemoryRepository {
	return &MemoryRepository{
		usersByID:        make(map[string]User),
		userIDByEmail:    make(map[string]string),
		userIDByUsername: make(map[string]string),
		sessionsByID:     make(map[string]Session),
		sessionByHash:    make(map[string]string),
		tokensByID:       make(map[string]APIToken),
		tokenByHash:      make(map[string]string),
	}
}

func normalizeEmailKey(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func normalizeUsernameKey(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

func (m *MemoryRepository) CreateUser(_ context.Context, user User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	emailKey := normalizeEmailKey(user.Email)
	usernameKey := normalizeUsernameKey(user.Username)
	if _, exists := m.usersByID[user.ID]; exists {
		return ErrAlreadyExists
	}
	if _, exists := m.userIDByEmail[emailKey]; exists {
		return ErrAlreadyExists
	}
	if usernameKey != "" {
		if _, exists := m.userIDByUsername[usernameKey]; exists {
			return ErrAlreadyExists
		}
	}

	stored := user.Clone()
	stored.Email = emailKey
	stored.Username = usernameKey
	if stored.Persona == "" {
		stored.Persona = PersonaZoneUser
	}
	m.usersByID[stored.ID] = stored
	m.userIDByEmail[emailKey] = stored.ID
	if usernameKey != "" {
		m.userIDByUsername[usernameKey] = stored.ID
	}
	return nil
}

func (m *MemoryRepository) GetUserByEmail(_ context.Context, email string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	id, ok := m.userIDByEmail[normalizeEmailKey(email)]
	if !ok {
		return User{}, ErrNotFound
	}
	user, ok := m.usersByID[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return user.Clone(), nil
}

func (m *MemoryRepository) GetUserByUsername(_ context.Context, username string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := normalizeUsernameKey(username)
	if key == "" {
		return User{}, ErrNotFound
	}
	id, ok := m.userIDByUsername[key]
	if !ok {
		return User{}, ErrNotFound
	}
	user, ok := m.usersByID[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return user.Clone(), nil
}

func (m *MemoryRepository) GetUserByID(_ context.Context, id string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	user, ok := m.usersByID[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return user.Clone(), nil
}

func (m *MemoryRepository) UpdateUserPasswordHash(_ context.Context, userID, passwordHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, ok := m.usersByID[userID]
	if !ok {
		return ErrNotFound
	}
	user.PasswordHash = passwordHash
	user.UpdatedAt = updatedAt.UTC()
	m.usersByID[userID] = user
	return nil
}

func (m *MemoryRepository) CreateSession(_ context.Context, session Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.sessionsByID[session.ID]; exists {
		return ErrAlreadyExists
	}
	if _, exists := m.sessionByHash[session.TokenHash]; exists {
		return ErrAlreadyExists
	}

	stored := session.Clone()
	m.sessionsByID[stored.ID] = stored
	m.sessionByHash[stored.TokenHash] = stored.ID
	return nil
}

func (m *MemoryRepository) GetSessionByHash(_ context.Context, tokenHash string) (Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	id, ok := m.sessionByHash[tokenHash]
	if !ok {
		return Session{}, ErrNotFound
	}
	sess, ok := m.sessionsByID[id]
	if !ok {
		return Session{}, ErrNotFound
	}
	return sess.Clone(), nil
}

func (m *MemoryRepository) RevokeSession(_ context.Context, sessionID string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.sessionsByID[sessionID]
	if !ok {
		return ErrNotFound
	}
	if sess.RevokedAt == nil {
		ts := revokedAt.UTC()
		sess.RevokedAt = &ts
		m.sessionsByID[sessionID] = sess
	}
	return nil
}

func (m *MemoryRepository) RevokeUserSessions(_ context.Context, userID string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	ts := revokedAt.UTC()
	for id, sess := range m.sessionsByID {
		isOwner := sess.UserID == userID
		isImpersonator := sess.ImpersonatorUserID != nil && *sess.ImpersonatorUserID == userID
		if (isOwner || isImpersonator) && sess.RevokedAt == nil {
			t := ts
			sess.RevokedAt = &t
			m.sessionsByID[id] = sess
		}
	}
	return nil
}

func (m *MemoryRepository) CreateAPIToken(_ context.Context, token APIToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.tokensByID[token.ID]; exists {
		return ErrAlreadyExists
	}
	if _, exists := m.tokenByHash[token.TokenHash]; exists {
		return ErrAlreadyExists
	}

	stored := token.Clone()
	m.tokensByID[stored.ID] = stored
	m.tokenByHash[stored.TokenHash] = stored.ID
	return nil
}

func (m *MemoryRepository) GetAPITokenByHash(_ context.Context, tokenHash string) (APIToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	id, ok := m.tokenByHash[tokenHash]
	if !ok {
		return APIToken{}, ErrNotFound
	}
	tok, ok := m.tokensByID[id]
	if !ok {
		return APIToken{}, ErrNotFound
	}
	return tok.Clone(), nil
}

func (m *MemoryRepository) GetAPITokenByID(_ context.Context, tokenID string) (APIToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	tok, ok := m.tokensByID[tokenID]
	if !ok {
		return APIToken{}, ErrNotFound
	}
	return tok.Clone(), nil
}

func (m *MemoryRepository) ListAPITokensByUser(_ context.Context, userID string) ([]APIToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]APIToken, 0)
	for _, tok := range m.tokensByID {
		if tok.UserID == userID {
			out = append(out, tok.Clone())
		}
	}
	return out, nil
}

func (m *MemoryRepository) RevokeAPIToken(_ context.Context, tokenID string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	tok, ok := m.tokensByID[tokenID]
	if !ok {
		return ErrNotFound
	}
	if tok.RevokedAt == nil {
		ts := revokedAt.UTC()
		tok.RevokedAt = &ts
		m.tokensByID[tokenID] = tok
	}
	return nil
}

func (m *MemoryRepository) InsertAuditLog(_ context.Context, entry AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.auditLogs = append(m.auditLogs, entry.Clone())
	return nil
}

func (m *MemoryRepository) ListAuditLogs(_ context.Context, filter AuditLogFilter) ([]AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	matched := make([]AuditLog, 0, len(m.auditLogs))
	// Return newest-first.
	for i := len(m.auditLogs) - 1; i >= 0; i-- {
		entry := m.auditLogs[i]
		if filter.ActorUserID != "" && entry.ActorUserID != filter.ActorUserID {
			continue
		}
		if filter.ImpersonatorUserID != "" && entry.ImpersonatorUserID != filter.ImpersonatorUserID {
			continue
		}
		if filter.ResellerID != "" && entry.ResellerID != filter.ResellerID {
			continue
		}
		if filter.AccountID != "" && entry.AccountID != filter.AccountID {
			continue
		}
		if filter.Action != "" && entry.Action != filter.Action {
			continue
		}
		if filter.ResourceType != "" && entry.ResourceType != filter.ResourceType {
			continue
		}
		matched = append(matched, entry.Clone())
	}

	if filter.Offset >= len(matched) {
		return []AuditLog{}, nil
	}
	matched = matched[filter.Offset:]
	if filter.Limit > 0 && len(matched) > filter.Limit {
		matched = matched[:filter.Limit]
	}
	return matched, nil
}
