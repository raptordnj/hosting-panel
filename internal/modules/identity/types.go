package identity

import (
	"errors"
	"time"
)

const (
	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"
)

var (
	ErrNotFound           = errors.New("identity: not found")
	ErrAlreadyExists      = errors.New("identity: already exists")
	ErrInvalidInput       = errors.New("identity: invalid input")
	ErrInvalidCredentials = errors.New("identity: invalid credentials")
	ErrSessionInvalid     = errors.New("identity: session invalid or expired")
	ErrTokenInvalid       = errors.New("identity: api token invalid or expired")
	ErrForbidden          = errors.New("identity: forbidden")
)

// User is an immutable snapshot of a platform user account.
type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	DisplayName  string    `json:"display_name"`
	PasswordHash string    `json:"-"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// IsActive reports whether the user account is permitted to authenticate.
func (u User) IsActive() bool {
	return u.Status == "" || u.Status == UserStatusActive
}

// Clone returns a copy of User.
func (u User) Clone() User {
	return u
}

// Session is an immutable snapshot of a server-side authenticated browser session.
// Only the SHA-256 hash of the raw session token is stored at rest.
type Session struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	TokenHash string     `json:"-"`
	CSRFToken string     `json:"-"`
	UserAgent string     `json:"user_agent,omitempty"`
	IPAddress string     `json:"ip_address,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// IsActive reports whether the session is unrevoked and unexpired at now.
func (s Session) IsActive(now time.Time) bool {
	if s.RevokedAt != nil {
		return false
	}
	return now.Before(s.ExpiresAt)
}

// Clone returns a deep copy of Session so callers cannot mutate shared pointer fields.
func (s Session) Clone() Session {
	out := s
	out.RevokedAt = cloneTimePtr(s.RevokedAt)
	return out
}

// APIToken is an immutable snapshot of a scoped Bearer API token.
// Only the SHA-256 hash of the raw token is stored at rest.
type APIToken struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	TokenHash string     `json:"-"`
	Scopes    []string   `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// IsActive reports whether the API token is unrevoked and unexpired at now.
func (t APIToken) IsActive(now time.Time) bool {
	if t.RevokedAt != nil {
		return false
	}
	if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
		return false
	}
	return true
}

// Clone returns a deep copy of APIToken so callers cannot mutate shared slices or pointers.
func (t APIToken) Clone() APIToken {
	out := t
	out.Scopes = cloneStrings(t.Scopes)
	out.ExpiresAt = cloneTimePtr(t.ExpiresAt)
	out.RevokedAt = cloneTimePtr(t.RevokedAt)
	return out
}

// AuditLog is an immutable security audit record.
type AuditLog struct {
	ID           string            `json:"id"`
	ActorUserID  string            `json:"actor_user_id,omitempty"`
	ActorEmail   string            `json:"actor_email,omitempty"`
	Action       string            `json:"action"`
	ResourceType string            `json:"resource_type,omitempty"`
	ResourceID   string            `json:"resource_id,omitempty"`
	IPAddress    string            `json:"ip_address,omitempty"`
	UserAgent    string            `json:"user_agent,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// Clone returns a deep copy of AuditLog so callers cannot mutate Metadata.
func (a AuditLog) Clone() AuditLog {
	out := a
	out.Metadata = cloneStringMap(a.Metadata)
	return out
}

// CreateUserInput carries parameters for registering a new user.
type CreateUserInput struct {
	Email       string
	DisplayName string
	Password    string
}

// CreateSessionInput carries parameters for issuing a new session.
type CreateSessionInput struct {
	UserID    string
	UserAgent string
	IPAddress string
	TTL       time.Duration
}

// CreatedSession returns the persisted Session alongside the raw token (returned once).
type CreatedSession struct {
	Session  Session
	RawToken string
}

// ValidatedSession pairs a valid Session with its active User.
type ValidatedSession struct {
	Session Session
	User    User
}

// CreateAPITokenInput carries parameters for minting a scoped API token.
type CreateAPITokenInput struct {
	UserID string
	Name   string
	Scopes []string
	TTL    time.Duration
}

// CreatedAPIToken returns the persisted APIToken alongside the raw Bearer token (returned once).
type CreatedAPIToken struct {
	Token    APIToken
	RawToken string
}

// ValidatedAPIToken pairs a valid APIToken with its active User.
type ValidatedAPIToken struct {
	Token APIToken
	User  User
}

// RecordAuditInput carries fields for recording a new audit log entry.
type RecordAuditInput struct {
	ActorUserID  string
	ActorEmail   string
	Action       string
	ResourceType string
	ResourceID   string
	IPAddress    string
	UserAgent    string
	Metadata     map[string]string
}

// AuditLogFilter constrains audit log queries.
type AuditLogFilter struct {
	ActorUserID  string
	Action       string
	ResourceType string
	Limit        int
	Offset       int
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
