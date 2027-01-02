package identity

import (
	"errors"
	"time"
)

const (
	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"

	MaxImpersonationTTL = 30 * time.Minute
)

// Persona identifies the portal and isolation tier of a platform user.
type Persona string

const (
	PersonaRootAdmin Persona = "root_admin"
	PersonaReseller  Persona = "reseller"
	PersonaEndUser   Persona = "end_user"
	PersonaZoneUser  Persona = "zone_user"
)

// IsValid reports whether p is a recognized Persona value.
func (p Persona) IsValid() bool {
	switch p {
	case PersonaRootAdmin, PersonaReseller, PersonaEndUser, PersonaZoneUser:
		return true
	default:
		return false
	}
}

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
	ID              string    `json:"id"`
	Email           string    `json:"email"`
	Username        string    `json:"username,omitempty"`
	Persona         Persona   `json:"persona"`
	OwnerResellerID *string   `json:"owner_reseller_id,omitempty"`
	DisplayName     string    `json:"display_name"`
	PasswordHash    string    `json:"-"`
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// IsActive reports whether the user account is permitted to authenticate.
func (u User) IsActive() bool {
	return u.Status == "" || u.Status == UserStatusActive
}

// Clone returns a deep copy of User so callers cannot mutate shared pointer fields.
func (u User) Clone() User {
	out := u
	out.OwnerResellerID = cloneStringPtr(u.OwnerResellerID)
	return out
}

// Session is an immutable snapshot of a server-side authenticated browser session.
// Only the SHA-256 hash of the raw session token is stored at rest.
type Session struct {
	ID                     string     `json:"id"`
	UserID                 string     `json:"user_id"`
	TokenHash              string     `json:"-"`
	CSRFToken              string     `json:"-"`
	UserAgent              string     `json:"user_agent,omitempty"`
	IPAddress              string     `json:"ip_address,omitempty"`
	ImpersonatorUserID     *string    `json:"impersonator_user_id,omitempty"`
	ImpersonatedResellerID *string    `json:"impersonated_reseller_id,omitempty"`
	ImpersonatedAccountID  *string    `json:"impersonated_account_id,omitempty"`
	ExpiresAt              time.Time  `json:"expires_at"`
	RevokedAt              *time.Time `json:"revoked_at,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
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
	out.ImpersonatorUserID = cloneStringPtr(s.ImpersonatorUserID)
	out.ImpersonatedResellerID = cloneStringPtr(s.ImpersonatedResellerID)
	out.ImpersonatedAccountID = cloneStringPtr(s.ImpersonatedAccountID)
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
	ID                 string            `json:"id"`
	ActorUserID        string            `json:"actor_user_id,omitempty"`
	ActorEmail         string            `json:"actor_email,omitempty"`
	ImpersonatorUserID string            `json:"impersonator_user_id,omitempty"`
	ResellerID         string            `json:"reseller_id,omitempty"`
	AccountID          string            `json:"account_id,omitempty"`
	Action             string            `json:"action"`
	ResourceType       string            `json:"resource_type,omitempty"`
	ResourceID         string            `json:"resource_id,omitempty"`
	IPAddress          string            `json:"ip_address,omitempty"`
	UserAgent          string            `json:"user_agent,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	CreatedAt          time.Time         `json:"created_at"`
}

// Clone returns a deep copy of AuditLog so callers cannot mutate Metadata.
func (a AuditLog) Clone() AuditLog {
	out := a
	out.Metadata = cloneStringMap(a.Metadata)
	return out
}

// CreateUserInput carries parameters for registering a new user.
type CreateUserInput struct {
	Email           string
	Username        string
	Persona         Persona
	OwnerResellerID *string
	DisplayName     string
	Password        string
}

// CreateSessionInput carries parameters for issuing a new session.
type CreateSessionInput struct {
	UserID    string
	UserAgent string
	IPAddress string
	TTL       time.Duration
}

// CreateImpersonationSessionInput carries parameters for issuing a short-lived,
// audited, non-chainable WHM/Reseller SSO impersonation session (max 30m TTL).
type CreateImpersonationSessionInput struct {
	CallerSession          Session
	ImpersonatorUserID     string
	TargetUserID           string
	ImpersonatedResellerID *string
	ImpersonatedAccountID  *string
	UserAgent              string
	IPAddress              string
	TTL                    time.Duration
}

// CreatedSession returns the persisted Session alongside the raw token (returned once).
type CreatedSession struct {
	Session  Session
	RawToken string
}

// ValidatedSession pairs a valid Session with its active User and impersonation metadata.
type ValidatedSession struct {
	Session                Session
	User                   User
	ImpersonatorUserID     *string
	ImpersonatedResellerID *string
	ImpersonatedAccountID  *string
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
	ActorUserID        string
	ActorEmail         string
	ImpersonatorUserID string
	ResellerID         string
	AccountID          string
	Action             string
	ResourceType       string
	ResourceID         string
	IPAddress          string
	UserAgent          string
	Metadata           map[string]string
}

// AuditLogFilter constrains audit log queries.
type AuditLogFilter struct {
	ActorUserID        string
	ImpersonatorUserID string
	ResellerID         string
	AccountID          string
	Action             string
	ResourceType       string
	Limit              int
	Offset             int
}

func cloneStringPtr(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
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
