package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const maskedSecretValue = "********"

var (
	// ErrNotFound indicates a requested entity does not exist.
	ErrNotFound = errors.New("docker-apps: not found")
	// ErrAlreadyExists indicates a unique constraint violation (duplicate ID, key, or registry).
	ErrAlreadyExists = errors.New("docker-apps: already exists")
	// ErrValidation indicates a fail-closed input validation failure.
	ErrValidation = errors.New("docker-apps: validation error")
	// ErrBrokerUnavailable indicates the HostBrokerService is not connected.
	ErrBrokerUnavailable = errors.New("docker-apps: host broker unavailable")
	// ErrInvalidState indicates an operation cannot proceed in the current lifecycle state.
	ErrInvalidState = errors.New("docker-apps: invalid state")
)

// AppRecord represents a managed Docker/Compose application stored in addon_docker_apps.docker_apps.
type AppRecord struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Description     string            `json:"description,omitempty"`
	NodeID          string            `json:"node_id"`
	DeployMode      string            `json:"deploy_mode"` // image, dockerfile, compose
	Status          string            `json:"status"`      // created, deploying, running, stopped, failed, rolled_back
	Image           string            `json:"image,omitempty"`
	GitURL          string            `json:"git_url,omitempty"`
	GitRef          string            `json:"git_ref,omitempty"`
	DockerfilePath  string            `json:"dockerfile_path,omitempty"`
	ContextDir      string            `json:"context_dir,omitempty"`
	ComposeYAML     string            `json:"compose_yaml,omitempty"`
	RegistryID      string            `json:"registry_id,omitempty"`
	ContainerPort   int               `json:"container_port"`
	HostPort        int               `json:"host_port,omitempty"`
	Domain          string            `json:"domain,omitempty"`
	TLSEnabled      bool              `json:"tls_enabled"`
	ForceHTTPS      bool              `json:"force_https"`
	TLSCertPath     string            `json:"tls_cert_path,omitempty"`
	TLSKeyPath      string            `json:"tls_key_path,omitempty"`
	HealthPath      string            `json:"health_path,omitempty"`
	Command         []string          `json:"command,omitempty"`
	BuildArgs       map[string]string `json:"build_args,omitempty"`
	Limits          ResourceLimits    `json:"limits"`
	ClientMaxBodyMB int               `json:"client_max_body_mb"`
	TemplateID      string            `json:"template_id,omitempty"`
	ActiveReleaseID string            `json:"active_release_id,omitempty"`
	ContainerName   string            `json:"container_name,omitempty"`
	ComposeProject  string            `json:"compose_project,omitempty"`
	NetworkName     string            `json:"network_name,omitempty"`
	NginxConfigPath string            `json:"nginx_config_path,omitempty"`
	Engine          string            `json:"engine,omitempty"`
	LastError       string            `json:"last_error,omitempty"`
	CreatedBy       string            `json:"created_by,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

// AppRuntimePatch updates runtime fields on docker_apps after a deployment or lifecycle action.
type AppRuntimePatch struct {
	Status          *string
	Image           *string
	ComposeYAML     *string
	ActiveReleaseID *string
	HostPort        *int
	ContainerName   *string
	ComposeProject  *string
	NetworkName     *string
	NginxConfigPath *string
	Engine          *string
	LastError       *string
}

// DeploymentRecord represents an immutable deployment or rollback history row in docker_deployments.
type DeploymentRecord struct {
	ID                 string     `json:"id"`
	AppID              string     `json:"app_id"`
	ReleaseNumber      int        `json:"release_number"`
	DeployMode         string     `json:"deploy_mode"`
	Action             string     `json:"action"` // deploy, rollback
	Status             string     `json:"status"` // pending, running, succeeded, failed, rolled_back
	Image              string     `json:"image,omitempty"`
	GitURL             string     `json:"git_url,omitempty"`
	GitRef             string     `json:"git_ref,omitempty"`
	DockerfilePath     string     `json:"dockerfile_path,omitempty"`
	ContextDir         string     `json:"context_dir,omitempty"`
	ComposeYAML        string     `json:"compose_yaml,omitempty"`
	ContainerName      string     `json:"container_name,omitempty"`
	ContainerID        string     `json:"container_id,omitempty"`
	ComposeProject     string     `json:"compose_project,omitempty"`
	HostPort           int        `json:"host_port,omitempty"`
	ContainerPort      int        `json:"container_port"`
	Domain             string     `json:"domain,omitempty"`
	NginxConfigPath    string     `json:"nginx_config_path,omitempty"`
	Engine             string     `json:"engine,omitempty"`
	SourceDeploymentID string     `json:"source_deployment_id,omitempty"`
	Message            string     `json:"message,omitempty"`
	ErrorDetail        string     `json:"error_detail,omitempty"`
	TriggeredBy        string     `json:"triggered_by,omitempty"`
	StartedAt          time.Time  `json:"started_at"`
	FinishedAt         *time.Time `json:"finished_at,omitempty"`
}

// EnvVarRecord is the stored DB row in docker_env_vars (ciphertext-only for secrets).
type EnvVarRecord struct {
	ID              string
	AppID           string
	Key             string
	ValuePlain      string
	ValueCiphertext []byte
	IsSecret        bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// EnvVarView is the API-safe environment variable representation (secrets masked as ********).
type EnvVarView struct {
	ID        string    `json:"id"`
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	IsSecret  bool      `json:"is_secret"`
	HasValue  bool      `json:"has_value"`
	UpdatedAt time.Time `json:"updated_at"`
}

// EnvVarInput is one item accepted by PUT /apps/{id}/env and POST /apps.
type EnvVarInput struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	IsSecret bool   `json:"is_secret"`
}

// RegistryRecord is the stored DB row in docker_registries (encrypted password only).
type RegistryRecord struct {
	ID                 string
	Name               string
	Server             string
	Username           string
	PasswordCiphertext []byte
	CreatedBy          string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// RegistryView is the API-safe private registry representation (password always masked).
type RegistryView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Server    string    `json:"server"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	HasSecret bool      `json:"has_secret"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// VolumeRecord represents a persisted volume attachment in docker_volumes.
type VolumeRecord struct {
	ID        string    `json:"id"`
	AppID     string    `json:"app_id"`
	Source    string    `json:"source"`
	Target    string    `json:"target"`
	ReadOnly  bool      `json:"read_only"`
	Driver    string    `json:"driver"`
	CreatedAt time.Time `json:"created_at"`
}

// SecretSealer encrypts and decrypts secret material under a purpose-bound AES-256-GCM key.
type SecretSealer interface {
	Seal(ctx context.Context, purpose string, plaintext []byte) ([]byte, error)
	Open(ctx context.Context, purpose string, ciphertext []byte) ([]byte, error)
}

type brokerSecretSealer struct {
	broker *addonrpc.HostBrokerClient
}

func (s *brokerSecretSealer) Seal(ctx context.Context, purpose string, plaintext []byte) ([]byte, error) {
	return s.broker.EncryptSecret(ctx, purpose, plaintext)
}

func (s *brokerSecretSealer) Open(ctx context.Context, purpose string, ciphertext []byte) ([]byte, error) {
	return s.broker.DecryptSecret(ctx, purpose, ciphertext)
}

// ephemeralAESGCMSealer provides process-ephemeral AES-256-GCM encryption ONLY when
// HostBrokerClient is absent in pure unit tests.
type ephemeralAESGCMSealer struct {
	gcm cipher.AEAD
}

func newEphemeralAESGCMSealer() (*ephemeralAESGCMSealer, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("docker-apps: generate ephemeral key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("docker-apps: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("docker-apps: init gcm: %w", err)
	}
	return &ephemeralAESGCMSealer{gcm: gcm}, nil
}

func (s *ephemeralAESGCMSealer) Seal(_ context.Context, purpose string, plaintext []byte) ([]byte, error) {
	purpose = strings.TrimSpace(purpose)
	if purpose == "" {
		return nil, validationErr("secret purpose must not be empty")
	}
	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := []byte("addon:docker-apps:" + purpose)
	ct := s.gcm.Seal(nonce, nonce, plaintext, aad)
	return ct, nil
}

func (s *ephemeralAESGCMSealer) Open(_ context.Context, purpose string, ciphertext []byte) ([]byte, error) {
	purpose = strings.TrimSpace(purpose)
	if purpose == "" {
		return nil, validationErr("secret purpose must not be empty")
	}
	ns := s.gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("docker-apps: malformed ciphertext")
	}
	aad := []byte("addon:docker-apps:" + purpose)
	pt, err := s.gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], aad)
	if err != nil {
		return nil, fmt.Errorf("docker-apps: decrypt failed: %w", err)
	}
	return pt, nil
}

// AppStore abstracts PostgreSQL (`addon_docker_apps`) and in-memory persistence.
type AppStore interface {
	StorageMode() string
	CreateApp(ctx context.Context, app AppRecord, envVars []EnvVarRecord, volumes []VolumeRecord) (AppRecord, error)
	GetApp(ctx context.Context, id string) (AppRecord, bool, error)
	ListApps(ctx context.Context) ([]AppRecord, error)
	UpdateApp(ctx context.Context, app AppRecord) (AppRecord, error)
	UpdateAppRuntime(ctx context.Context, id string, patch AppRuntimePatch) (AppRecord, error)
	DeleteApp(ctx context.Context, id string) (bool, error)

	CreateDeployment(ctx context.Context, dep DeploymentRecord) (DeploymentRecord, error)
	FinishDeployment(ctx context.Context, dep DeploymentRecord) (DeploymentRecord, error)
	GetDeployment(ctx context.Context, appID, depID string) (DeploymentRecord, bool, error)
	ListDeployments(ctx context.Context, appID string, limit int) ([]DeploymentRecord, error)
	NextReleaseNumber(ctx context.Context, appID string) (int, error)

	ListEnvVars(ctx context.Context, appID string) ([]EnvVarRecord, error)
	ReplaceEnvVars(ctx context.Context, appID string, vars []EnvVarRecord) ([]EnvVarRecord, error)

	ListVolumes(ctx context.Context, appID string) ([]VolumeRecord, error)
	ReplaceVolumes(ctx context.Context, appID string, vols []VolumeRecord) ([]VolumeRecord, error)

	ListRegistries(ctx context.Context) ([]RegistryRecord, error)
	GetRegistry(ctx context.Context, id string) (RegistryRecord, bool, error)
	CreateRegistry(ctx context.Context, rec RegistryRecord) (RegistryRecord, error)
	DeleteRegistry(ctx context.Context, id string) (bool, error)

	Close()
}

func newRandomID(prefix string) string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return prefix + "_" + hex.EncodeToString(buf[:])
}

func cloneAppRecord(a AppRecord) AppRecord {
	cp := a
	if len(a.Command) > 0 {
		cp.Command = append([]string(nil), a.Command...)
	}
	if len(a.BuildArgs) > 0 {
		cp.BuildArgs = make(map[string]string, len(a.BuildArgs))
		for k, v := range a.BuildArgs {
			cp.BuildArgs[k] = v
		}
	}
	return cp
}

func cloneDeploymentRecord(d DeploymentRecord) DeploymentRecord {
	cp := d
	if d.FinishedAt != nil {
		t := *d.FinishedAt
		cp.FinishedAt = &t
	}
	return cp
}

func cloneEnvVarRecord(e EnvVarRecord) EnvVarRecord {
	cp := e
	if len(e.ValueCiphertext) > 0 {
		cp.ValueCiphertext = append([]byte(nil), e.ValueCiphertext...)
	}
	return cp
}

func cloneRegistryRecord(r RegistryRecord) RegistryRecord {
	cp := r
	if len(r.PasswordCiphertext) > 0 {
		cp.PasswordCiphertext = append([]byte(nil), r.PasswordCiphertext...)
	}
	return cp
}

func toEnvVarView(r EnvVarRecord) EnvVarView {
	if r.IsSecret {
		return EnvVarView{
			ID:        r.ID,
			Key:       r.Key,
			Value:     maskedSecretValue,
			IsSecret:  true,
			HasValue:  len(r.ValueCiphertext) > 0,
			UpdatedAt: r.UpdatedAt,
		}
	}
	return EnvVarView{
		ID:        r.ID,
		Key:       r.Key,
		Value:     r.ValuePlain,
		IsSecret:  false,
		HasValue:  r.ValuePlain != "",
		UpdatedAt: r.UpdatedAt,
	}
}

func toRegistryView(r RegistryRecord) RegistryView {
	return RegistryView{
		ID:        r.ID,
		Name:      r.Name,
		Server:    r.Server,
		Username:  r.Username,
		Password:  maskedSecretValue,
		HasSecret: len(r.PasswordCiphertext) > 0,
		CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}
}

// --- Thread-Safe In-Memory Store Fallback (Unit & Conformance Tests) ---

type memStore struct {
	mu          sync.RWMutex
	apps        map[string]AppRecord
	deployments map[string][]DeploymentRecord // appID -> slice
	envVars     map[string][]EnvVarRecord     // appID -> slice
	volumes     map[string][]VolumeRecord     // appID -> slice
	registries  map[string]RegistryRecord
}

func newMemStore() *memStore {
	return &memStore{
		apps:        make(map[string]AppRecord),
		deployments: make(map[string][]DeploymentRecord),
		envVars:     make(map[string][]EnvVarRecord),
		volumes:     make(map[string][]VolumeRecord),
		registries:  make(map[string]RegistryRecord),
	}
}

func (m *memStore) StorageMode() string { return "memory" }
func (m *memStore) Close()              {}

func (m *memStore) CreateApp(_ context.Context, app AppRecord, envVars []EnvVarRecord, volumes []VolumeRecord) (AppRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.apps[app.ID]; exists {
		return AppRecord{}, fmt.Errorf("%w: app %q already exists", ErrAlreadyExists, app.ID)
	}
	if app.RegistryID != "" {
		if _, ok := m.registries[app.RegistryID]; !ok {
			return AppRecord{}, validationErr("registry_id %q does not exist", app.RegistryID)
		}
	}

	now := time.Now().UTC()
	if app.CreatedAt.IsZero() {
		app.CreatedAt = now
	}
	if app.UpdatedAt.IsZero() {
		app.UpdatedAt = now
	}
	stored := cloneAppRecord(app)
	m.apps[stored.ID] = stored

	if len(envVars) > 0 {
		envs := make([]EnvVarRecord, len(envVars))
		for i, e := range envVars {
			cp := cloneEnvVarRecord(e)
			cp.AppID = stored.ID
			if cp.ID == "" {
				cp.ID = newRandomID("env")
			}
			if cp.CreatedAt.IsZero() {
				cp.CreatedAt = now
			}
			cp.UpdatedAt = now
			envs[i] = cp
		}
		sort.Slice(envs, func(i, j int) bool { return envs[i].Key < envs[j].Key })
		m.envVars[stored.ID] = envs
	}

	if len(volumes) > 0 {
		vols := make([]VolumeRecord, len(volumes))
		for i, v := range volumes {
			cp := v
			cp.AppID = stored.ID
			if cp.ID == "" {
				cp.ID = newRandomID("vol")
			}
			if cp.Driver == "" {
				cp.Driver = "local"
			}
			if cp.CreatedAt.IsZero() {
				cp.CreatedAt = now
			}
			vols[i] = cp
		}
		sort.Slice(vols, func(i, j int) bool { return vols[i].Target < vols[j].Target })
		m.volumes[stored.ID] = vols
	}

	return cloneAppRecord(stored), nil
}

func (m *memStore) GetApp(_ context.Context, id string) (AppRecord, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.apps[id]
	if !ok {
		return AppRecord{}, false, nil
	}
	return cloneAppRecord(rec), true, nil
}

func (m *memStore) ListApps(_ context.Context) ([]AppRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AppRecord, 0, len(m.apps))
	for _, a := range m.apps {
		out = append(out, cloneAppRecord(a))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *memStore) UpdateApp(_ context.Context, app AppRecord) (AppRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.apps[app.ID]
	if !ok {
		return AppRecord{}, fmt.Errorf("%w: app %q", ErrNotFound, app.ID)
	}
	if app.RegistryID != "" {
		if _, rok := m.registries[app.RegistryID]; !rok {
			return AppRecord{}, validationErr("registry_id %q does not exist", app.RegistryID)
		}
	}
	updated := cloneAppRecord(app)
	updated.CreatedAt = existing.CreatedAt
	updated.CreatedBy = existing.CreatedBy
	updated.UpdatedAt = time.Now().UTC()
	m.apps[updated.ID] = updated
	return cloneAppRecord(updated), nil
}

func (m *memStore) UpdateAppRuntime(_ context.Context, id string, patch AppRuntimePatch) (AppRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.apps[id]
	if !ok {
		return AppRecord{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}
	if patch.Status != nil {
		rec.Status = *patch.Status
	}
	if patch.Image != nil {
		rec.Image = *patch.Image
	}
	if patch.ComposeYAML != nil {
		rec.ComposeYAML = *patch.ComposeYAML
	}
	if patch.ActiveReleaseID != nil {
		rec.ActiveReleaseID = *patch.ActiveReleaseID
	}
	if patch.HostPort != nil {
		rec.HostPort = *patch.HostPort
	}
	if patch.ContainerName != nil {
		rec.ContainerName = *patch.ContainerName
	}
	if patch.ComposeProject != nil {
		rec.ComposeProject = *patch.ComposeProject
	}
	if patch.NetworkName != nil {
		rec.NetworkName = *patch.NetworkName
	}
	if patch.NginxConfigPath != nil {
		rec.NginxConfigPath = *patch.NginxConfigPath
	}
	if patch.Engine != nil {
		rec.Engine = *patch.Engine
	}
	if patch.LastError != nil {
		rec.LastError = *patch.LastError
	}
	rec.UpdatedAt = time.Now().UTC()
	m.apps[id] = rec
	return cloneAppRecord(rec), nil
}

func (m *memStore) DeleteApp(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.apps[id]; !ok {
		return false, nil
	}
	delete(m.apps, id)
	delete(m.deployments, id)
	delete(m.envVars, id)
	delete(m.volumes, id)
	return true, nil
}

func (m *memStore) NextReleaseNumber(_ context.Context, appID string) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.apps[appID]; !ok {
		return 0, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	maxRel := 0
	for _, d := range m.deployments[appID] {
		if d.ReleaseNumber > maxRel {
			maxRel = d.ReleaseNumber
		}
	}
	return maxRel + 1, nil
}

func (m *memStore) CreateDeployment(_ context.Context, dep DeploymentRecord) (DeploymentRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.apps[dep.AppID]; !ok {
		return DeploymentRecord{}, fmt.Errorf("%w: app %q", ErrNotFound, dep.AppID)
	}
	if dep.StartedAt.IsZero() {
		dep.StartedAt = time.Now().UTC()
	}
	cp := cloneDeploymentRecord(dep)
	m.deployments[dep.AppID] = append(m.deployments[dep.AppID], cp)
	return cloneDeploymentRecord(cp), nil
}

func (m *memStore) FinishDeployment(_ context.Context, dep DeploymentRecord) (DeploymentRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.deployments[dep.AppID]
	for i := range list {
		if list[i].ID == dep.ID {
			cp := cloneDeploymentRecord(dep)
			if cp.StartedAt.IsZero() {
				cp.StartedAt = list[i].StartedAt
			}
			list[i] = cp
			m.deployments[dep.AppID] = list
			return cloneDeploymentRecord(cp), nil
		}
	}
	return DeploymentRecord{}, fmt.Errorf("%w: deployment %q", ErrNotFound, dep.ID)
}

func (m *memStore) GetDeployment(_ context.Context, appID, depID string) (DeploymentRecord, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, d := range m.deployments[appID] {
		if d.ID == depID {
			return cloneDeploymentRecord(d), true, nil
		}
	}
	return DeploymentRecord{}, false, nil
}

func (m *memStore) ListDeployments(_ context.Context, appID string, limit int) ([]DeploymentRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.apps[appID]; !ok {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	src := m.deployments[appID]
	out := make([]DeploymentRecord, len(src))
	for i, d := range src {
		out[i] = cloneDeploymentRecord(d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ReleaseNumber != out[j].ReleaseNumber {
			return out[i].ReleaseNumber > out[j].ReleaseNumber
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memStore) ListEnvVars(_ context.Context, appID string) ([]EnvVarRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.apps[appID]; !ok {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	src := m.envVars[appID]
	out := make([]EnvVarRecord, len(src))
	for i, e := range src {
		out[i] = cloneEnvVarRecord(e)
	}
	return out, nil
}

func (m *memStore) ReplaceEnvVars(_ context.Context, appID string, vars []EnvVarRecord) ([]EnvVarRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.apps[appID]; !ok {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	now := time.Now().UTC()
	out := make([]EnvVarRecord, len(vars))
	for i, v := range vars {
		cp := cloneEnvVarRecord(v)
		cp.AppID = appID
		if cp.ID == "" {
			cp.ID = newRandomID("env")
		}
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = now
		}
		cp.UpdatedAt = now
		out[i] = cp
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	m.envVars[appID] = out

	res := make([]EnvVarRecord, len(out))
	for i, e := range out {
		res[i] = cloneEnvVarRecord(e)
	}
	return res, nil
}

func (m *memStore) ListVolumes(_ context.Context, appID string) ([]VolumeRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.apps[appID]; !ok {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	src := m.volumes[appID]
	out := make([]VolumeRecord, len(src))
	copy(out, src)
	return out, nil
}

func (m *memStore) ReplaceVolumes(_ context.Context, appID string, vols []VolumeRecord) ([]VolumeRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.apps[appID]; !ok {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	now := time.Now().UTC()
	out := make([]VolumeRecord, len(vols))
	for i, v := range vols {
		cp := v
		cp.AppID = appID
		if cp.ID == "" {
			cp.ID = newRandomID("vol")
		}
		if cp.Driver == "" {
			cp.Driver = "local"
		}
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = now
		}
		out[i] = cp
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	m.volumes[appID] = out
	res := make([]VolumeRecord, len(out))
	copy(res, out)
	return res, nil
}

func (m *memStore) ListRegistries(_ context.Context) ([]RegistryRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]RegistryRecord, 0, len(m.registries))
	for _, r := range m.registries {
		out = append(out, cloneRegistryRecord(r))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].Username < out[j].Username
	})
	return out, nil
}

func (m *memStore) GetRegistry(_ context.Context, id string) (RegistryRecord, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.registries[id]
	if !ok {
		return RegistryRecord{}, false, nil
	}
	return cloneRegistryRecord(rec), true, nil
}

func (m *memStore) CreateRegistry(_ context.Context, rec RegistryRecord) (RegistryRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.registries {
		if existing.Server == rec.Server && existing.Username == rec.Username {
			return RegistryRecord{}, fmt.Errorf("%w: registry %s (%s) already exists", ErrAlreadyExists, rec.Server, rec.Username)
		}
	}
	now := time.Now().UTC()
	cp := cloneRegistryRecord(rec)
	if cp.ID == "" {
		cp.ID = newRandomID("reg")
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	cp.UpdatedAt = now
	m.registries[cp.ID] = cp
	return cloneRegistryRecord(cp), nil
}

func (m *memStore) DeleteRegistry(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.registries[id]; !ok {
		return false, nil
	}
	delete(m.registries, id)
	for appID, app := range m.apps {
		if app.RegistryID == id {
			app.RegistryID = ""
			m.apps[appID] = app
		}
	}
	return true, nil
}

// --- PostgreSQL Isolated Schema Store (`addon_docker_apps`, strictly parameterized SQL) ---

type pgStore struct {
	pool *pgxpool.Pool
}

func newPGStore(ctx context.Context, dsn string) (*pgStore, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("docker-apps: parse db dsn: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 1
	cfg.MaxConnLifetime = 30 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("docker-apps: open db pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("docker-apps: ping db: %w", err)
	}
	return &pgStore{pool: pool}, nil
}

func (p *pgStore) StorageMode() string { return "postgres" }

func (p *pgStore) Close() {
	if p != nil && p.pool != nil {
		p.pool.Close()
	}
}

func mapPGError(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return fmt.Errorf("%w: %s", ErrAlreadyExists, pgErr.Message)
		case "23503":
			return fmt.Errorf("%w: referenced record does not exist", ErrValidation)
		case "23514":
			return fmt.Errorf("%w: %s", ErrValidation, pgErr.Message)
		}
	}
	return err
}

func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func scanAppRow(row pgx.Row) (AppRecord, error) {
	var (
		a             AppRecord
		registryID    *string
		commandJSON   string
		buildArgsJSON string
	)
	err := row.Scan(
		&a.ID, &a.Name, &a.Description, &a.NodeID, &a.DeployMode, &a.Status,
		&a.Image, &a.GitURL, &a.GitRef, &a.DockerfilePath, &a.ContextDir, &a.ComposeYAML,
		&registryID, &a.ContainerPort, &a.HostPort, &a.Domain, &a.TLSEnabled, &a.ForceHTTPS,
		&a.TLSCertPath, &a.TLSKeyPath,
		&a.HealthPath, &commandJSON, &buildArgsJSON,
		&a.Limits.CPUs, &a.Limits.MemoryMB, &a.Limits.PIDsLimit, &a.ClientMaxBodyMB,
		&a.TemplateID, &a.ActiveReleaseID, &a.ContainerName, &a.ComposeProject,
		&a.NetworkName, &a.NginxConfigPath, &a.Engine, &a.LastError,
		&a.CreatedBy, &a.CreatedAt, &a.UpdatedAt,
	)
	if err != nil {
		return AppRecord{}, err
	}
	a.RegistryID = derefString(registryID)
	if commandJSON != "" && commandJSON != "[]" {
		_ = json.Unmarshal([]byte(commandJSON), &a.Command)
	}
	if buildArgsJSON != "" && buildArgsJSON != "{}" {
		_ = json.Unmarshal([]byte(buildArgsJSON), &a.BuildArgs)
	}
	return a, nil
}

const selectAppColumns = `
	id, name, description, node_id, deploy_mode, status,
	image, git_url, git_ref, dockerfile_path, context_dir, compose_yaml,
	registry_id, container_port, host_port, domain, tls_enabled, force_https,
	tls_cert_path, tls_key_path,
	health_path, command_json, build_args_json,
	cpus, memory_mb, pids_limit, client_max_body_mb,
	template_id, active_release_id, container_name, compose_project,
	network_name, nginx_config_path, engine, last_error,
	created_by, created_at, updated_at
`

func marshalCommandJSON(cmd []string) string {
	if len(cmd) == 0 {
		return "[]"
	}
	b, err := json.Marshal(cmd)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func marshalBuildArgsJSON(args map[string]string) string {
	if len(args) == 0 {
		return "{}"
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func (p *pgStore) CreateApp(ctx context.Context, app AppRecord, envVars []EnvVarRecord, volumes []VolumeRecord) (AppRecord, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AppRecord{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	if app.CreatedAt.IsZero() {
		app.CreatedAt = now
	}
	app.UpdatedAt = now

	row := tx.QueryRow(ctx, `
		INSERT INTO docker_apps (
			id, name, description, node_id, deploy_mode, status,
			image, git_url, git_ref, dockerfile_path, context_dir, compose_yaml,
			registry_id, container_port, host_port, domain, tls_enabled, force_https,
			tls_cert_path, tls_key_path,
			health_path, command_json, build_args_json,
			cpus, memory_mb, pids_limit, client_max_body_mb,
			template_id, active_release_id, container_name, compose_project,
			network_name, nginx_config_path, engine, last_error,
			created_by, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11, $12,
			$13, $14, $15, $16, $17, $18,
			$19, $20,
			$21, $22, $23,
			$24, $25, $26, $27,
			$28, $29, $30, $31,
			$32, $33, $34, $35,
			$36, $37, $38
		)
		RETURNING `+selectAppColumns,
		app.ID, app.Name, app.Description, app.NodeID, app.DeployMode, app.Status,
		app.Image, app.GitURL, app.GitRef, app.DockerfilePath, app.ContextDir, app.ComposeYAML,
		nullableString(app.RegistryID), app.ContainerPort, app.HostPort, app.Domain, app.TLSEnabled, app.ForceHTTPS,
		app.TLSCertPath, app.TLSKeyPath,
		app.HealthPath, marshalCommandJSON(app.Command), marshalBuildArgsJSON(app.BuildArgs),
		app.Limits.CPUs, app.Limits.MemoryMB, app.Limits.PIDsLimit, app.ClientMaxBodyMB,
		app.TemplateID, app.ActiveReleaseID, app.ContainerName, app.ComposeProject,
		app.NetworkName, app.NginxConfigPath, app.Engine, app.LastError,
		app.CreatedBy, app.CreatedAt, app.UpdatedAt,
	)
	created, err := scanAppRow(row)
	if err != nil {
		return AppRecord{}, mapPGError(err)
	}

	for _, e := range envVars {
		id := e.ID
		if id == "" {
			id = newRandomID("env")
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO docker_env_vars (id, app_id, env_key, value_plain, value_ciphertext, is_secret, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, id, created.ID, e.Key, e.ValuePlain, e.ValueCiphertext, e.IsSecret, now, now); err != nil {
			return AppRecord{}, mapPGError(err)
		}
	}

	for _, v := range volumes {
		id := v.ID
		if id == "" {
			id = newRandomID("vol")
		}
		driver := v.Driver
		if driver == "" {
			driver = "local"
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO docker_volumes (id, app_id, source, target, read_only, driver, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, id, created.ID, v.Source, v.Target, v.ReadOnly, driver, now); err != nil {
			return AppRecord{}, mapPGError(err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return AppRecord{}, err
	}
	return created, nil
}

func (p *pgStore) GetApp(ctx context.Context, id string) (AppRecord, bool, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+selectAppColumns+` FROM docker_apps WHERE id = $1`, id)
	a, err := scanAppRow(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return AppRecord{}, false, nil
	}
	if err != nil {
		return AppRecord{}, false, err
	}
	return a, true, nil
}

func (p *pgStore) ListApps(ctx context.Context) ([]AppRecord, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+selectAppColumns+` FROM docker_apps ORDER BY created_at DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AppRecord
	for rows.Next() {
		a, scanErr := scanAppRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *pgStore) UpdateApp(ctx context.Context, app AppRecord) (AppRecord, error) {
	now := time.Now().UTC()
	row := p.pool.QueryRow(ctx, `
		UPDATE docker_apps SET
			name = $2,
			description = $3,
			node_id = $4,
			deploy_mode = $5,
			image = $6,
			git_url = $7,
			git_ref = $8,
			dockerfile_path = $9,
			context_dir = $10,
			compose_yaml = $11,
			registry_id = $12,
			container_port = $13,
			host_port = $14,
			domain = $15,
			tls_enabled = $16,
			force_https = $17,
			tls_cert_path = $18,
			tls_key_path = $19,
			health_path = $20,
			command_json = $21,
			build_args_json = $22,
			cpus = $23,
			memory_mb = $24,
			pids_limit = $25,
			client_max_body_mb = $26,
			updated_at = $27
		WHERE id = $1
		RETURNING `+selectAppColumns,
		app.ID, app.Name, app.Description, app.NodeID, app.DeployMode,
		app.Image, app.GitURL, app.GitRef, app.DockerfilePath, app.ContextDir, app.ComposeYAML,
		nullableString(app.RegistryID), app.ContainerPort, app.HostPort, app.Domain, app.TLSEnabled, app.ForceHTTPS,
		app.TLSCertPath, app.TLSKeyPath,
		app.HealthPath, marshalCommandJSON(app.Command), marshalBuildArgsJSON(app.BuildArgs),
		app.Limits.CPUs, app.Limits.MemoryMB, app.Limits.PIDsLimit, app.ClientMaxBodyMB, now,
	)
	updated, err := scanAppRow(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return AppRecord{}, fmt.Errorf("%w: app %q", ErrNotFound, app.ID)
	}
	if err != nil {
		return AppRecord{}, mapPGError(err)
	}
	return updated, nil
}

func (p *pgStore) UpdateAppRuntime(ctx context.Context, id string, patch AppRuntimePatch) (AppRecord, error) {
	now := time.Now().UTC()
	row := p.pool.QueryRow(ctx, `
		UPDATE docker_apps SET
			status            = COALESCE($2, status),
			image             = COALESCE($3, image),
			compose_yaml      = COALESCE($4, compose_yaml),
			active_release_id = COALESCE($5, active_release_id),
			host_port         = COALESCE($6, host_port),
			container_name    = COALESCE($7, container_name),
			compose_project   = COALESCE($8, compose_project),
			network_name      = COALESCE($9, network_name),
			nginx_config_path = COALESCE($10, nginx_config_path),
			engine            = COALESCE($11, engine),
			last_error        = COALESCE($12, last_error),
			updated_at        = $13
		WHERE id = $1
		RETURNING `+selectAppColumns,
		id, patch.Status, patch.Image, patch.ComposeYAML, patch.ActiveReleaseID,
		patch.HostPort, patch.ContainerName, patch.ComposeProject, patch.NetworkName,
		patch.NginxConfigPath, patch.Engine, patch.LastError, now,
	)
	updated, err := scanAppRow(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return AppRecord{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}
	if err != nil {
		return AppRecord{}, mapPGError(err)
	}
	return updated, nil
}

func (p *pgStore) DeleteApp(ctx context.Context, id string) (bool, error) {
	tag, err := p.pool.Exec(ctx, `DELETE FROM docker_apps WHERE id = $1`, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (p *pgStore) NextReleaseNumber(ctx context.Context, appID string) (int, error) {
	var exists bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM docker_apps WHERE id = $1)`, appID).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	var next int
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(MAX(release_number), 0) + 1 FROM docker_deployments WHERE app_id = $1`, appID).Scan(&next); err != nil {
		return 0, err
	}
	return next, nil
}

const selectDeploymentColumns = `
	id, app_id, release_number, deploy_mode, action, status,
	image, git_url, git_ref, dockerfile_path, context_dir, compose_yaml,
	container_name, container_id, compose_project, host_port, container_port,
	domain, nginx_config_path, engine, source_deployment_id,
	message, error_detail, triggered_by, started_at, finished_at
`

func scanDeploymentRow(row pgx.Row) (DeploymentRecord, error) {
	var d DeploymentRecord
	err := row.Scan(
		&d.ID, &d.AppID, &d.ReleaseNumber, &d.DeployMode, &d.Action, &d.Status,
		&d.Image, &d.GitURL, &d.GitRef, &d.DockerfilePath, &d.ContextDir, &d.ComposeYAML,
		&d.ContainerName, &d.ContainerID, &d.ComposeProject, &d.HostPort, &d.ContainerPort,
		&d.Domain, &d.NginxConfigPath, &d.Engine, &d.SourceDeploymentID,
		&d.Message, &d.ErrorDetail, &d.TriggeredBy, &d.StartedAt, &d.FinishedAt,
	)
	return d, err
}

func (p *pgStore) CreateDeployment(ctx context.Context, dep DeploymentRecord) (DeploymentRecord, error) {
	if dep.StartedAt.IsZero() {
		dep.StartedAt = time.Now().UTC()
	}
	row := p.pool.QueryRow(ctx, `
		INSERT INTO docker_deployments (
			id, app_id, release_number, deploy_mode, action, status,
			image, git_url, git_ref, dockerfile_path, context_dir, compose_yaml,
			container_name, container_id, compose_project, host_port, container_port,
			domain, nginx_config_path, engine, source_deployment_id,
			message, error_detail, triggered_by, started_at, finished_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11, $12,
			$13, $14, $15, $16, $17,
			$18, $19, $20, $21,
			$22, $23, $24, $25, $26
		)
		RETURNING `+selectDeploymentColumns,
		dep.ID, dep.AppID, dep.ReleaseNumber, dep.DeployMode, dep.Action, dep.Status,
		dep.Image, dep.GitURL, dep.GitRef, dep.DockerfilePath, dep.ContextDir, dep.ComposeYAML,
		dep.ContainerName, dep.ContainerID, dep.ComposeProject, dep.HostPort, dep.ContainerPort,
		dep.Domain, dep.NginxConfigPath, dep.Engine, dep.SourceDeploymentID,
		dep.Message, dep.ErrorDetail, dep.TriggeredBy, dep.StartedAt, dep.FinishedAt,
	)
	created, err := scanDeploymentRow(row)
	if err != nil {
		return DeploymentRecord{}, mapPGError(err)
	}
	return created, nil
}

func (p *pgStore) FinishDeployment(ctx context.Context, dep DeploymentRecord) (DeploymentRecord, error) {
	row := p.pool.QueryRow(ctx, `
		UPDATE docker_deployments SET
			status = $3,
			image = $4,
			container_name = $5,
			container_id = $6,
			compose_project = $7,
			host_port = $8,
			nginx_config_path = $9,
			engine = $10,
			message = $11,
			error_detail = $12,
			finished_at = $13
		WHERE app_id = $1 AND id = $2
		RETURNING `+selectDeploymentColumns,
		dep.AppID, dep.ID, dep.Status, dep.Image, dep.ContainerName, dep.ContainerID,
		dep.ComposeProject, dep.HostPort, dep.NginxConfigPath, dep.Engine,
		dep.Message, dep.ErrorDetail, dep.FinishedAt,
	)
	updated, err := scanDeploymentRow(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeploymentRecord{}, fmt.Errorf("%w: deployment %q", ErrNotFound, dep.ID)
	}
	if err != nil {
		return DeploymentRecord{}, mapPGError(err)
	}
	return updated, nil
}

func (p *pgStore) GetDeployment(ctx context.Context, appID, depID string) (DeploymentRecord, bool, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+selectDeploymentColumns+` FROM docker_deployments WHERE app_id = $1 AND id = $2`, appID, depID)
	d, err := scanDeploymentRow(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeploymentRecord{}, false, nil
	}
	if err != nil {
		return DeploymentRecord{}, false, err
	}
	return d, true, nil
}

func (p *pgStore) ListDeployments(ctx context.Context, appID string, limit int) ([]DeploymentRecord, error) {
	var exists bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM docker_apps WHERE id = $1)`, appID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := p.pool.Query(ctx, `
		SELECT `+selectDeploymentColumns+`
		FROM docker_deployments
		WHERE app_id = $1
		ORDER BY release_number DESC, started_at DESC
		LIMIT $2
	`, appID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DeploymentRecord
	for rows.Next() {
		d, scanErr := scanDeploymentRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *pgStore) ListEnvVars(ctx context.Context, appID string) ([]EnvVarRecord, error) {
	var exists bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM docker_apps WHERE id = $1)`, appID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	rows, err := p.pool.Query(ctx, `
		SELECT id, app_id, env_key, value_plain, value_ciphertext, is_secret, created_at, updated_at
		FROM docker_env_vars
		WHERE app_id = $1
		ORDER BY env_key ASC
	`, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EnvVarRecord
	for rows.Next() {
		var e EnvVarRecord
		if scanErr := rows.Scan(&e.ID, &e.AppID, &e.Key, &e.ValuePlain, &e.ValueCiphertext, &e.IsSecret, &e.CreatedAt, &e.UpdatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *pgStore) ReplaceEnvVars(ctx context.Context, appID string, vars []EnvVarRecord) ([]EnvVarRecord, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM docker_apps WHERE id = $1)`, appID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}

	if _, err := tx.Exec(ctx, `DELETE FROM docker_env_vars WHERE app_id = $1`, appID); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	out := make([]EnvVarRecord, 0, len(vars))
	for _, v := range vars {
		id := v.ID
		if id == "" {
			id = newRandomID("env")
		}
		var inserted EnvVarRecord
		if err := tx.QueryRow(ctx, `
			INSERT INTO docker_env_vars (id, app_id, env_key, value_plain, value_ciphertext, is_secret, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id, app_id, env_key, value_plain, value_ciphertext, is_secret, created_at, updated_at
		`, id, appID, v.Key, v.ValuePlain, v.ValueCiphertext, v.IsSecret, now, now).Scan(
			&inserted.ID, &inserted.AppID, &inserted.Key, &inserted.ValuePlain,
			&inserted.ValueCiphertext, &inserted.IsSecret, &inserted.CreatedAt, &inserted.UpdatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		out = append(out, inserted)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (p *pgStore) ListVolumes(ctx context.Context, appID string) ([]VolumeRecord, error) {
	var exists bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM docker_apps WHERE id = $1)`, appID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}
	rows, err := p.pool.Query(ctx, `
		SELECT id, app_id, source, target, read_only, driver, created_at
		FROM docker_volumes
		WHERE app_id = $1
		ORDER BY target ASC
	`, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []VolumeRecord
	for rows.Next() {
		var v VolumeRecord
		if scanErr := rows.Scan(&v.ID, &v.AppID, &v.Source, &v.Target, &v.ReadOnly, &v.Driver, &v.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (p *pgStore) ReplaceVolumes(ctx context.Context, appID string, vols []VolumeRecord) ([]VolumeRecord, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM docker_apps WHERE id = $1)`, appID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: app %q", ErrNotFound, appID)
	}

	if _, err := tx.Exec(ctx, `DELETE FROM docker_volumes WHERE app_id = $1`, appID); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	out := make([]VolumeRecord, 0, len(vols))
	for _, v := range vols {
		id := v.ID
		if id == "" {
			id = newRandomID("vol")
		}
		driver := v.Driver
		if driver == "" {
			driver = "local"
		}
		var inserted VolumeRecord
		if err := tx.QueryRow(ctx, `
			INSERT INTO docker_volumes (id, app_id, source, target, read_only, driver, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id, app_id, source, target, read_only, driver, created_at
		`, id, appID, v.Source, v.Target, v.ReadOnly, driver, now).Scan(
			&inserted.ID, &inserted.AppID, &inserted.Source, &inserted.Target,
			&inserted.ReadOnly, &inserted.Driver, &inserted.CreatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		out = append(out, inserted)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out, nil
}

func (p *pgStore) ListRegistries(ctx context.Context) ([]RegistryRecord, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, name, server, username, password_ciphertext, created_by, created_at, updated_at
		FROM docker_registries
		ORDER BY server ASC, username ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RegistryRecord
	for rows.Next() {
		var r RegistryRecord
		if scanErr := rows.Scan(&r.ID, &r.Name, &r.Server, &r.Username, &r.PasswordCiphertext, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *pgStore) GetRegistry(ctx context.Context, id string) (RegistryRecord, bool, error) {
	var r RegistryRecord
	err := p.pool.QueryRow(ctx, `
		SELECT id, name, server, username, password_ciphertext, created_by, created_at, updated_at
		FROM docker_registries
		WHERE id = $1
	`, id).Scan(&r.ID, &r.Name, &r.Server, &r.Username, &r.PasswordCiphertext, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RegistryRecord{}, false, nil
	}
	if err != nil {
		return RegistryRecord{}, false, err
	}
	return r, true, nil
}

func (p *pgStore) CreateRegistry(ctx context.Context, rec RegistryRecord) (RegistryRecord, error) {
	now := time.Now().UTC()
	if rec.ID == "" {
		rec.ID = newRandomID("reg")
	}
	var inserted RegistryRecord
	err := p.pool.QueryRow(ctx, `
		INSERT INTO docker_registries (id, name, server, username, password_ciphertext, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, name, server, username, password_ciphertext, created_by, created_at, updated_at
	`, rec.ID, rec.Name, rec.Server, rec.Username, rec.PasswordCiphertext, rec.CreatedBy, now, now).Scan(
		&inserted.ID, &inserted.Name, &inserted.Server, &inserted.Username,
		&inserted.PasswordCiphertext, &inserted.CreatedBy, &inserted.CreatedAt, &inserted.UpdatedAt,
	)
	if err != nil {
		return RegistryRecord{}, mapPGError(err)
	}
	return inserted, nil
}

func (p *pgStore) DeleteRegistry(ctx context.Context, id string) (bool, error) {
	tag, err := p.pool.Exec(ctx, `DELETE FROM docker_registries WHERE id = $1`, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
