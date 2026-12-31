package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Compile-time assertion that AgentAddonServer implements AgentAddonServiceServer.
var _ agentv1.AgentAddonServiceServer = (*AgentAddonServer)(nil)

const (
	// DefaultAddonMaxTimeout bounds addon op execution when MaxTimeout is omitted.
	DefaultAddonMaxTimeout = 30 * time.Second
	// HardMaxAddonTimeout is the non-negotiable upper bound for any registered addon op.
	HardMaxAddonTimeout = 10 * time.Minute
	// DefaultAddonMaxPayloadBytes bounds addon op request payloads when omitted.
	DefaultAddonMaxPayloadBytes int64 = 1 << 20 // 1 MiB
	// HardMaxAddonPayloadBytes is the non-negotiable upper bound for any registered addon op.
	HardMaxAddonPayloadBytes int64 = 16 << 20 // 16 MiB
)

var (
	reAddonID         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)
	reAddonOpName     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)
	reAddonUnitPrefix = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$`)
)

// AddonOpCapabilities declares the explicit least-privilege capability policy
// for a registered node-agent addon operation. Zero values fail closed.
type AddonOpCapabilities struct {
	OpName                   string
	Streaming                bool
	AllowedFSRoots           []string
	AllowedSystemdUnitPrefix string
	AllowNetwork             bool
	AllowExec                bool
	MaxTimeout               time.Duration
	MaxPayloadBytes          int64
}

// AddonUnaryHandler executes a capability-authorized unary InvokeAddonOp call.
type AddonUnaryHandler func(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error)

// AddonStreamHandler executes a capability-authorized streaming StreamAddonOp call.
type AddonStreamHandler func(ctx context.Context, req *agentv1.InvokeAddonOpRequest, emit func(*agentv1.StreamAddonOpChunk) error) error

// AddonOpRegistration binds an operation's declared capability policy to its handler.
type AddonOpRegistration struct {
	Capabilities  AddonOpCapabilities
	UnaryHandler  AddonUnaryHandler
	StreamHandler AddonStreamHandler
}

// AgentAddonRegistration declares an agent-hosted addon and its operations.
type AgentAddonRegistration struct {
	AddonID     string
	Version     string
	Description string
	Enabled     bool
	Operations  []AddonOpRegistration
}

// AuthorizedAddonOp carries the immutable capability grant and bounded timeout
// produced by CapabilityPolicyGate.Authorize for a single invocation.
type AuthorizedAddonOp struct {
	AddonID          string
	Capabilities     AddonOpCapabilities
	EffectiveTimeout time.Duration
	UnaryHandler     AddonUnaryHandler
	StreamHandler    AddonStreamHandler
}

// ValidatePath verifies at runtime that targetPath is safe and contained within
// one of the operation's declared AllowedFSRoots (including symlink resolution).
func (a AuthorizedAddonOp) ValidatePath(targetPath string) error {
	return validatePathAgainstRoots(a.AddonID, a.Capabilities.OpName, targetPath, a.Capabilities.AllowedFSRoots)
}

// ValidateUnit verifies at runtime that unitName is valid and matches the
// operation's declared AllowedSystemdUnitPrefix.
func (a AuthorizedAddonOp) ValidateUnit(unitName string) error {
	return validateUnitAgainstPrefix(a.AddonID, a.Capabilities.OpName, unitName, a.Capabilities.AllowedSystemdUnitPrefix)
}

type authorizedAddonOpCtxKey struct{}

// AuthorizedAddonOpFromContext extracts the capability grant injected by AgentAddonServer.
func AuthorizedAddonOpFromContext(ctx context.Context) (AuthorizedAddonOp, bool) {
	if ctx == nil {
		return AuthorizedAddonOp{}, false
	}
	v, ok := ctx.Value(authorizedAddonOpCtxKey{}).(AuthorizedAddonOp)
	return v, ok
}

type registeredAddonEntry struct {
	addonID     string
	version     string
	description string
	enabled     bool
	ops         map[string]registeredOpEntry
}

type registeredOpEntry struct {
	caps          AddonOpCapabilities
	unaryHandler  AddonUnaryHandler
	streamHandler AddonStreamHandler
}

// CapabilityPolicyGate is the fail-closed registry and enforcement gate for
// AgentAddonService. Unregistered addons, undeclared operations, path traversals,
// root escapes, oversized payloads, and undeclared capabilities are rejected
// before any addon handler is ever invoked.
type CapabilityPolicyGate struct {
	mu     sync.RWMutex
	addons map[string]*registeredAddonEntry
}

// NewCapabilityPolicyGate constructs an empty fail-closed CapabilityPolicyGate.
func NewCapabilityPolicyGate() *CapabilityPolicyGate {
	return &CapabilityPolicyGate{
		addons: make(map[string]*registeredAddonEntry),
	}
}

// ValidateAddonID enforces ^[a-z0-9][a-z0-9-]{1,47}$.
func ValidateAddonID(addonID string) error {
	if !reAddonID.MatchString(addonID) {
		return invalidArg("invalid addon_id %q: must match ^[a-z0-9][a-z0-9-]{1,47}$", addonID)
	}
	return nil
}

// ValidateAddonOpName enforces ^[a-z0-9][a-z0-9._-]{1,63}$.
func ValidateAddonOpName(opName string) error {
	if !reAddonOpName.MatchString(opName) {
		return invalidArg("invalid op_name %q: must match ^[a-z0-9][a-z0-9._-]{1,63}$", opName)
	}
	return nil
}

func validateAllowedFSRoot(root string) (string, error) {
	if err := ValidatePath(root, true); err != nil {
		return "", fmt.Errorf("invalid allowed_fs_root %q: %w", root, err)
	}
	clean := filepath.Clean(root)
	if clean != root {
		return "", fmt.Errorf("allowed_fs_root %q must be clean (expected %q)", root, clean)
	}
	if clean == "/" {
		return "", fmt.Errorf("allowed_fs_root %q is forbidden: root wildcard '/' is not permitted", root)
	}
	if isForbiddenSecretsRef(clean) || pathWithinRoot(forbiddenSecretsPref, clean) {
		return "", fmt.Errorf("allowed_fs_root %q must not grant access to %s", root, forbiddenSecretsPref)
	}
	resolved, err := resolvePathFailClosed(clean)
	if err != nil {
		return "", fmt.Errorf("allowed_fs_root %q cannot be safely resolved: %w", root, err)
	}
	if resolved == "/" || isForbiddenSecretsRef(resolved) || pathWithinRoot(forbiddenSecretsPref, resolved) {
		return "", fmt.Errorf("allowed_fs_root %q resolves to forbidden path %q", root, resolved)
	}
	return clean, nil
}

func normalizeAndValidateOpRegistration(reg AddonOpRegistration) (registeredOpEntry, error) {
	c := reg.Capabilities
	if err := ValidateAddonOpName(c.OpName); err != nil {
		return registeredOpEntry{}, err
	}
	if c.Streaming {
		if reg.StreamHandler == nil {
			return registeredOpEntry{}, invalidArg("streaming op %q must provide StreamHandler", c.OpName)
		}
	} else {
		if reg.UnaryHandler == nil {
			return registeredOpEntry{}, invalidArg("unary op %q must provide UnaryHandler", c.OpName)
		}
	}
	if c.MaxTimeout < 0 || c.MaxTimeout > HardMaxAddonTimeout {
		return registeredOpEntry{}, invalidArg("op %q max_timeout %s out of range (0..%s)", c.OpName, c.MaxTimeout, HardMaxAddonTimeout)
	}
	if c.MaxTimeout == 0 {
		c.MaxTimeout = DefaultAddonMaxTimeout
	}
	if c.MaxPayloadBytes < 0 || c.MaxPayloadBytes > HardMaxAddonPayloadBytes {
		return registeredOpEntry{}, invalidArg("op %q max_payload_bytes %d out of range (0..%d)", c.OpName, c.MaxPayloadBytes, HardMaxAddonPayloadBytes)
	}
	if c.MaxPayloadBytes == 0 {
		c.MaxPayloadBytes = DefaultAddonMaxPayloadBytes
	}

	cleanedRoots := make([]string, 0, len(c.AllowedFSRoots))
	seenRoots := make(map[string]struct{}, len(c.AllowedFSRoots))
	for _, r := range c.AllowedFSRoots {
		clean, err := validateAllowedFSRoot(r)
		if err != nil {
			return registeredOpEntry{}, invalidArg("op %q: %v", c.OpName, err)
		}
		if _, dup := seenRoots[clean]; !dup {
			seenRoots[clean] = struct{}{}
			cleanedRoots = append(cleanedRoots, clean)
		}
	}
	sort.Strings(cleanedRoots)
	c.AllowedFSRoots = cleanedRoots

	if c.AllowedSystemdUnitPrefix != "" {
		if strings.Contains(c.AllowedSystemdUnitPrefix, "..") ||
			hasControlChars(c.AllowedSystemdUnitPrefix) ||
			hasShellOrConfigMeta(c.AllowedSystemdUnitPrefix) ||
			!reAddonUnitPrefix.MatchString(c.AllowedSystemdUnitPrefix) {
			return registeredOpEntry{}, invalidArg("op %q has invalid allowed_systemd_unit_prefix %q", c.OpName, c.AllowedSystemdUnitPrefix)
		}
	}

	return registeredOpEntry{
		caps:          c,
		unaryHandler:  reg.UnaryHandler,
		streamHandler: reg.StreamHandler,
	}, nil
}

// RegisterAddon validates and registers an agent addon and its declared operations.
func (g *CapabilityPolicyGate) RegisterAddon(reg AgentAddonRegistration) error {
	if g == nil {
		return status.Error(codes.FailedPrecondition, "capability policy gate is nil")
	}
	if err := ValidateAddonID(reg.AddonID); err != nil {
		return err
	}
	if hasControlChars(reg.Version) || hasControlChars(reg.Description) {
		return invalidArg("addon %q version/description contains control characters", reg.AddonID)
	}

	opsMap := make(map[string]registeredOpEntry, len(reg.Operations))
	for _, op := range reg.Operations {
		entry, err := normalizeAndValidateOpRegistration(op)
		if err != nil {
			return err
		}
		if _, dup := opsMap[entry.caps.OpName]; dup {
			return invalidArg("addon %q declares duplicate operation %q", reg.AddonID, entry.caps.OpName)
		}
		opsMap[entry.caps.OpName] = entry
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.addons[reg.AddonID]; exists {
		return status.Errorf(codes.AlreadyExists, "addon %q is already registered", reg.AddonID)
	}
	g.addons[reg.AddonID] = &registeredAddonEntry{
		addonID:     reg.AddonID,
		version:     reg.Version,
		description: reg.Description,
		enabled:     reg.Enabled,
		ops:         opsMap,
	}
	return nil
}

// UnregisterAddon removes an addon and all its operations from the gate.
func (g *CapabilityPolicyGate) UnregisterAddon(addonID string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	delete(g.addons, addonID)
	g.mu.Unlock()
}

// SetAddonEnabled toggles whether an already-registered addon may handle requests.
func (g *CapabilityPolicyGate) SetAddonEnabled(addonID string, enabled bool) error {
	if g == nil {
		return status.Error(codes.FailedPrecondition, "capability policy gate is nil")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	entry, ok := g.addons[addonID]
	if !ok {
		return status.Errorf(codes.NotFound, "addon %q is not registered", addonID)
	}
	entry.enabled = enabled
	return nil
}

// Authorize evaluates an InvokeAddonOpRequest fail-closed against the declared
// capability policy and returns an AuthorizedAddonOp ready for bounded execution.
func (g *CapabilityPolicyGate) Authorize(req *agentv1.InvokeAddonOpRequest, expectStreaming bool) (AuthorizedAddonOp, error) {
	if req == nil {
		return AuthorizedAddonOp{}, invalidArg("request must not be nil")
	}
	if err := ValidateAddonID(req.GetAddonId()); err != nil {
		return AuthorizedAddonOp{}, err
	}
	if err := ValidateAddonOpName(req.GetOpName()); err != nil {
		return AuthorizedAddonOp{}, err
	}
	if hasControlChars(req.GetContentType()) {
		return AuthorizedAddonOp{}, invalidArg("content_type contains forbidden control characters")
	}
	if req.GetTimeoutMs() < 0 {
		return AuthorizedAddonOp{}, invalidArg("timeout_ms must be non-negative")
	}
	for k, v := range req.GetMetadata() {
		if k == "" || hasControlChars(k) || strings.ContainsAny(k, "\n\r\x00") {
			return AuthorizedAddonOp{}, invalidArg("invalid metadata key %q", k)
		}
		if hasControlChars(v) || strings.ContainsAny(v, "\n\r\x00") {
			return AuthorizedAddonOp{}, invalidArg("invalid metadata value for key %q", k)
		}
	}

	if g == nil {
		return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "addon %q is not registered", req.GetAddonId())
	}

	g.mu.RLock()
	addon, ok := g.addons[req.GetAddonId()]
	if !ok {
		g.mu.RUnlock()
		return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "addon %q is not registered on this agent", req.GetAddonId())
	}
	if !addon.enabled {
		g.mu.RUnlock()
		return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "addon %q is disabled", req.GetAddonId())
	}
	op, opOK := addon.ops[req.GetOpName()]
	g.mu.RUnlock()

	if !opOK {
		return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "operation %q is not declared for addon %q", req.GetOpName(), req.GetAddonId())
	}

	if expectStreaming {
		if !op.caps.Streaming || op.streamHandler == nil {
			return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "operation %s.%s does not declare streaming capability", req.GetAddonId(), req.GetOpName())
		}
	} else {
		if op.caps.Streaming || op.unaryHandler == nil {
			return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "operation %s.%s does not declare unary capability", req.GetAddonId(), req.GetOpName())
		}
	}

	if int64(len(req.GetPayload())) > op.caps.MaxPayloadBytes {
		return AuthorizedAddonOp{}, invalidArg("payload size %d exceeds max_payload_bytes %d for %s.%s",
			len(req.GetPayload()), op.caps.MaxPayloadBytes, req.GetAddonId(), req.GetOpName())
	}

	effectiveTimeout := op.caps.MaxTimeout
	if req.GetTimeoutMs() > 0 {
		requested := time.Duration(req.GetTimeoutMs()) * time.Millisecond
		if requested > op.caps.MaxTimeout {
			return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "requested timeout %s exceeds capability max_timeout %s for %s.%s",
				requested, op.caps.MaxTimeout, req.GetAddonId(), req.GetOpName())
		}
		effectiveTimeout = requested
	}

	if req.GetRequireNetwork() && !op.caps.AllowNetwork {
		return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "operation %s.%s is not permitted network access", req.GetAddonId(), req.GetOpName())
	}
	if req.GetRequireExec() && !op.caps.AllowExec {
		return AuthorizedAddonOp{}, status.Errorf(codes.PermissionDenied, "operation %s.%s is not permitted subprocess execution", req.GetAddonId(), req.GetOpName())
	}

	for _, targetPath := range req.GetTargetPaths() {
		if err := validatePathAgainstRoots(req.GetAddonId(), req.GetOpName(), targetPath, op.caps.AllowedFSRoots); err != nil {
			return AuthorizedAddonOp{}, err
		}
	}

	for _, targetUnit := range req.GetTargetUnits() {
		if err := validateUnitAgainstPrefix(req.GetAddonId(), req.GetOpName(), targetUnit, op.caps.AllowedSystemdUnitPrefix); err != nil {
			return AuthorizedAddonOp{}, err
		}
	}

	capsCopy := op.caps
	capsCopy.AllowedFSRoots = append([]string(nil), op.caps.AllowedFSRoots...)

	return AuthorizedAddonOp{
		AddonID:          req.GetAddonId(),
		Capabilities:     capsCopy,
		EffectiveTimeout: effectiveTimeout,
		UnaryHandler:     op.unaryHandler,
		StreamHandler:    op.streamHandler,
	}, nil
}

// ListAddons returns a deterministic sorted snapshot of registered addons and capabilities.
func (g *CapabilityPolicyGate) ListAddons(filterAddonID string) ([]*agentv1.AgentAddonInfo, error) {
	if filterAddonID != "" {
		if err := ValidateAddonID(filterAddonID); err != nil {
			return nil, err
		}
	}
	if g == nil {
		return nil, nil
	}

	g.mu.RLock()
	defer g.mu.RUnlock()

	ids := make([]string, 0, len(g.addons))
	for id := range g.addons {
		if filterAddonID != "" && id != filterAddonID {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)

	out := make([]*agentv1.AgentAddonInfo, 0, len(ids))
	for _, id := range ids {
		entry := g.addons[id]
		opNames := make([]string, 0, len(entry.ops))
		for opName := range entry.ops {
			opNames = append(opNames, opName)
		}
		sort.Strings(opNames)

		opsProto := make([]*agentv1.AgentAddonCapabilityInfo, 0, len(opNames))
		for _, opName := range opNames {
			c := entry.ops[opName].caps
			opsProto = append(opsProto, &agentv1.AgentAddonCapabilityInfo{
				OpName:                   c.OpName,
				Streaming:                c.Streaming,
				AllowedFsRoots:           append([]string(nil), c.AllowedFSRoots...),
				AllowedSystemdUnitPrefix: c.AllowedSystemdUnitPrefix,
				AllowNetwork:             c.AllowNetwork,
				AllowExec:                c.AllowExec,
				MaxTimeoutMs:             c.MaxTimeout.Milliseconds(),
				MaxPayloadBytes:          c.MaxPayloadBytes,
			})
		}

		out = append(out, &agentv1.AgentAddonInfo{
			AddonId:     entry.addonID,
			Version:     entry.version,
			Description: entry.description,
			Enabled:     entry.enabled,
			Operations:  opsProto,
		})
	}
	return out, nil
}

func validatePathAgainstRoots(addonID, opName, targetPath string, allowedRoots []string) error {
	if targetPath == "" {
		return invalidArg("target_path must not be empty")
	}
	if hasControlChars(targetPath) || hasShellOrConfigMeta(targetPath) || strings.ContainsAny(targetPath, "\\") {
		return invalidArg("target_path %q contains forbidden characters", targetPath)
	}
	if !strings.HasPrefix(targetPath, "/") {
		return status.Errorf(codes.PermissionDenied, "target_path %q must be absolute for %s.%s", targetPath, addonID, opName)
	}
	// Explicitly fail closed on any dot-dot traversal segment BEFORE filepath.Clean.
	for _, seg := range strings.Split(targetPath, "/") {
		if seg == ".." {
			return status.Errorf(codes.PermissionDenied, "path traversal %q is forbidden for %s.%s", targetPath, addonID, opName)
		}
	}
	cleanTarget := filepath.Clean(targetPath)
	if isForbiddenSecretsRef(cleanTarget) {
		return status.Errorf(codes.PermissionDenied, "target_path %q is forbidden (%s)", targetPath, forbiddenSecretsPref)
	}
	if len(allowedRoots) == 0 {
		return status.Errorf(codes.PermissionDenied, "operation %s.%s declares no allowed filesystem roots", addonID, opName)
	}

	matchedRoot := ""
	for _, root := range allowedRoots {
		if pathWithinRoot(cleanTarget, root) {
			matchedRoot = root
			break
		}
	}
	if matchedRoot == "" {
		return status.Errorf(codes.PermissionDenied, "target_path %q escapes allowed filesystem roots for %s.%s", targetPath, addonID, opName)
	}

	// Fail-closed symlink resolution: resolve both the matched root and target
	// symmetrically via their nearest existing ancestor. Dangling symlinks,
	// symlink loops, or unexpected Lstat/EvalSymlinks errors always fail closed.
	resolvedRoot, err := resolvePathFailClosed(matchedRoot)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "allowed root %q cannot be safely resolved for %s.%s: %v",
			matchedRoot, addonID, opName, err)
	}
	resolvedTarget, err := resolvePathFailClosed(cleanTarget)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "target_path %q cannot be safely resolved for %s.%s: %v",
			targetPath, addonID, opName, err)
	}
	if isForbiddenSecretsRef(resolvedTarget) {
		return status.Errorf(codes.PermissionDenied, "target_path %q resolves to forbidden path (%s)", targetPath, forbiddenSecretsPref)
	}
	if !pathWithinRoot(resolvedTarget, resolvedRoot) {
		return status.Errorf(codes.PermissionDenied, "target_path %q resolves via symlink outside allowed root %q for %s.%s",
			targetPath, matchedRoot, addonID, opName)
	}
	return nil
}

func pathWithinRoot(cleanPath, cleanRoot string) bool {
	if cleanPath == cleanRoot {
		return true
	}
	return strings.HasPrefix(cleanPath, cleanRoot+"/")
}

// resolvePathFailClosed resolves symlinks on the nearest existing ancestor of
// cleanPath and re-attaches the non-existent suffix. Dangling symlinks, symlink
// loops, and any non-ENOENT filesystem errors fail closed by returning an error.
func resolvePathFailClosed(cleanPath string) (string, error) {
	cur := cleanPath
	var tail []string
	for {
		_, err := os.Lstat(cur)
		if err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", evalErr
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func validateUnitAgainstPrefix(addonID, opName, unitName, allowedPrefix string) error {
	if err := ValidateUnitName(unitName); err != nil {
		return err
	}
	if allowedPrefix == "" {
		return status.Errorf(codes.PermissionDenied, "operation %s.%s is not permitted systemd unit management", addonID, opName)
	}
	if !strings.HasPrefix(unitName, allowedPrefix) {
		return status.Errorf(codes.PermissionDenied, "unit %q does not match allowed prefix %q for %s.%s", unitName, allowedPrefix, addonID, opName)
	}
	return nil
}

// AgentAddonServer implements agentv1.AgentAddonServiceServer, enforcing the
// fail-closed CapabilityPolicyGate, bounded timeouts, and panic recovery around
// every registered addon operation.
type AgentAddonServer struct {
	agentv1.UnimplementedAgentAddonServiceServer
	gate *CapabilityPolicyGate
}

// NewAgentAddonServer constructs an AgentAddonServer backed by gate.
// If gate is nil, a fresh empty fail-closed CapabilityPolicyGate is created.
func NewAgentAddonServer(gate *CapabilityPolicyGate) *AgentAddonServer {
	if gate == nil {
		gate = NewCapabilityPolicyGate()
	}
	return &AgentAddonServer{gate: gate}
}

// Gate returns the underlying CapabilityPolicyGate for dynamic addon registration.
func (s *AgentAddonServer) Gate() *CapabilityPolicyGate {
	if s == nil {
		return nil
	}
	return s.gate
}

// InvokeAddonOp authorizes req fail-closed via CapabilityPolicyGate and runs
// the registered unary handler under a bounded timeout and panic recovery.
func (s *AgentAddonServer) InvokeAddonOp(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	if s == nil {
		return nil, status.Error(codes.PermissionDenied, "agent addon service is not initialized")
	}
	auth, err := s.gate.Authorize(req, false)
	if err != nil {
		return nil, err
	}

	callCtx, cancel := context.WithTimeout(ctx, auth.EffectiveTimeout)
	defer cancel()
	callCtx = context.WithValue(callCtx, authorizedAddonOpCtxKey{}, auth)

	start := time.Now()
	resp, runErr := invokeUnaryRecovered(callCtx, auth, req)
	if runErr != nil {
		return nil, mapError(runErr)
	}
	if resp == nil {
		resp = &agentv1.InvokeAddonOpResponse{}
	}
	if resp.GetAddonId() == "" {
		resp.AddonId = req.GetAddonId()
	}
	if resp.GetOpName() == "" {
		resp.OpName = req.GetOpName()
	}
	if resp.GetDurationMs() == 0 {
		resp.DurationMs = time.Since(start).Milliseconds()
	}
	return resp, nil
}

func invokeUnaryRecovered(ctx context.Context, auth AuthorizedAddonOp, req *agentv1.InvokeAddonOpRequest) (resp *agentv1.InvokeAddonOpResponse, err error) {
	defer func() {
		if r := recover(); r != nil {
			resp = nil
			err = status.Errorf(codes.Internal, "addon %s op %s panicked: %v", auth.AddonID, auth.Capabilities.OpName, r)
		}
	}()
	return auth.UnaryHandler(ctx, req)
}

// StreamAddonOp authorizes req fail-closed via CapabilityPolicyGate and runs
// the registered streaming handler under a bounded timeout and panic recovery.
func (s *AgentAddonServer) StreamAddonOp(req *agentv1.InvokeAddonOpRequest, stream grpc.ServerStreamingServer[agentv1.StreamAddonOpChunk]) error {
	if s == nil {
		return status.Error(codes.PermissionDenied, "agent addon service is not initialized")
	}
	auth, err := s.gate.Authorize(req, true)
	if err != nil {
		return err
	}

	callCtx, cancel := context.WithTimeout(stream.Context(), auth.EffectiveTimeout)
	defer cancel()
	callCtx = context.WithValue(callCtx, authorizedAddonOpCtxKey{}, auth)

	var seq atomic.Int64
	emit := func(chunk *agentv1.StreamAddonOpChunk) error {
		if chunk == nil {
			return nil
		}
		if err := callCtx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if chunk.GetAddonId() == "" {
			chunk.AddonId = req.GetAddonId()
		}
		if chunk.GetOpName() == "" {
			chunk.OpName = req.GetOpName()
		}
		if chunk.GetSequence() == 0 {
			chunk.Sequence = seq.Add(1)
		}
		if chunk.GetTimestampUnixMs() == 0 {
			chunk.TimestampUnixMs = time.Now().UnixMilli()
		}
		return stream.Send(chunk)
	}

	if err := invokeStreamRecovered(callCtx, auth, req, emit); err != nil {
		return mapError(err)
	}
	return nil
}

func invokeStreamRecovered(
	ctx context.Context,
	auth AuthorizedAddonOp,
	req *agentv1.InvokeAddonOpRequest,
	emit func(*agentv1.StreamAddonOpChunk) error,
) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = status.Errorf(codes.Internal, "addon %s stream op %s panicked: %v", auth.AddonID, auth.Capabilities.OpName, r)
		}
	}()
	return auth.StreamHandler(ctx, req, emit)
}

// ListAgentAddons lists registered agent addons and their declared capabilities.
func (s *AgentAddonServer) ListAgentAddons(_ context.Context, req *agentv1.ListAgentAddonsRequest) (*agentv1.ListAgentAddonsResponse, error) {
	if s == nil {
		return &agentv1.ListAgentAddonsResponse{}, nil
	}
	filterID := ""
	if req != nil {
		filterID = req.GetAddonId()
	}
	addons, err := s.gate.ListAddons(filterID)
	if err != nil {
		return nil, err
	}
	return &agentv1.ListAgentAddonsResponse{Addons: addons}, nil
}
