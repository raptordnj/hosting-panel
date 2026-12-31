package rpc

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	// BundleManifestFile is the canonical manifest filename inside each PANEL_ADDONS_DIR/<addon-id>/ directory.
	BundleManifestFile = "addon.json"

	maxBundleManifestBytes = 1 << 20 // 1 MiB
)

// BundleManifest defines the signed on-disk descriptor stored at PANEL_ADDONS_DIR/<addon-id>/addon.json.
type BundleManifest struct {
	ID             string                 `json:"id"`
	Name           string                 `json:"name"`
	Version        string                 `json:"version"`
	Tier           sdk.AddonTier          `json:"tier"`
	Description    string                 `json:"description,omitempty"`
	Author         string                 `json:"author,omitempty"`
	MinCoreVersion string                 `json:"min_core_version,omitempty"`
	Dependencies   []string               `json:"dependencies,omitempty"`
	Capabilities   sdk.CapabilitySpec     `json:"capabilities"`
	Binary         string                 `json:"binary"`
	BinarySHA256   string                 `json:"binary_sha256"`
	Args           []string               `json:"args,omitempty"`
	Env            map[string]string      `json:"env,omitempty"`
	KeyID          string                 `json:"key_id,omitempty"`
	Signature      string                 `json:"signature,omitempty"`
	SignedAt       time.Time              `json:"signed_at,omitempty"`
	ManifestSig    *sdk.SignatureMetadata `json:"manifest_signature,omitempty"`
}

// ToSDKManifest converts BundleManifest into a canonical pkg/sdk.AddonManifest
// with Checksum bound to BinarySHA256 and Signature set to ManifestSig.
func (b BundleManifest) ToSDKManifest() sdk.AddonManifest {
	tier := b.Tier
	if tier == "" {
		tier = sdk.TierOutOfProcess
	}
	return sdk.AddonManifest{
		ID:             b.ID,
		Name:           b.Name,
		Version:        b.Version,
		Tier:           tier,
		Core:           false,
		Description:    b.Description,
		Author:         b.Author,
		MinCoreVersion: b.MinCoreVersion,
		Dependencies:   append([]string(nil), b.Dependencies...),
		Capabilities:   b.Capabilities,
		Checksum:       strings.ToLower(strings.TrimSpace(b.BinarySHA256)),
		Signature:      b.ManifestSig,
	}
}

// CanonicalBundleBytes returns deterministic JSON bytes of b with signature metadata cleared
// so signatures cover id, version, capabilities, binary path, binary_sha256, args, and env.
func CanonicalBundleBytes(b BundleManifest) ([]byte, error) {
	clone := b
	clone.KeyID = ""
	clone.Signature = ""
	clone.SignedAt = time.Time{}
	clone.ManifestSig = nil
	clone.BinarySHA256 = strings.ToLower(strings.TrimSpace(clone.BinarySHA256))
	if clone.Tier == "" {
		clone.Tier = sdk.TierOutOfProcess
	}
	raw, err := json.Marshal(clone)
	if err != nil {
		return nil, fmt.Errorf("addonrpc: marshal canonical bundle manifest: %w", err)
	}
	return raw, nil
}

// VerifiedBundle represents a cryptographically verified (or explicitly dev-unsigned)
// Tier-2 external addon bundle ready for supervised launch.
type VerifiedBundle struct {
	Dir         string
	BinaryPath  string
	Manifest    BundleManifest
	SDKManifest sdk.AddonManifest
}

// BundleError records a bundle inside PANEL_ADDONS_DIR that was rejected during verification or launch.
type BundleError struct {
	Dir     string
	AddonID string
	Err     error
}

// LoadResult holds all verified & initialized external ProxyAddons alongside any rejected bundles.
type LoadResult struct {
	Addons   []*ProxyAddon
	Rejected []BundleError
}

// LoadOptions configures LoadExternalAddons discovery, verification, provisioning, and supervision.
type LoadOptions struct {
	Verifier          *addons.SignatureVerifier
	AllowUnsignedDev  bool
	RuntimeDir        string
	SafeMode          bool
	Logger            *slog.Logger
	Provisioner       *SchemaProvisioner
	AgentInvoker      AgentOpInvoker
	NodeLister        NodeLister
	SecretCipher      SecretCipher
	AutoRestart       *bool
	RestartBackoff    time.Duration
	MaxRestartBackoff time.Duration
	ReadinessTimeout  time.Duration
	RPCTimeout        time.Duration
}

// ComputeFileSHA256 streams path and returns its lowercase 64-character hex SHA-256 digest.
func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("addonrpc: open %q for sha256: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("addonrpc: hash %q: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SignBundle computes the binary's SHA-256 digest, signs the canonical BundleManifest
// (and its embedded sdk.AddonManifest) with priv/keyID, writes addon.json atomically,
// and returns the signed BundleManifest.
func SignBundle(dir string, priv ed25519.PrivateKey, keyID string) (BundleManifest, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return BundleManifest{}, fmt.Errorf("%w: invalid ed25519 private key length %d", addons.ErrInvalidSignature, len(priv))
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return BundleManifest{}, fmt.Errorf("%w: key_id must not be empty", addons.ErrInvalidSignature)
	}

	dirAbs, err := resolveBundleRoot(dir)
	if err != nil {
		return BundleManifest{}, err
	}

	manifestPath, err := resolveSafeBundleFile(dirAbs, BundleManifestFile)
	if err != nil {
		return BundleManifest{}, fmt.Errorf("%w: %v", addons.ErrInvalidManifest, err)
	}
	raw, err := readBoundedFile(manifestPath, maxBundleManifestBytes)
	if err != nil {
		return BundleManifest{}, fmt.Errorf("addonrpc: read %s: %w", BundleManifestFile, err)
	}
	var b BundleManifest
	if err := json.Unmarshal(raw, &b); err != nil {
		return BundleManifest{}, fmt.Errorf("%w: parse %s: %v", addons.ErrInvalidManifest, BundleManifestFile, err)
	}

	if b.Tier == "" {
		b.Tier = sdk.TierOutOfProcess
	}
	if b.Tier != sdk.TierOutOfProcess {
		return BundleManifest{}, fmt.Errorf("%w: external bundle tier must be %q, got %q", addons.ErrInvalidManifest, sdk.TierOutOfProcess, b.Tier)
	}

	binPath, err := resolveSafeBundleFile(dirAbs, b.Binary)
	if err != nil {
		return BundleManifest{}, fmt.Errorf("%w: invalid bundle binary %q: %v", addons.ErrInvalidManifest, b.Binary, err)
	}
	digest, err := ComputeFileSHA256(binPath)
	if err != nil {
		return BundleManifest{}, err
	}
	b.BinarySHA256 = digest

	sdkManifest := b.ToSDKManifest()
	sdkManifest.Signature = nil
	if err := addons.ValidateManifest(sdkManifest); err != nil {
		return BundleManifest{}, err
	}

	canonical, err := CanonicalBundleBytes(b)
	if err != nil {
		return BundleManifest{}, err
	}
	bundleSig, err := addons.SignPayload(priv, keyID, canonical)
	if err != nil {
		return BundleManifest{}, err
	}
	signedSDK, err := addons.SignManifest(priv, keyID, sdkManifest)
	if err != nil {
		return BundleManifest{}, err
	}

	b.KeyID = bundleSig.KeyID
	b.Signature = bundleSig.SignatureBase64
	b.SignedAt = bundleSig.SignedAt
	b.ManifestSig = signedSDK.Signature

	encoded, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return BundleManifest{}, fmt.Errorf("addonrpc: marshal signed addon.json: %w", err)
	}
	encoded = append(encoded, '\n')

	tmpPath := manifestPath + ".tmp"
	if err := os.WriteFile(tmpPath, encoded, 0o644); err != nil {
		return BundleManifest{}, fmt.Errorf("addonrpc: write temp addon.json: %w", err)
	}
	if err := os.Rename(tmpPath, manifestPath); err != nil {
		_ = os.Remove(tmpPath)
		return BundleManifest{}, fmt.Errorf("addonrpc: rename signed addon.json: %w", err)
	}
	return b, nil
}

// VerifyBundle validates a Tier-2 addon bundle directory fail-closed:
//   - Rejects path traversal and symlinks escaping or inside the bundle directory.
//   - Validates addon.json schema and sdk.AddonManifest invariants.
//   - Computes and constant-time compares the binary's SHA-256 against binary_sha256 BEFORE launch.
//   - Verifies the Ed25519 signature over canonical bundle bytes (and manifest_signature if present)
//     against verifier unless allowUnsignedDev is explicitly true.
func VerifyBundle(dir string, verifier *addons.SignatureVerifier, allowUnsignedDev bool) (VerifiedBundle, error) {
	dirAbs, err := resolveBundleRoot(dir)
	if err != nil {
		return VerifiedBundle{}, err
	}

	manifestPath, err := resolveSafeBundleFile(dirAbs, BundleManifestFile)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: %v", addons.ErrInvalidManifest, err)
	}
	raw, err := readBoundedFile(manifestPath, maxBundleManifestBytes)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("addonrpc: read %s: %w", BundleManifestFile, err)
	}
	var b BundleManifest
	if err := json.Unmarshal(raw, &b); err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: parse %s: %v", addons.ErrInvalidManifest, BundleManifestFile, err)
	}

	if b.Tier == "" {
		b.Tier = sdk.TierOutOfProcess
	}
	if b.Tier != sdk.TierOutOfProcess {
		return VerifiedBundle{}, fmt.Errorf("%w: external bundle %q must declare tier=%q, got %q", addons.ErrInvalidManifest, b.ID, sdk.TierOutOfProcess, b.Tier)
	}

	sdkManifest := b.ToSDKManifest()
	if err := addons.ValidateManifest(sdkManifest); err != nil {
		return VerifiedBundle{}, err
	}

	binPath, err := resolveSafeBundleFile(dirAbs, b.Binary)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: unsafe bundle binary %q: %v", addons.ErrInvalidManifest, b.Binary, err)
	}
	binInfo, err := os.Lstat(binPath)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: stat binary %q: %v", addons.ErrInvalidManifest, b.Binary, err)
	}
	if !binInfo.Mode().IsRegular() {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle binary %q must be a regular file", addons.ErrInvalidManifest, b.Binary)
	}
	if binInfo.Mode().Perm()&0o111 == 0 {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle binary %q is not executable", addons.ErrInvalidManifest, b.Binary)
	}

	declaredSHA := strings.ToLower(strings.TrimSpace(b.BinarySHA256))
	if len(declaredSHA) != 64 {
		return VerifiedBundle{}, fmt.Errorf("%w: binary_sha256 must be 64 lowercase hex characters", addons.ErrInvalidSignature)
	}
	if _, err := hex.DecodeString(declaredSHA); err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: binary_sha256 is not valid hex", addons.ErrInvalidSignature)
	}

	actualSHA, err := ComputeFileSHA256(binPath)
	if err != nil {
		return VerifiedBundle{}, err
	}
	if subtle.ConstantTimeCompare([]byte(declaredSHA), []byte(actualSHA)) != 1 {
		return VerifiedBundle{}, fmt.Errorf("%w: binary SHA-256 digest mismatch for %q", addons.ErrInvalidSignature, b.ID)
	}

	if !allowUnsignedDev {
		if verifier == nil {
			return VerifiedBundle{}, fmt.Errorf("%w: no trusted public keys configured to verify bundle %q", addons.ErrInvalidSignature, b.ID)
		}
		if strings.TrimSpace(b.KeyID) == "" || strings.TrimSpace(b.Signature) == "" {
			return VerifiedBundle{}, fmt.Errorf("%w: bundle %q missing Ed25519 key_id or signature", addons.ErrInvalidSignature, b.ID)
		}
		canonical, err := CanonicalBundleBytes(b)
		if err != nil {
			return VerifiedBundle{}, fmt.Errorf("%w: %v", addons.ErrInvalidSignature, err)
		}
		sigMeta := sdk.SignatureMetadata{
			Algorithm:       addons.SignatureAlgorithmEd25519,
			KeyID:           b.KeyID,
			ChecksumSHA256:  addons.ComputeChecksum(canonical),
			SignatureBase64: b.Signature,
			SignedAt:        b.SignedAt,
		}
		if err := verifier.VerifyPayload(canonical, sigMeta); err != nil {
			return VerifiedBundle{}, fmt.Errorf("addonrpc: bundle %q signature verification failed: %w", b.ID, err)
		}
		if b.ManifestSig != nil {
			if err := verifier.VerifyManifest(sdkManifest); err != nil {
				return VerifiedBundle{}, fmt.Errorf("addonrpc: bundle %q manifest_signature verification failed: %w", b.ID, err)
			}
		}
	} else if verifier != nil && strings.TrimSpace(b.Signature) != "" {
		// Even in dev mode, if a signature IS present and a verifier is configured, still reject tampered signatures.
		canonical, err := CanonicalBundleBytes(b)
		if err != nil {
			return VerifiedBundle{}, fmt.Errorf("%w: %v", addons.ErrInvalidSignature, err)
		}
		sigMeta := sdk.SignatureMetadata{
			Algorithm:       addons.SignatureAlgorithmEd25519,
			KeyID:           b.KeyID,
			ChecksumSHA256:  addons.ComputeChecksum(canonical),
			SignatureBase64: b.Signature,
			SignedAt:        b.SignedAt,
		}
		if err := verifier.VerifyPayload(canonical, sigMeta); err != nil {
			return VerifiedBundle{}, fmt.Errorf("addonrpc: bundle %q signature verification failed: %w", b.ID, err)
		}
	}

	return VerifiedBundle{
		Dir:         dirAbs,
		BinaryPath:  binPath,
		Manifest:    b,
		SDKManifest: sdkManifest,
	}, nil
}

// LoadExternalAddons discovers all `<addon-id>/` bundle subdirectories in dir, verifies
// their Ed25519 signatures and binary SHA-256 digests fail-closed BEFORE launching,
// provisions isolated PostgreSQL schemas/roles when declared and Provisioner is set,
// and constructs supervised ProxyAddons.
//
// In SafeMode, verified bundles are loaded without launching any external OS subprocesses.
// Invalid or tampered bundles are never executed and are reported in LoadResult.Rejected.
func LoadExternalAddons(ctx context.Context, dir string, opts LoadOptions) (LoadResult, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return LoadResult{}, nil
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return LoadResult{}, nil
		}
		return LoadResult{}, fmt.Errorf("addonrpc: read addons dir %q: %w", dir, err)
	}

	runtimeDir := strings.TrimSpace(opts.RuntimeDir)
	if runtimeDir == "" {
		runtimeDir = DefaultRuntimeDir()
	}
	if !opts.SafeMode {
		if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
			return LoadResult{}, fmt.Errorf("addonrpc: create runtime dir %q: %w", runtimeDir, err)
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var res LoadResult
	seenIDs := make(map[string]struct{})

	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		subDir := filepath.Join(dir, entry.Name())
		// Reject symlinked bundle directories directly inside PANEL_ADDONS_DIR.
		linfo, lerr := os.Lstat(subDir)
		if lerr != nil {
			res.Rejected = append(res.Rejected, BundleError{Dir: subDir, Err: lerr})
			continue
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			res.Rejected = append(res.Rejected, BundleError{
				Dir: subDir,
				Err: fmt.Errorf("%w: symlinked bundle directory %q is forbidden", addons.ErrInvalidManifest, entry.Name()),
			})
			continue
		}
		if !linfo.IsDir() {
			continue
		}

		verified, verifyErr := VerifyBundle(subDir, opts.Verifier, opts.AllowUnsignedDev)
		if verifyErr != nil {
			logger.Warn("rejected external addon bundle", "dir", subDir, "error", verifyErr)
			res.Rejected = append(res.Rejected, BundleError{Dir: subDir, Err: verifyErr})
			continue
		}
		if _, dup := seenIDs[verified.Manifest.ID]; dup {
			dupErr := fmt.Errorf("%w: duplicate external addon id %q in %q", addons.ErrAddonAlreadyRegistered, verified.Manifest.ID, subDir)
			res.Rejected = append(res.Rejected, BundleError{Dir: subDir, AddonID: verified.Manifest.ID, Err: dupErr})
			continue
		}
		seenIDs[verified.Manifest.ID] = struct{}{}

		var dbDSN string
		if !opts.SafeMode && opts.Provisioner != nil && verified.Manifest.Capabilities.DBSchema != "" {
			prov, provErr := opts.Provisioner.Provision(ctx, verified.Manifest.ID)
			if provErr != nil {
				logger.Error("failed to provision isolated schema for external addon", "addon_id", verified.Manifest.ID, "error", provErr)
				res.Rejected = append(res.Rejected, BundleError{Dir: subDir, AddonID: verified.Manifest.ID, Err: provErr})
				continue
			}
			dbDSN = prov.DSN
		}

		var (
			broker         *HostBrokerServer
			brokerSockPath string
		)
		if !opts.SafeMode && (opts.AgentInvoker != nil || opts.NodeLister != nil || opts.SecretCipher != nil) {
			brokerSockPath = BrokerSocketPath(runtimeDir, verified.Manifest.ID)
			var brokerErr error
			broker, brokerErr = NewHostBrokerServer(HostBrokerConfig{
				AddonID:         verified.Manifest.ID,
				AllowedAgentOps: verified.Manifest.Capabilities.AgentOps,
				SocketPath:      brokerSockPath,
				AgentInvoker:    opts.AgentInvoker,
				NodeLister:      opts.NodeLister,
				SecretCipher:    opts.SecretCipher,
				Logger:          logger.With("addon_id", verified.Manifest.ID, "component", "host-broker"),
			})
			if brokerErr != nil {
				logger.Error("failed to initialize host broker for external addon", "addon_id", verified.Manifest.ID, "error", brokerErr)
				res.Rejected = append(res.Rejected, BundleError{Dir: subDir, AddonID: verified.Manifest.ID, Err: brokerErr})
				continue
			}
			if startErr := broker.Start(); startErr != nil {
				logger.Error("failed to start host broker for external addon", "addon_id", verified.Manifest.ID, "error", startErr)
				res.Rejected = append(res.Rejected, BundleError{Dir: subDir, AddonID: verified.Manifest.ID, Err: startErr})
				continue
			}
		}

		autoRestart := true
		if opts.AutoRestart != nil {
			autoRestart = *opts.AutoRestart
		}
		sockPath := filepath.Join(runtimeDir, verified.Manifest.ID+".sock")
		sup := NewSupervisor(SupervisorConfig{
			AddonID:           verified.Manifest.ID,
			BinaryPath:        verified.BinaryPath,
			Args:              verified.Manifest.Args,
			Env:               verified.Manifest.Env,
			WorkDir:           verified.Dir,
			SocketPath:        sockPath,
			HostBrokerSocket:  brokerSockPath,
			DBSchema:          verified.Manifest.Capabilities.DBSchema,
			DBDSN:             dbDSN,
			AutoRestart:       autoRestart,
			RestartBackoff:    opts.RestartBackoff,
			MaxRestartBackoff: opts.MaxRestartBackoff,
			ReadinessTimeout:  opts.ReadinessTimeout,
			Logger:            logger,
		})

		proxy, proxyErr := NewProxyAddon(ctx, ProxyConfig{
			Bundle:           &verified,
			Supervisor:       sup,
			SafeMode:         opts.SafeMode,
			DBDSN:            dbDSN,
			HostBroker:       broker,
			HostBrokerSocket: brokerSockPath,
			RPCTimeout:       opts.RPCTimeout,
			Logger:           logger.With("addon_id", verified.Manifest.ID),
		})
		if proxyErr != nil {
			_ = sup.Stop(context.Background())
			if broker != nil {
				_ = broker.Close()
			}
			logger.Error("failed to initialize external addon proxy", "addon_id", verified.Manifest.ID, "error", proxyErr)
			res.Rejected = append(res.Rejected, BundleError{Dir: subDir, AddonID: verified.Manifest.ID, Err: proxyErr})
			continue
		}
		res.Addons = append(res.Addons, proxy)
	}

	return res, nil
}

// ParseTrustedKeys parses PANEL_ADDON_TRUSTED_KEYS in any of three formats:
//  1. Inline comma-separated `keyId:base64PubKey` pairs (e.g. "release-2026:AAAA...,dev:BBBB...")
//  2. Path to a JSON object file mapping keyId -> base64-encoded 32-byte Ed25519 public key
//  3. Path to a PEM file containing one or more PUBLIC KEY / ED25519 PUBLIC KEY blocks
//     (using optional "Key-ID" PEM header, falling back to filename stem or "default").
func ParseTrustedKeys(spec string) (map[string]ed25519.PublicKey, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}

	// Check if spec points to an existing file on disk.
	if info, err := os.Stat(spec); err == nil && !info.IsDir() {
		raw, readErr := readBoundedFile(spec, maxBundleManifestBytes)
		if readErr != nil {
			return nil, fmt.Errorf("addonrpc: read trusted keys file %q: %w", spec, readErr)
		}
		trimmed := strings.TrimSpace(string(raw))
		if strings.HasPrefix(trimmed, "-----BEGIN") {
			return parsePEMTrustedKeys(raw, spec)
		}
		if strings.HasPrefix(trimmed, "{") {
			return parseJSONTrustedKeys(raw)
		}
		// Plain-text keyId:base64 lines file fallback.
		return parseInlineTrustedKeys(strings.ReplaceAll(trimmed, "\n", ","))
	}

	// If it looks like a file path (no ':' or starts with '/' or './') and did not exist, fail closed!
	if !strings.Contains(spec, ":") {
		return nil, fmt.Errorf("%w: trusted keys file %q not found", addons.ErrInvalidSignature, spec)
	}
	return parseInlineTrustedKeys(spec)
}

// NewVerifierFromSpec parses PANEL_ADDON_TRUSTED_KEYS and returns a configured SignatureVerifier.
// Returns (nil, nil) when spec is empty.
func NewVerifierFromSpec(spec string) (*addons.SignatureVerifier, error) {
	keys, err := ParseTrustedKeys(spec)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, nil
	}
	return addons.NewSignatureVerifier(keys)
}

// DefaultRuntimeDir returns a short runtime directory path under os.TempDir() that
// stays well below Linux's 108-byte Unix socket sun_path limit.
func DefaultRuntimeDir() string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("hp-addons-%d", os.Getpid()))
}

func parseInlineTrustedKeys(raw string) (map[string]ed25519.PublicKey, error) {
	out := make(map[string]ed25519.PublicKey)
	for _, part := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		keyID, b64, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("%w: invalid trusted key entry %q (expected keyId:base64PubKey)", addons.ErrInvalidSignature, entry)
		}
		keyID = strings.TrimSpace(keyID)
		if keyID == "" {
			return nil, fmt.Errorf("%w: empty key_id in trusted key list", addons.ErrInvalidSignature)
		}
		pub, err := decodeEd25519PublicKeyBase64(b64)
		if err != nil {
			return nil, fmt.Errorf("%w: key %q: %v", addons.ErrInvalidSignature, keyID, err)
		}
		out[keyID] = pub
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no trusted keys parsed", addons.ErrInvalidSignature)
	}
	return out, nil
}

func parseJSONTrustedKeys(raw []byte) (map[string]ed25519.PublicKey, error) {
	var rawMap map[string]string
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil, fmt.Errorf("%w: parse JSON trusted keys: %v", addons.ErrInvalidSignature, err)
	}
	if len(rawMap) == 0 {
		return nil, fmt.Errorf("%w: JSON trusted keys file is empty", addons.ErrInvalidSignature)
	}
	out := make(map[string]ed25519.PublicKey, len(rawMap))
	for keyID, b64 := range rawMap {
		keyID = strings.TrimSpace(keyID)
		if keyID == "" {
			return nil, fmt.Errorf("%w: empty key_id in JSON trusted keys", addons.ErrInvalidSignature)
		}
		pub, err := decodeEd25519PublicKeyBase64(b64)
		if err != nil {
			return nil, fmt.Errorf("%w: key %q: %v", addons.ErrInvalidSignature, keyID, err)
		}
		out[keyID] = pub
	}
	return out, nil
}

func parsePEMTrustedKeys(raw []byte, filename string) (map[string]ed25519.PublicKey, error) {
	out := make(map[string]ed25519.PublicKey)
	defaultID := strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename))
	if defaultID == "" {
		defaultID = "default"
	}
	rest := raw
	idx := 0
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		idx++
		var pub ed25519.PublicKey
		if len(block.Bytes) == ed25519.PublicKeySize {
			pub = ed25519.PublicKey(append([]byte(nil), block.Bytes...))
		} else {
			parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%w: parse PEM Ed25519 public key: %v", addons.ErrInvalidSignature, err)
			}
			edPub, ok := parsed.(ed25519.PublicKey)
			if !ok {
				return nil, fmt.Errorf("%w: PEM block is not an Ed25519 public key", addons.ErrInvalidSignature)
			}
			pub = edPub
		}
		keyID := strings.TrimSpace(block.Headers["Key-ID"])
		if keyID == "" {
			if idx == 1 {
				keyID = defaultID
			} else {
				keyID = fmt.Sprintf("%s-%d", defaultID, idx)
			}
		}
		out[keyID] = pub
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no PEM public key blocks found in %q", addons.ErrInvalidSignature, filename)
	}
	return out, nil
}

func decodeEd25519PublicKeyBase64(raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil && !strings.Contains(trimmed, "=") {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil {
		return nil, fmt.Errorf("base64 decode failed: %w", err)
	}
	if len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	// Also accept base64-encoded PKIX DER Ed25519 public key.
	if parsed, parseErr := x509.ParsePKIXPublicKey(decoded); parseErr == nil {
		if edPub, ok := parsed.(ed25519.PublicKey); ok {
			return edPub, nil
		}
	}
	return nil, fmt.Errorf("expected %d-byte Ed25519 public key, got %d bytes", ed25519.PublicKeySize, len(decoded))
}

func resolveBundleRoot(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", fmt.Errorf("%w: bundle directory must not be empty", addons.ErrInvalidManifest)
	}
	linfo, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("%w: stat bundle dir %q: %v", addons.ErrInvalidManifest, dir, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: bundle dir %q must not be a symlink", addons.ErrInvalidManifest, dir)
	}
	if !linfo.IsDir() {
		return "", fmt.Errorf("%w: bundle path %q is not a directory", addons.ErrInvalidManifest, dir)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%w: resolve bundle dir %q: %v", addons.ErrInvalidManifest, dir, err)
	}
	return resolved, nil
}

// resolveSafeBundleFile validates that relPath is a clean relative path contained strictly
// inside dirAbs with zero symlink hops or `..` traversal components.
func resolveSafeBundleFile(dirAbs, relPath string) (string, error) {
	relPath = strings.TrimSpace(relPath)
	if relPath == "" {
		return "", errors.New("path must not be empty")
	}
	if strings.HasPrefix(relPath, "/") || strings.Contains(relPath, "\\") || strings.ContainsAny(relPath, "\x00\r\n") {
		return "", fmt.Errorf("forbidden characters or absolute path %q", relPath)
	}
	cleanRel := filepath.Clean(relPath)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || filepath.IsAbs(cleanRel) {
		return "", fmt.Errorf("path traversal rejected for %q", relPath)
	}

	// Walk every path component under dirAbs using Lstat so no intermediate or leaf symlink can escape.
	parts := strings.Split(cleanRel, string(filepath.Separator))
	cur := dirAbs
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid path segment %q in %q", seg, relPath)
		}
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("symlink rejected inside bundle: %q", relPath)
		}
	}

	// Final containment verification after resolving symlinks.
	resolved, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(dirAbs, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("resolved path %q escapes bundle dir %q", resolved, dirAbs)
	}
	return resolved, nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds max size %d bytes", path, maxBytes)
	}
	return data, nil
}
