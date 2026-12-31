package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons/rpc"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const defaultHTTPTimeout = 15 * time.Second

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "panel-addon: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("subcommand required")
	}

	sub := strings.TrimSpace(args[0])
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	case "keygen":
		return cmdKeygen(rest, stdout)
	case "sign":
		return cmdSign(rest, stdout)
	case "verify":
		return cmdVerify(rest, stdout)
	case "install":
		return cmdInstall(rest, stdout)
	case "list":
		return cmdList(rest, stdout)
	case "enable":
		return cmdToggle(rest, "enable", stdout)
	case "disable":
		return cmdToggle(rest, "disable", stdout)
	case "uninstall":
		return cmdUninstall(rest, stdout)
	case "scaffold":
		return cmdScaffold(rest, stdout)
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage: panel-addon <command> [flags]

Commands:
  keygen     Generate an Ed25519 addon signing keypair
  sign       Compute binary SHA-256 and Ed25519-sign an addon bundle directory
  verify     Verify a Tier-2 addon bundle's Ed25519 signature and binary SHA-256
  install    Verify and install a Tier-2 addon bundle into PANEL_ADDONS_DIR
  list       List installed addons (on disk via --addons-dir or live via --api)
  enable     Enable an addon on a running panel-server via API
  disable    Disable an addon on a running panel-server via API
  uninstall  Uninstall an addon via API and/or remove its bundle from PANEL_ADDONS_DIR
  scaffold   Scaffold a runnable Tier-2 Go addon skeleton using pkg/sdk/addonrpc`)
}

func cmdKeygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outDir := fs.String("out-dir", ".", "Directory where <key-id>.key and <key-id>.pub are written")
	keyID := fs.String("key-id", "panel-addon-key", "Signing key identifier")
	jsonOut := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	id := strings.TrimSpace(*keyID)
	if id == "" || strings.ContainsAny(id, "/\\:\r\n\t ") {
		return fmt.Errorf("invalid --key-id %q", *keyID)
	}
	dir := strings.TrimSpace(*outDir)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create out-dir %q: %w", dir, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	privB64 := base64.StdEncoding.EncodeToString(priv)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	privPath := filepath.Join(dir, id+".key")
	pubPath := filepath.Join(dir, id+".pub")
	if err := os.WriteFile(privPath, []byte(privB64+"\n"), 0o600); err != nil {
		return fmt.Errorf("write private key %q: %w", privPath, err)
	}
	if err := os.WriteFile(pubPath, []byte(pubB64+"\n"), 0o644); err != nil {
		return fmt.Errorf("write public key %q: %w", pubPath, err)
	}

	trustedSpec := id + ":" + pubB64
	if *jsonOut {
		return writePrettyJSON(stdout, map[string]string{
			"key_id":           id,
			"private_key_path": privPath,
			"public_key_path":  pubPath,
			"public_key_b64":   pubB64,
			"trusted_keys":     trustedSpec,
		})
	}
	_, _ = fmt.Fprintf(stdout, "key_id=%s\nprivate_key=%s\npublic_key=%s\nPANEL_ADDON_TRUSTED_KEYS=%s\n", id, privPath, pubPath, trustedSpec)
	return nil
}

func cmdSign(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "Addon bundle directory containing addon.json and executable binary")
	keyFile := fs.String("key", "", "Path to Ed25519 private key file (base64 or PKCS8 PEM)")
	keyID := fs.String("key-id", "", "Signing key identifier")
	binaryRel := fs.String("binary", "", "Optional relative binary filename to auto-generate addon.json via `<binary> --manifest` if addon.json does not exist")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*dir) == "" {
		return errors.New("sign: --dir is required")
	}
	if strings.TrimSpace(*keyFile) == "" {
		return errors.New("sign: --key is required")
	}
	if strings.TrimSpace(*keyID) == "" {
		return errors.New("sign: --key-id is required")
	}

	priv, err := loadEd25519PrivateKey(*keyFile)
	if err != nil {
		return err
	}

	manifestPath := filepath.Join(*dir, rpc.BundleManifestFile)
	if _, statErr := os.Stat(manifestPath); errors.Is(statErr, os.ErrNotExist) {
		if strings.TrimSpace(*binaryRel) == "" {
			return fmt.Errorf("sign: %s not found in %q (pass --binary <name> to auto-generate from `<binary> --manifest`)", rpc.BundleManifestFile, *dir)
		}
		if err := generateBundleManifestFromBinary(*dir, strings.TrimSpace(*binaryRel)); err != nil {
			return err
		}
	}

	signed, err := rpc.SignBundle(*dir, priv, strings.TrimSpace(*keyID))
	if err != nil {
		return err
	}

	return writePrettyJSON(stdout, map[string]any{
		"signed":        true,
		"id":            signed.ID,
		"version":       signed.Version,
		"binary":        signed.Binary,
		"binary_sha256": signed.BinarySHA256,
		"key_id":        signed.KeyID,
		"signature":     signed.Signature,
		"signed_at":     signed.SignedAt,
	})
}

func cmdVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "Addon bundle directory to verify")
	trustedSpec := fs.String("trusted-keys", os.Getenv("PANEL_ADDON_TRUSTED_KEYS"), "Trusted public keys spec (keyId:base64PubKey list or JSON/PEM path)")
	allowUnsigned := fs.Bool("allow-unsigned", false, "Allow unsigned bundles (development only)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*dir) == "" {
		return errors.New("verify: --dir is required")
	}

	verifier, err := rpc.NewVerifierFromSpec(*trustedSpec)
	if err != nil {
		return err
	}

	verified, err := rpc.VerifyBundle(*dir, verifier, *allowUnsigned)
	if err != nil {
		return err
	}

	return writePrettyJSON(stdout, map[string]any{
		"verified":      true,
		"id":            verified.Manifest.ID,
		"name":          verified.Manifest.Name,
		"version":       verified.Manifest.Version,
		"tier":          verified.Manifest.Tier,
		"binary":        verified.Manifest.Binary,
		"binary_sha256": verified.Manifest.BinarySHA256,
		"key_id":        verified.Manifest.KeyID,
	})
}

func cmdInstall(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	srcDir := fs.String("src", "", "Source addon bundle directory")
	addonsDir := fs.String("addons-dir", os.Getenv("PANEL_ADDONS_DIR"), "Target PANEL_ADDONS_DIR directory")
	trustedSpec := fs.String("trusted-keys", os.Getenv("PANEL_ADDON_TRUSTED_KEYS"), "Trusted public keys spec")
	allowUnsigned := fs.Bool("allow-unsigned", false, "Allow unsigned bundles (development only)")
	force := fs.Bool("force", false, "Overwrite existing installed addon directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*srcDir) == "" {
		return errors.New("install: --src is required")
	}
	if strings.TrimSpace(*addonsDir) == "" {
		return errors.New("install: --addons-dir (or PANEL_ADDONS_DIR) is required")
	}

	verifier, err := rpc.NewVerifierFromSpec(*trustedSpec)
	if err != nil {
		return err
	}

	// Verify bundle fail-closed BEFORE copying any bytes into PANEL_ADDONS_DIR.
	verified, err := rpc.VerifyBundle(*srcDir, verifier, *allowUnsigned)
	if err != nil {
		return fmt.Errorf("install verification failed: %w", err)
	}

	if err := os.MkdirAll(*addonsDir, 0o755); err != nil {
		return fmt.Errorf("create addons dir %q: %w", *addonsDir, err)
	}

	dstDir := filepath.Join(*addonsDir, verified.Manifest.ID)
	if _, err := os.Lstat(dstDir); err == nil {
		if !*force {
			return fmt.Errorf("install: addon %q already exists at %q (pass --force to overwrite)", verified.Manifest.ID, dstDir)
		}
		if err := os.RemoveAll(dstDir); err != nil {
			return fmt.Errorf("remove existing addon dir %q: %w", dstDir, err)
		}
	}

	stageDir, err := os.MkdirTemp(*addonsDir, ".install-"+verified.Manifest.ID+"-*")
	if err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := copyBundleDirNoSymlinks(verified.Dir, stageDir); err != nil {
		return fmt.Errorf("stage bundle files: %w", err)
	}
	// Re-verify staged copy before atomic rename into final directory.
	if _, err := rpc.VerifyBundle(stageDir, verifier, *allowUnsigned); err != nil {
		return fmt.Errorf("staged bundle re-verification failed: %w", err)
	}
	if err := os.Chmod(stageDir, 0o755); err != nil {
		return fmt.Errorf("chmod staged dir: %w", err)
	}
	if err := os.Rename(stageDir, dstDir); err != nil {
		return fmt.Errorf("install rename to %q: %w", dstDir, err)
	}
	cleanupStage = false

	return writePrettyJSON(stdout, map[string]any{
		"installed":     true,
		"id":            verified.Manifest.ID,
		"version":       verified.Manifest.Version,
		"path":          dstDir,
		"binary_sha256": verified.Manifest.BinarySHA256,
		"key_id":        verified.Manifest.KeyID,
	})
}

func cmdList(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	addonsDir := fs.String("addons-dir", os.Getenv("PANEL_ADDONS_DIR"), "Local PANEL_ADDONS_DIR directory to scan")
	apiURL := fs.String("api", os.Getenv("PANEL_API_URL"), "Panel API base URL (e.g. http://127.0.0.1:8080)")
	token := fs.String("token", os.Getenv("PANEL_API_TOKEN"), "Bearer API token for --api")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*apiURL) != "" {
		body, err := doPanelAPIRequest(http.MethodGet, *apiURL, "/api/v1/addons", *token)
		if err != nil {
			return err
		}
		_, _ = stdout.Write(body)
		if len(body) == 0 || body[len(body)-1] != '\n' {
			_, _ = stdout.Write([]byte("\n"))
		}
		return nil
	}

	dir := strings.TrimSpace(*addonsDir)
	if dir == "" {
		return errors.New("list: provide --addons-dir (or PANEL_ADDONS_DIR) or --api (or PANEL_API_URL)")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return writePrettyJSON(stdout, map[string]any{"addons": []any{}})
		}
		return fmt.Errorf("read addons dir %q: %w", dir, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	type diskItem struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Tier    string `json:"tier"`
		Binary  string `json:"binary"`
		Signed  bool   `json:"signed"`
		KeyID   string `json:"key_id,omitempty"`
		Path    string `json:"path"`
	}
	items := make([]diskItem, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		subDir := filepath.Join(dir, e.Name())
		raw, readErr := os.ReadFile(filepath.Join(subDir, rpc.BundleManifestFile))
		if readErr != nil {
			continue
		}
		var b rpc.BundleManifest
		if json.Unmarshal(raw, &b) != nil {
			continue
		}
		items = append(items, diskItem{
			ID:      b.ID,
			Name:    b.Name,
			Version: b.Version,
			Tier:    string(b.Tier),
			Binary:  b.Binary,
			Signed:  b.Signature != "" && b.KeyID != "",
			KeyID:   b.KeyID,
			Path:    subDir,
		})
	}
	return writePrettyJSON(stdout, map[string]any{"addons": items})
}

func cmdToggle(args []string, action string, stdout io.Writer) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	id := fs.String("id", "", "Addon ID")
	apiURL := fs.String("api", os.Getenv("PANEL_API_URL"), "Panel API base URL")
	token := fs.String("token", os.Getenv("PANEL_API_TOKEN"), "Bearer API token")
	if err := fs.Parse(args); err != nil {
		return err
	}

	addonID := strings.TrimSpace(*id)
	if !sdk.IsValidAddonID(addonID) {
		return fmt.Errorf("%s: invalid --id %q", action, *id)
	}
	if strings.TrimSpace(*apiURL) == "" {
		return fmt.Errorf("%s: --api (or PANEL_API_URL) is required", action)
	}

	body, err := doPanelAPIRequest(http.MethodPost, *apiURL, "/api/v1/addons/"+addonID+"/"+action, *token)
	if err != nil {
		return err
	}
	_, _ = stdout.Write(body)
	if len(body) == 0 || body[len(body)-1] != '\n' {
		_, _ = stdout.Write([]byte("\n"))
	}
	return nil
}

func cmdUninstall(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	id := fs.String("id", "", "Addon ID")
	addonsDir := fs.String("addons-dir", os.Getenv("PANEL_ADDONS_DIR"), "Local PANEL_ADDONS_DIR directory")
	apiURL := fs.String("api", os.Getenv("PANEL_API_URL"), "Panel API base URL")
	token := fs.String("token", os.Getenv("PANEL_API_TOKEN"), "Bearer API token")
	if err := fs.Parse(args); err != nil {
		return err
	}

	addonID := strings.TrimSpace(*id)
	if !sdk.IsValidAddonID(addonID) {
		return fmt.Errorf("uninstall: invalid --id %q", *id)
	}

	hasAPI := strings.TrimSpace(*apiURL) != ""
	hasDir := strings.TrimSpace(*addonsDir) != ""
	if !hasAPI && !hasDir {
		return errors.New("uninstall: provide --api and/or --addons-dir")
	}

	result := map[string]any{
		"uninstalled": true,
		"id":          addonID,
	}
	if hasAPI {
		if _, err := doPanelAPIRequest(http.MethodDelete, *apiURL, "/api/v1/addons/"+addonID, *token); err != nil {
			return err
		}
		result["api_removed"] = true
	}
	if hasDir {
		target := filepath.Join(*addonsDir, addonID)
		info, err := os.Lstat(target)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat %q: %w", target, err)
		}
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to remove symlink %q", target)
			}
			if err := os.RemoveAll(target); err != nil {
				return fmt.Errorf("remove %q: %w", target, err)
			}
			result["disk_removed"] = true
		} else {
			result["disk_removed"] = false
		}
	}

	return writePrettyJSON(stdout, result)
}

func cmdScaffold(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("scaffold", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	id := fs.String("id", "", "Addon ID (lowercase alphanumeric + hyphens, 2..48 chars)")
	name := fs.String("name", "", "Human-readable display name")
	outDir := fs.String("out", "", "Output directory (defaults to ./<id>)")
	author := fs.String("author", "Hosting Panel Developer", "Author name")
	withDB := fs.Bool("with-db", false, "Declare an isolated addon_<slug> PostgreSQL schema")
	if err := fs.Parse(args); err != nil {
		return err
	}

	addonID := strings.TrimSpace(*id)
	if !sdk.IsValidAddonID(addonID) {
		return fmt.Errorf("scaffold: invalid --id %q (must match ^[a-z0-9][a-z0-9-]{1,47}$)", *id)
	}
	displayName := strings.TrimSpace(*name)
	if displayName == "" {
		displayName = titleCaseSlug(addonID)
	}
	dir := strings.TrimSpace(*outDir)
	if dir == "" {
		dir = filepath.Join(".", addonID)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create scaffold dir %q: %w", dir, err)
	}

	var dbSchema string
	if *withDB {
		var err error
		dbSchema, err = sdk.ExpectedDBSchemaName(addonID)
		if err != nil {
			return err
		}
	}
	permRead := "addon:" + addonID + ":read"
	binName := "addon-" + addonID

	manifest := rpc.BundleManifest{
		ID:             addonID,
		Name:           displayName,
		Version:        "0.1.0",
		Tier:           sdk.TierOutOfProcess,
		Description:    displayName + " Tier-2 out-of-process Hosting Panel addon",
		Author:         strings.TrimSpace(*author),
		MinCoreVersion: "1.0.0",
		Binary:         binName,
		Capabilities: sdk.CapabilitySpec{
			DBSchema:    dbSchema,
			Permissions: []string{permRead},
			Routes:      []string{"GET /status"},
			UISlots:     []sdk.UISlotID{sdk.SlotDashboardWidgets},
			CgroupLimits: &sdk.CgroupLimits{
				CPUQuotaPercent: 50,
				MemoryMaxMB:     256,
				TasksMax:        64,
			},
		},
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	manifestBytes = append(manifestBytes, '\n')

	mainGo := renderScaffoldMainGo(addonID, displayName, strings.TrimSpace(*author), dbSchema, permRead)
	testGo := renderScaffoldTestGo(addonID)
	readme := renderScaffoldReadme(addonID, displayName, binName)

	files := map[string]string{
		rpc.BundleManifestFile: string(manifestBytes),
		"main.go":              mainGo,
		"addon_test.go":        testGo,
		"README.md":            readme,
	}
	for filename, content := range files {
		p := filepath.Join(dir, filename)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return fmt.Errorf("write %q: %w", p, err)
		}
	}

	return writePrettyJSON(stdout, map[string]any{
		"scaffolded": true,
		"id":         addonID,
		"name":       displayName,
		"dir":        dir,
		"files":      []string{"addon.json", "main.go", "addon_test.go", "README.md"},
	})
}

func generateBundleManifestFromBinary(dir, binaryRel string) error {
	if strings.HasPrefix(binaryRel, "/") || strings.Contains(binaryRel, "..") || strings.Contains(binaryRel, "\\") {
		return fmt.Errorf("sign: invalid relative --binary path %q", binaryRel)
	}
	binPath := filepath.Join(dir, filepath.Clean(binaryRel))
	info, err := os.Lstat(binPath)
	if err != nil {
		return fmt.Errorf("sign: stat binary %q: %w", binPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("sign: binary %q must be a regular file", binPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "--manifest")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("sign: run %s --manifest: %w", binPath, err)
	}
	var m sdk.AddonManifest
	if err := json.Unmarshal(out, &m); err != nil {
		return fmt.Errorf("sign: parse --manifest JSON from %s: %w", binPath, err)
	}
	if m.Tier == "" {
		m.Tier = sdk.TierOutOfProcess
	}
	bundle := rpc.BundleManifest{
		ID:             m.ID,
		Name:           m.Name,
		Version:        m.Version,
		Tier:           m.Tier,
		Description:    m.Description,
		Author:         m.Author,
		MinCoreVersion: m.MinCoreVersion,
		Dependencies:   m.Dependencies,
		Capabilities:   m.Capabilities,
		Binary:         filepath.Clean(binaryRel),
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(filepath.Join(dir, rpc.BundleManifestFile), raw, 0o644)
}

func loadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %q: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("decode PEM private key %q: invalid PEM", path)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS8 Ed25519 private key %q: %w", path, err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PEM key %q is not an Ed25519 private key", path)
		}
		return priv, nil
	}

	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil && !strings.Contains(trimmed, "=") {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil {
		return nil, fmt.Errorf("decode base64 private key %q: %w", path, err)
	}
	if len(decoded) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(decoded), nil
	}
	if len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key %q decoded to %d bytes (expected %d or %d)", path, len(decoded), ed25519.PrivateKeySize, ed25519.SeedSize)
	}
	return ed25519.PrivateKey(decoded), nil
}

func copyBundleDirNoSymlinks(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to copy symlink %q", path)
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dstRoot, rel)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to copy symlink %q", path)
		}
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to copy non-regular file %q", path)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, copyErr := io.Copy(out, in); copyErr != nil {
			_ = out.Close()
			return copyErr
		}
		return out.Close()
	})
}

func doPanelAPIRequest(method, baseURL, path, bearerToken string) ([]byte, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(baseURL), "/") + path)
	if err != nil {
		return nil, fmt.Errorf("invalid API URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported API URL scheme %q", u.Scheme)
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if tok := strings.TrimSpace(bearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := (&http.Client{Timeout: defaultHTTPTimeout}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, u.String(), err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read API response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s returned %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return bytes.TrimSpace(body), nil
}

func writePrettyJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func titleCaseSlug(slug string) string {
	parts := strings.Split(slug, "-")
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

func renderScaffoldMainGo(id, name, author, dbSchema, permRead string) string {
	dbLine := ""
	if dbSchema != "" {
		dbLine = fmt.Sprintf("\n\t\t\tDBSchema:    %q,", dbSchema)
	}
	return fmt.Sprintf(`package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
)

type Addon struct {
	mu      sync.RWMutex
	started bool
	host    sdk.HostServices
}

func NewAddon() *Addon { return &Addon{} }

func (a *Addon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             %q,
		Name:           %q,
		Version:        "0.1.0",
		Tier:           sdk.TierOutOfProcess,
		Description:    %q,
		Author:         %q,
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{%s
			Permissions: []string{%q},
			Routes:      []string{"GET /status"},
			UISlots:     []sdk.UISlotID{sdk.SlotDashboardWidgets},
			CgroupLimits: &sdk.CgroupLimits{
				CPUQuotaPercent: 50,
				MemoryMaxMB:     256,
				TasksMax:        64,
			},
		},
	}
}

func (a *Addon) Init(_ context.Context, host sdk.HostServices) error {
	a.mu.Lock()
	a.host = host
	a.mu.Unlock()
	return nil
}

func (a *Addon) Start(_ context.Context) error {
	a.mu.Lock()
	a.started = true
	a.mu.Unlock()
	return nil
}

func (a *Addon) Stop(_ context.Context) error {
	a.mu.Lock()
	a.started = false
	a.mu.Unlock()
	return nil
}

func (a *Addon) Health(_ context.Context) sdk.HealthStatus {
	a.mu.RLock()
	running := a.started
	a.mu.RUnlock()
	if !running {
		return sdk.HealthStatus{State: sdk.HealthDegraded, Message: "stopped", CheckedAt: time.Now().UTC()}
	}
	return sdk.HealthStatus{State: sdk.HealthHealthy, Message: "ok", CheckedAt: time.Now().UTC()}
}

func (a *Addon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:             http.MethodGet,
			Path:               "/status",
			RequiredPermission: %q,
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"addon_id": %q,
					"status":   "healthy",
				})
			},
		},
	}
}

func (a *Addon) SyncHooks() []sdk.SyncHookSpec               { return nil }
func (a *Addon) AsyncEvents() []sdk.AsyncEventSpec           { return nil }
func (a *Addon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }

func (a *Addon) UISlots() []sdk.UISlotContribution {
	return []sdk.UISlotContribution{
		{
			ID:                 %q,
			Slot:               sdk.SlotDashboardWidgets,
			Title:              %q,
			Icon:               "puzzle",
			Order:              50,
			RequiredPermission: %q,
			Schema: map[string]any{
				"kind":        "card",
				"title":       %q,
				"description": "Tier-2 out-of-process addon widget",
				"stats": []map[string]any{
					{"label": "Status", "value": "Healthy", "status": "healthy"},
				},
			},
		},
	}
}

func main() {
	if err := addonrpc.RunMain(NewAddon()); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %%v\n", err)
		os.Exit(1)
	}
}
`, id, name, name+" Tier-2 out-of-process Hosting Panel addon", author, dbLine, permRead, permRead, id, id+"-widget", name, permRead, name, id)
}

func renderScaffoldTestGo(id string) string {
	return fmt.Sprintf(`package main

import (
	"testing"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/conformance"
)

func TestAddonConformance(t *testing.T) {
	conformance.RunAddonConformanceSuite(t, func() sdk.Addon {
		return NewAddon()
	})
}
`)
}

func renderScaffoldReadme(id, name, binName string) string {
	return fmt.Sprintf(`# %s (`+"`%s`"+`)

Tier-2 out-of-process Hosting Panel addon built with `+"`pkg/sdk`"+` and `+"`pkg/sdk/addonrpc`"+`.

## Build, Sign, Verify & Install

`+"```bash"+`
go build -o ./%s .
panel-addon keygen --out-dir ./keys --key-id dev-2026
panel-addon sign --dir . --key ./keys/dev-2026.key --key-id dev-2026
panel-addon verify --dir . --trusted-keys "dev-2026:$(cat ./keys/dev-2026.pub)"
panel-addon install --src . --addons-dir /var/lib/hosting-panel/addons --trusted-keys "dev-2026:$(cat ./keys/dev-2026.pub)"
`+"```"+`
`, name, id, binName)
}
