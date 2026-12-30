package access

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const (
	// DefaultProFTPDAuthUserFile is the managed ProFTPD virtual AuthUserFile path.
	DefaultProFTPDAuthUserFile = "/etc/hosting-panel/proftpd/ftpd.passwd"
	// DefaultProFTPDConfigPath is the managed ProFTPD drop-in TLS and access config path.
	DefaultProFTPDConfigPath = "/etc/proftpd/conf.d/50-hosting-panel-ftp.conf"
	// DefaultProFTPDTLSCertPath is the default TLS certificate file for Explicit FTPS.
	DefaultProFTPDTLSCertPath = "/etc/hosting-panel/proftpd/tls.crt"
	// DefaultProFTPDTLSKeyPath is the default TLS private key file for Explicit FTPS.
	DefaultProFTPDTLSKeyPath = "/etc/hosting-panel/proftpd/tls.key"
	// DefaultProFTPDTLSLogPath is the default ProFTPD TLS log file path.
	DefaultProFTPDTLSLogPath = "/var/log/proftpd/tls.log"
	// DefaultFTPPassivePortMin is the lower bound of the passive FTPS port range.
	DefaultFTPPassivePortMin = 49152
	// DefaultFTPPassivePortMax is the upper bound of the passive FTPS port range.
	DefaultFTPPassivePortMax = 65535
	// DefaultProFTPDService is the systemd service name for ProFTPD.
	DefaultProFTPDService = "proftpd"
	// DefaultFTPShell is the non-interactive shell assigned to all virtual FTP accounts.
	DefaultFTPShell = "/usr/sbin/nologin"
)

var (
	bcryptHashRe = regexp.MustCompile(`^\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$`)
	sha512HashRe = regexp.MustCompile(`^\$6\$(rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$`)
	hostnameRe   = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,253}$`)
	ssPIDRe      = regexp.MustCompile(`"([^"]+)",pid=([0-9]+)`)
)

// FTPUserConfig describes a virtual ProFTPD account mapped directly to an app's UID/GID.
type FTPUserConfig struct {
	Username     string   // Virtual FTP login username (validated).
	PasswordHash string   // Pre-hashed bcrypt ($2a$/$2b$/$2y$) or SHA-512-crypt ($6$) password hash.
	AppUser      string   // Owning app user label (e.g., app_<short_id>) stored in GECOS field.
	UID          int      // Exact app_<short_id> UID (must be > 0).
	GID          int      // Exact app_<short_id> GID (must be > 0).
	AppRoot      string   // Application root directory (absolute, safe).
	Subdir       string   // Optional relative subdirectory within AppRoot.
	ReadOnly     bool     // When true, emits a <Limit WRITE> DenyUser block.
	AllowedCIDRs []string // Optional IP CIDR allowlist for LOGIN.
}

// ProFTPDTLSConfig configures mandatory Explicit FTPS TLSv1.2/1.3 and passive port range.
type ProFTPDTLSConfig struct {
	CertFile       string
	KeyFile        string
	TLSLogFile     string
	PassivePortMin int
	PassivePortMax int
	MaxInstances   int
}

// ActiveSession represents a live FTP/FTPS/SSH/SFTP session parsed from host tools.
type ActiveSession struct {
	PID       int
	Username  string
	Protocol  string
	RemoteIP  string
	State     string
	StartedAt string
	TTY       string
}

// ProFTPDManager manages ProFTPD virtual AuthUserFile accounts, mandatory TLS config,
// FileZilla XML exports, and active session inspection/termination.
type ProFTPDManager struct {
	AuthUserFilePath string
	ConfigPath       string
	StagingDir       string
	ProFTPDBinary    string
	SystemctlBinary  string
	FTPWhoBinary     string
	WhoBinary        string
	SSBinary         string
	KillBinary       string
	ServiceName      string
	TLS              ProFTPDTLSConfig
	Runner           CommandRunner
}

// NewProFTPDManager creates a ProFTPDManager with mandatory TLS and safe defaults.
func NewProFTPDManager(runner CommandRunner) *ProFTPDManager {
	return &ProFTPDManager{
		AuthUserFilePath: DefaultProFTPDAuthUserFile,
		ConfigPath:       DefaultProFTPDConfigPath,
		ProFTPDBinary:    "proftpd",
		SystemctlBinary:  "systemctl",
		FTPWhoBinary:     "ftpwho",
		WhoBinary:        "who",
		SSBinary:         "ss",
		KillBinary:       "kill",
		ServiceName:      DefaultProFTPDService,
		TLS: ProFTPDTLSConfig{
			CertFile:       DefaultProFTPDTLSCertPath,
			KeyFile:        DefaultProFTPDTLSKeyPath,
			TLSLogFile:     DefaultProFTPDTLSLogPath,
			PassivePortMin: DefaultFTPPassivePortMin,
			PassivePortMax: DefaultFTPPassivePortMax,
			MaxInstances:   30,
		},
		Runner: runner,
	}
}

// HashFTPPassword hashes a plaintext password using bcrypt so plaintext passwords
// are never stored on disk.
func HashFTPPassword(plaintext string) (string, error) {
	return HashFTPPasswordWithCost(plaintext, bcrypt.DefaultCost)
}

// HashFTPPasswordWithCost hashes a plaintext password using bcrypt with the requested cost.
func HashFTPPasswordWithCost(plaintext string, cost int) (string, error) {
	if len(plaintext) < 8 {
		return "", fmt.Errorf("%w: password must be at least 8 bytes", ErrInvalidPassword)
	}
	if len(plaintext) > 72 {
		return "", fmt.Errorf("%w: bcrypt password must not exceed 72 bytes", ErrInvalidPassword)
	}
	if containsControlChar(plaintext) {
		return "", fmt.Errorf("%w: password contains forbidden control characters", ErrInvalidPassword)
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(plaintext), cost)
	if err != nil {
		return "", fmt.Errorf("%w: bcrypt hash failed: %v", ErrInvalidPassword, err)
	}
	return string(hashed), nil
}

// VerifyFTPPassword checks a plaintext password against a bcrypt hash.
func VerifyFTPPassword(hash, plaintext string) bool {
	if err := ValidatePasswordHash(hash); err != nil {
		return false
	}
	if !bcryptHashRe.MatchString(hash) {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plaintext)) == nil
}

// ValidatePasswordHash enforces that only bcrypt ($2a$/$2b$/$2y$) or SHA-512-crypt ($6$)
// password hashes are written to ftpd.passwd — never plaintext or weak digests.
func ValidatePasswordHash(hash string) error {
	if hash == "" || containsControlChar(hash) || strings.Contains(hash, ":") {
		return fmt.Errorf("%w: password hash is empty or contains forbidden characters", ErrInvalidPassword)
	}
	if bcryptHashRe.MatchString(hash) || sha512HashRe.MatchString(hash) {
		return nil
	}
	return fmt.Errorf("%w: password must be a valid bcrypt ($2a$/$2b$/$2y$) or SHA-512-crypt ($6$) hash", ErrInvalidPassword)
}

type normalizedFTPUser struct {
	cfg          FTPUserConfig
	gecos        string
	homeDir      string
	allowedCIDRs []string
}

func normalizeFTPUsers(users []FTPUserConfig) ([]normalizedFTPUser, error) {
	seen := make(map[string]struct{}, len(users))
	out := make([]normalizedFTPUser, 0, len(users))

	for _, u := range users {
		if err := ValidateUsername(u.Username); err != nil {
			return nil, err
		}
		if _, dup := seen[u.Username]; dup {
			return nil, fmt.Errorf("%w: duplicate FTP user %q", ErrInvalidConfig, u.Username)
		}
		seen[u.Username] = struct{}{}

		if err := ValidatePasswordHash(u.PasswordHash); err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}
		if u.UID <= 0 || u.GID <= 0 {
			return nil, fmt.Errorf("%w: user %q must map to non-root UID (%d) and GID (%d) > 0", ErrInvalidConfig, u.Username, u.UID, u.GID)
		}

		homeDir, err := ResolveWithinRoot(u.AppRoot, u.Subdir)
		if err != nil {
			return nil, fmt.Errorf("user %q home: %w", u.Username, err)
		}
		if strings.Contains(homeDir, ":") {
			return nil, fmt.Errorf("%w: user %q home path %q cannot contain ':'", ErrInvalidPath, u.Username, homeDir)
		}

		gecos := u.AppUser
		if gecos == "" {
			gecos = fmt.Sprintf("app_%d", u.UID)
		} else {
			if err := ValidateUsername(gecos); err != nil {
				return nil, fmt.Errorf("user %q AppUser: %w", u.Username, err)
			}
		}

		cidrs, err := ValidateCIDRs(u.AllowedCIDRs)
		if err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}

		out = append(out, normalizedFTPUser{
			cfg:          u,
			gecos:        gecos,
			homeDir:      homeDir,
			allowedCIDRs: cidrs,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].cfg.Username < out[j].cfg.Username
	})
	return out, nil
}

// RenderAuthUserFile validates all virtual FTP users and renders a deterministic
// ProFTPD AuthUserFile (`ftpd.passwd`) with zero plaintext passwords.
func (m *ProFTPDManager) RenderAuthUserFile(users []FTPUserConfig) (string, error) {
	normalized, err := normalizeFTPUsers(users)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	for _, nu := range normalized {
		b.WriteString(nu.cfg.Username)
		b.WriteByte(':')
		b.WriteString(nu.cfg.PasswordHash)
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(nu.cfg.UID))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(nu.cfg.GID))
		b.WriteByte(':')
		b.WriteString(nu.gecos)
		b.WriteByte(':')
		b.WriteString(nu.homeDir)
		b.WriteByte(':')
		b.WriteString(DefaultFTPShell)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// RenderConfig renders the deterministic ProFTPD configuration snippet enforcing
// AuthUserFile virtual auth, DefaultRoot ~, mandatory Explicit FTPS TLSv1.2/1.3,
// passive ports 49152-65535, per-user read-only <Limit WRITE> blocks, and CIDR allowlists.
func (m *ProFTPDManager) RenderConfig(users []FTPUserConfig) (string, error) {
	normalized, err := normalizeFTPUsers(users)
	if err != nil {
		return "", err
	}

	authFile := m.AuthUserFilePath
	if authFile == "" {
		authFile = DefaultProFTPDAuthUserFile
	}
	if err := ValidateDirectivePath(authFile); err != nil {
		return "", fmt.Errorf("AuthUserFilePath: %w", err)
	}

	tlsCfg := m.TLS
	if tlsCfg.CertFile == "" {
		tlsCfg.CertFile = DefaultProFTPDTLSCertPath
	}
	if tlsCfg.KeyFile == "" {
		tlsCfg.KeyFile = DefaultProFTPDTLSKeyPath
	}
	if tlsCfg.TLSLogFile == "" {
		tlsCfg.TLSLogFile = DefaultProFTPDTLSLogPath
	}
	if tlsCfg.PassivePortMin == 0 {
		tlsCfg.PassivePortMin = DefaultFTPPassivePortMin
	}
	if tlsCfg.PassivePortMax == 0 {
		tlsCfg.PassivePortMax = DefaultFTPPassivePortMax
	}
	if tlsCfg.MaxInstances == 0 {
		tlsCfg.MaxInstances = 30
	}

	if err := ValidateDirectivePath(tlsCfg.CertFile); err != nil {
		return "", fmt.Errorf("TLS.CertFile: %w", err)
	}
	if err := ValidateDirectivePath(tlsCfg.KeyFile); err != nil {
		return "", fmt.Errorf("TLS.KeyFile: %w", err)
	}
	if err := ValidateDirectivePath(tlsCfg.TLSLogFile); err != nil {
		return "", fmt.Errorf("TLS.TLSLogFile: %w", err)
	}
	if tlsCfg.PassivePortMin < 1024 || tlsCfg.PassivePortMax > 65535 || tlsCfg.PassivePortMin > tlsCfg.PassivePortMax {
		return "", fmt.Errorf("%w: invalid passive port range %d-%d", ErrInvalidConfig, tlsCfg.PassivePortMin, tlsCfg.PassivePortMax)
	}
	if tlsCfg.MaxInstances < 1 {
		return "", fmt.Errorf("%w: MaxInstances must be >= 1", ErrInvalidConfig)
	}

	var b strings.Builder
	b.WriteString("# Managed by hosting-panel node-agent. Do not edit manually.\n")
	b.WriteString("AuthOrder mod_auth_file.c\n")
	b.WriteString("AuthUserFile ")
	b.WriteString(filepath.Clean(authFile))
	b.WriteByte('\n')
	b.WriteString("RequireValidShell off\n")
	b.WriteString("DefaultRoot ~\n")
	b.WriteString("AllowOverwrite on\n")
	b.WriteString("Umask 027 027\n")
	b.WriteString("MaxInstances ")
	b.WriteString(strconv.Itoa(tlsCfg.MaxInstances))
	b.WriteByte('\n')
	b.WriteString("PassivePorts ")
	b.WriteString(strconv.Itoa(tlsCfg.PassivePortMin))
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(tlsCfg.PassivePortMax))
	b.WriteByte('\n')
	b.WriteByte('\n')

	b.WriteString("<IfModule mod_tls.c>\n")
	b.WriteString("    TLSEngine on\n")
	b.WriteString("    TLSLog ")
	b.WriteString(filepath.Clean(tlsCfg.TLSLogFile))
	b.WriteByte('\n')
	b.WriteString("    TLSProtocol TLSv1.2 TLSv1.3\n")
	b.WriteString("    TLSRequired on\n")
	b.WriteString("    TLSRSACertificateFile ")
	b.WriteString(filepath.Clean(tlsCfg.CertFile))
	b.WriteByte('\n')
	b.WriteString("    TLSRSACertificateKeyFile ")
	b.WriteString(filepath.Clean(tlsCfg.KeyFile))
	b.WriteByte('\n')
	b.WriteString("    TLSOptions NoSessionReuseRequired NoCertRequest\n")
	b.WriteString("    TLSVerifyClient off\n")
	b.WriteString("    TLSRenegotiate none\n")
	b.WriteString("</IfModule>\n")

	// Group read-only virtual users by home directory so mixed read-only/read-write
	// accounts sharing an application root remain cleanly isolated.
	roByDir := make(map[string][]string)
	for _, nu := range normalized {
		if nu.cfg.ReadOnly {
			roByDir[nu.homeDir] = append(roByDir[nu.homeDir], nu.cfg.Username)
		}
	}
	if len(roByDir) > 0 {
		dirs := make([]string, 0, len(roByDir))
		for d := range roByDir {
			dirs = append(dirs, d)
		}
		sort.Strings(dirs)
		for _, d := range dirs {
			roUsers := roByDir[d]
			sort.Strings(roUsers)
			b.WriteByte('\n')
			b.WriteString("<Directory ")
			b.WriteString(d)
			b.WriteString(">\n")
			b.WriteString("    <Limit WRITE>\n")
			for _, u := range roUsers {
				b.WriteString("        DenyUser ")
				b.WriteString(u)
				b.WriteByte('\n')
			}
			b.WriteString("    </Limit>\n")
			b.WriteString("</Directory>\n")
		}
	}

	// Optional per-user IP CIDR allowlists.
	for _, nu := range normalized {
		if len(nu.allowedCIDRs) == 0 {
			continue
		}
		b.WriteByte('\n')
		b.WriteString("<IfUser ")
		b.WriteString(nu.cfg.Username)
		b.WriteString(">\n")
		b.WriteString("    <Limit LOGIN>\n")
		b.WriteString("        Order allow,deny\n")
		for _, cidr := range nu.allowedCIDRs {
			b.WriteString("        Allow from ")
			b.WriteString(cidr)
			b.WriteByte('\n')
		}
		b.WriteString("        Deny from all\n")
		b.WriteString("    </Limit>\n")
		b.WriteString("</IfUser>\n")
	}

	return b.String(), nil
}

// Apply renders both AuthUserFile and ProFTPD config, stages them atomically,
// validates the staged config using `proftpd -t -c <staged>`, promotes both files
// atomically, and reloads ProFTPD via systemctl. On validation failure, both staged
// files are discarded and existing live files remain untouched.
func (m *ProFTPDManager) Apply(ctx context.Context, users []FTPUserConfig) error {
	if ctx == nil {
		ctx = context.Background()
	}

	authFilePath := m.AuthUserFilePath
	if authFilePath == "" {
		authFilePath = DefaultProFTPDAuthUserFile
	}
	if err := ValidateAbsPath(authFilePath); err != nil {
		return fmt.Errorf("AuthUserFilePath: %w", err)
	}

	configPath := m.ConfigPath
	if configPath == "" {
		configPath = DefaultProFTPDConfigPath
	}
	if err := ValidateAbsPath(configPath); err != nil {
		return fmt.Errorf("ConfigPath: %w", err)
	}

	passwdContent, err := m.RenderAuthUserFile(users)
	if err != nil {
		return err
	}
	confContent, err := m.RenderConfig(users)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(authFilePath), 0o750); err != nil {
		return fmt.Errorf("create proftpd auth dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return fmt.Errorf("create proftpd config dir: %w", err)
	}

	passwdStageDir := filepath.Dir(authFilePath)
	confStageDir := filepath.Dir(configPath)
	if m.StagingDir != "" {
		if err := ValidateAbsPath(m.StagingDir); err != nil {
			return fmt.Errorf("StagingDir: %w", err)
		}
		if err := os.MkdirAll(m.StagingDir, 0o750); err != nil {
			return fmt.Errorf("create proftpd staging dir: %w", err)
		}
		passwdStageDir = m.StagingDir
		confStageDir = m.StagingDir
	}

	stagedPasswd, err := writeStagedFile(passwdStageDir, ".ftpd.passwd-*.tmp", []byte(passwdContent), 0o600, nil, -1, -1)
	if err != nil {
		return fmt.Errorf("write staged ftpd.passwd: %w", err)
	}
	cleanupPasswd := true
	defer func() {
		if cleanupPasswd {
			_ = os.Remove(stagedPasswd)
		}
	}()

	stagedConf, err := writeStagedFile(confStageDir, ".proftpd-*.conf.tmp", []byte(confContent), 0o640, nil, -1, -1)
	if err != nil {
		return fmt.Errorf("write staged proftpd config: %w", err)
	}
	cleanupConf := true
	defer func() {
		if cleanupConf {
			_ = os.Remove(stagedConf)
		}
	}()

	if m.Runner != nil {
		proftpdBin := m.ProFTPDBinary
		if proftpdBin == "" {
			proftpdBin = "proftpd"
		}
		out, verr := m.Runner.Run(ctx, proftpdBin, "-t", "-c", stagedConf)
		if verr != nil {
			detail := strings.TrimSpace(string(out))
			if detail != "" {
				return fmt.Errorf("%w: proftpd -t failed (%s): %v", ErrValidationFailed, detail, verr)
			}
			return fmt.Errorf("%w: proftpd -t failed: %v", ErrValidationFailed, verr)
		}
	}

	if err := promoteFileAtomic(stagedPasswd, authFilePath, 0o600); err != nil {
		return fmt.Errorf("atomic promote ftpd.passwd: %w", err)
	}
	cleanupPasswd = false

	if err := promoteFileAtomic(stagedConf, configPath, 0o640); err != nil {
		return fmt.Errorf("atomic promote proftpd config: %w", err)
	}
	cleanupConf = false

	if m.Runner != nil {
		systemctlBin := m.SystemctlBinary
		if systemctlBin == "" {
			systemctlBin = "systemctl"
		}
		svc := m.ServiceName
		if svc == "" {
			svc = DefaultProFTPDService
		}
		out, rerr := m.Runner.Run(ctx, systemctlBin, "reload", svc)
		if rerr != nil {
			detail := strings.TrimSpace(string(out))
			if detail != "" {
				return fmt.Errorf("systemctl reload %s (%s): %w", svc, detail, rerr)
			}
			return fmt.Errorf("systemctl reload %s: %w", svc, rerr)
		}
	}
	return nil
}

type fileZillaExport struct {
	XMLName  xml.Name         `xml:"FileZilla3"`
	Version  string           `xml:"version,attr"`
	Platform string           `xml:"platform,attr"`
	Servers  fileZillaServers `xml:"Servers"`
}

type fileZillaServers struct {
	Server fileZillaServer `xml:"Server"`
}

// Note: Intentionally omits any <Pass> field so plaintext passwords can never be serialized.
type fileZillaServer struct {
	Host                string `xml:"Host"`
	Port                int    `xml:"Port"`
	Protocol            int    `xml:"Protocol"`
	Type                int    `xml:"Type"`
	User                string `xml:"User"`
	Logontype           int    `xml:"Logontype"`
	PasvMode            string `xml:"PasvMode,omitempty"`
	EncodingType        string `xml:"EncodingType"`
	BypassProxy         int    `xml:"BypassProxy"`
	Name                string `xml:"Name"`
	RemoteDir           string `xml:"RemoteDir,omitempty"`
	SyncBrowsing        int    `xml:"SyncBrowsing"`
	DirectoryComparison int    `xml:"DirectoryComparison"`
}

// GenerateFileZillaXML generates a clean FileZilla 3 Site Manager XML document
// using Logontype=2 (Ask for password) and NEVER embedding plaintext passwords.
// Supported protocols: "ftpes" / "ftps" / "ftps-explicit" (Explicit FTPS, code 4),
// "ftps-implicit" (Implicit FTPS, code 3), and "sftp" (SSH SFTP, code 1).
// Plain unencrypted "ftp" is rejected.
func GenerateFileZillaXML(host string, port int, username, protocol, remoteDir string) (string, error) {
	if host == "" || host != strings.TrimSpace(host) || containsControlChar(host) || !hostnameRe.MatchString(host) {
		return "", fmt.Errorf("%w: invalid host %q", ErrInvalidConfig, host)
	}
	if err := ValidateUsername(username); err != nil {
		return "", err
	}

	protoLower := strings.ToLower(strings.TrimSpace(protocol))
	var (
		protoCode   int
		defaultPort int
		pasvMode    string
	)
	switch protoLower {
	case "ftpes", "ftps", "ftps-explicit", "ftp-tls":
		protoCode = 4 // Require explicit FTP over TLS
		defaultPort = 21
		pasvMode = "MODE_PASSIVE"
	case "ftps-implicit":
		protoCode = 3 // Require implicit FTP over TLS
		defaultPort = 990
		pasvMode = "MODE_PASSIVE"
	case "sftp":
		protoCode = 1 // SFTP - SSH File Transfer Protocol
		defaultPort = 22
	default:
		return "", fmt.Errorf("%w: unsupported or insecure protocol %q (use ftpes, ftps, ftps-implicit, or sftp)", ErrInvalidConfig, protocol)
	}

	if port == 0 {
		port = defaultPort
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("%w: port %d out of range 1..65535", ErrInvalidConfig, port)
	}

	normRemoteDir := ""
	if remoteDir != "" {
		sub, err := ValidateSubpath(remoteDir)
		if err != nil {
			return "", fmt.Errorf("remoteDir: %w", err)
		}
		if sub == "" {
			normRemoteDir = "/"
		} else {
			normRemoteDir = "/" + sub
		}
	}

	doc := fileZillaExport{
		Version:  "3.67.0",
		Platform: "*nix",
		Servers: fileZillaServers{
			Server: fileZillaServer{
				Host:                host,
				Port:                port,
				Protocol:            protoCode,
				Type:                0,
				User:                username,
				Logontype:           2, // Ask for password — never store plaintext credentials.
				PasvMode:            pasvMode,
				EncodingType:        "Auto",
				BypassProxy:         0,
				Name:                fmt.Sprintf("%s@%s", username, host),
				RemoteDir:           normRemoteDir,
				SyncBrowsing:        0,
				DirectoryComparison: 0,
			},
		},
	}

	encoded, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal FileZilla XML: %w", err)
	}
	return xml.Header + string(encoded) + "\n", nil
}

// GenerateFileZillaXML delegates to the package-level GenerateFileZillaXML helper.
func (m *ProFTPDManager) GenerateFileZillaXML(host string, port int, username, protocol, remoteDir string) (string, error) {
	return GenerateFileZillaXML(host, port, username, protocol, remoteDir)
}

// ListActiveSessions queries active FTP/FTPS sessions via `ftpwho -v` (falling back
// to `ss -tnp` filtered to proftpd if `ftpwho` fails) using the injectable CommandRunner.
func (m *ProFTPDManager) ListActiveSessions(ctx context.Context) ([]ActiveSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return nil, fmt.Errorf("%w: CommandRunner is required for ListActiveSessions", ErrInvalidConfig)
	}

	ftpwhoBin := m.FTPWhoBinary
	if ftpwhoBin == "" {
		ftpwhoBin = "ftpwho"
	}
	out, err := m.Runner.Run(ctx, ftpwhoBin, "-v")
	if err == nil {
		return ParseFTPWhoOutput(out), nil
	}

	ssBin := m.SSBinary
	if ssBin == "" {
		ssBin = "ss"
	}
	ssOut, ssErr := m.Runner.Run(ctx, ssBin, "-tnp")
	if ssErr != nil {
		return nil, fmt.Errorf("list active sessions: ftpwho (%v); ss fallback (%v)", err, ssErr)
	}

	all := ParseSSOutput(ssOut)
	filtered := make([]ActiveSession, 0, len(all))
	for _, s := range all {
		if s.Protocol == "ftps" || s.Protocol == "ftp" {
			filtered = append(filtered, s)
		}
	}
	return filtered, nil
}

// ListActiveSSHSessions queries active SSH/SFTP sessions via `who -u` and `ss -tnp`
// using the injectable CommandRunner.
func (m *ProFTPDManager) ListActiveSSHSessions(ctx context.Context) ([]ActiveSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return nil, fmt.Errorf("%w: CommandRunner is required for ListActiveSSHSessions", ErrInvalidConfig)
	}

	whoBin := m.WhoBinary
	if whoBin == "" {
		whoBin = "who"
	}
	out, err := m.Runner.Run(ctx, whoBin, "-u")
	if err == nil {
		return ParseWhoOutput(out), nil
	}

	ssBin := m.SSBinary
	if ssBin == "" {
		ssBin = "ss"
	}
	ssOut, ssErr := m.Runner.Run(ctx, ssBin, "-tnp")
	if ssErr != nil {
		return nil, fmt.Errorf("list ssh sessions: who (%v); ss fallback (%v)", err, ssErr)
	}
	all := ParseSSOutput(ssOut)
	filtered := make([]ActiveSession, 0, len(all))
	for _, s := range all {
		if s.Protocol == "ssh" || s.Protocol == "sftp" {
			filtered = append(filtered, s)
		}
	}
	return filtered, nil
}

// KickSession terminates an active session PID via `kill -TERM <pid>` using argv-only execution.
// Refuses PID <= 1 and the current process PID to prevent system-wide or self-termination.
func (m *ProFTPDManager) KickSession(ctx context.Context, pid int) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if pid <= 1 || pid == os.Getpid() {
		return fmt.Errorf("%w: refusing to signal invalid or protected PID %d", ErrInvalidConfig, pid)
	}
	if m.Runner == nil {
		return fmt.Errorf("%w: CommandRunner is required for KickSession", ErrInvalidConfig)
	}

	killBin := m.KillBinary
	if killBin == "" {
		killBin = "kill"
	}
	out, err := m.Runner.Run(ctx, killBin, "-TERM", strconv.Itoa(pid))
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("kick session pid %d (%s): %w", pid, detail, err)
		}
		return fmt.Errorf("kick session pid %d: %w", pid, err)
	}
	return nil
}

// ParseFTPWhoOutput parses both standard `ftpwho` and verbose `ftpwho -v` output.
func ParseFTPWhoOutput(raw []byte) []ActiveSession {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	sessions := make([]ActiveSession, 0)

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Indented metadata lines from `ftpwho -v` belong to the previous session entry.
		if (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) && len(sessions) > 0 {
			cur := &sessions[len(sessions)-1]
			lower := strings.ToLower(trimmed)
			switch {
			case strings.HasPrefix(lower, "client:"):
				val := strings.TrimSpace(trimmed[len("client:"):])
				if idx := strings.IndexByte(val, '['); idx >= 0 {
					if end := strings.IndexByte(val[idx+1:], ']'); end >= 0 {
						cur.RemoteIP = strings.TrimSpace(val[idx+1 : idx+1+end])
					}
				} else if fields := strings.Fields(val); len(fields) > 0 {
					cur.RemoteIP = fields[0]
				}
			case strings.HasPrefix(lower, "protocol:"):
				val := strings.ToLower(strings.TrimSpace(trimmed[len("protocol:"):]))
				if val != "" {
					cur.Protocol = val
				}
			}
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}

		username := fields[1]
		state := fields[len(fields)-1]
		started := ""
		if openIdx := strings.IndexByte(trimmed, '['); openIdx >= 0 {
			if closeIdx := strings.IndexByte(trimmed[openIdx+1:], ']'); closeIdx >= 0 {
				started = strings.TrimSpace(trimmed[openIdx+1 : openIdx+1+closeIdx])
				after := strings.TrimSpace(trimmed[openIdx+1+closeIdx+1:])
				if after != "" {
					state = after
				}
			}
		}

		sessions = append(sessions, ActiveSession{
			PID:       pid,
			Username:  username,
			Protocol:  "ftps",
			State:     state,
			StartedAt: started,
		})
	}
	return sessions
}

// ParseWhoOutput parses Linux `who` and `who -u` session lines.
func ParseWhoOutput(raw []byte) []ActiveSession {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	sessions := make([]ActiveSession, 0)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		sess := ActiveSession{
			Username: fields[0],
			TTY:      fields[1],
			Protocol: "ssh",
			State:    "active",
		}
		if len(fields) >= 4 {
			sess.StartedAt = fields[2] + " " + fields[3]
		}

		// Extract remote host/IP inside trailing parentheses: (203.0.113.10)
		if openIdx := strings.LastIndexByte(line, '('); openIdx >= 0 {
			if closeIdx := strings.LastIndexByte(line, ')'); closeIdx > openIdx {
				sess.RemoteIP = strings.TrimSpace(line[openIdx+1 : closeIdx])
			}
		}

		// In `who -u`, a numeric PID appears after the idle column before "(remote)".
		for _, tok := range fields[4:] {
			if strings.HasPrefix(tok, "(") {
				break
			}
			if pid, err := strconv.Atoi(tok); err == nil && pid > 0 {
				sess.PID = pid
				break
			}
		}

		sessions = append(sessions, sess)
	}
	return sessions
}

// ParseSSOutput parses `ss -tnp` TCP socket listings into ActiveSession entries.
func ParseSSOutput(raw []byte) []ActiveSession {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	sessions := make([]ActiveSession, 0)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "State") || strings.HasPrefix(line, "Netid") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}

		state := fields[0]
		localAddr := fields[3]
		peerAddr := fields[4]

		_, localPort, err := splitHostPortLenient(localAddr)
		if err != nil {
			continue
		}
		remoteIP, _, err := splitHostPortLenient(peerAddr)
		if err != nil {
			continue
		}

		procName := ""
		pid := 0
		if matches := ssPIDRe.FindStringSubmatch(line); len(matches) == 3 {
			procName = strings.ToLower(matches[1])
			if parsedPID, perr := strconv.Atoi(matches[2]); perr == nil && parsedPID > 0 {
				pid = parsedPID
			}
		}

		proto := ""
		switch {
		case strings.Contains(procName, "proftpd") || localPort == "21" || localPort == "990":
			proto = "ftps"
		case strings.Contains(procName, "sftp"):
			proto = "sftp"
		case strings.Contains(procName, "sshd") || localPort == "22":
			proto = "ssh"
		default:
			proto = procName
		}

		sessions = append(sessions, ActiveSession{
			PID:      pid,
			Protocol: proto,
			RemoteIP: remoteIP,
			State:    state,
		})
	}
	return sessions
}

func splitHostPortLenient(addr string) (string, string, error) {
	var host, port string
	if h, p, err := net.SplitHostPort(addr); err == nil {
		host, port = h, p
	} else {
		idx := strings.LastIndexByte(addr, ':')
		if idx <= 0 || idx >= len(addr)-1 {
			return "", "", fmt.Errorf("invalid address %q", addr)
		}
		host = strings.Trim(addr[:idx], "[]")
		port = addr[idx+1:]
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	return host, port, nil
}
