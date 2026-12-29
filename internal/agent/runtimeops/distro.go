package runtimeops

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"
)

// OSRelease captures host Linux distribution metadata parsed from /etc/os-release.
type OSRelease struct {
	ID         string
	VersionID  string
	PrettyName string
	Arch       string
}

// PackageManager identifies a supported Linux system package manager binary.
type PackageManager string

const (
	PkgApt PackageManager = "apt-get"
	PkgDnf PackageManager = "dnf"
)

var (
	// ErrInvalidOSRelease indicates /etc/os-release content could not be parsed safely.
	ErrInvalidOSRelease = errors.New("runtimeops: invalid os-release")
	// ErrUnsupportedDistro indicates the detected Linux distribution/version is unsupported.
	ErrUnsupportedDistro = errors.New("runtimeops: unsupported linux distribution")
	// ErrUnsupportedPackageManager indicates an unknown PackageManager value.
	ErrUnsupportedPackageManager = errors.New("runtimeops: unsupported package manager")
	// ErrInvalidPackageName indicates a package name failed strict allowlist validation.
	ErrInvalidPackageName = errors.New("runtimeops: invalid package name")
	// ErrEmptyPackageList indicates no packages were supplied for installation.
	ErrEmptyPackageList = errors.New("runtimeops: package list must not be empty")

	pkgNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`)
)

// ReadOSReleaseFile reads and parses an os-release file (defaulting to /etc/os-release).
func ReadOSReleaseFile(path string) (OSRelease, error) {
	if strings.TrimSpace(path) == "" {
		path = "/etc/os-release"
	}
	f, err := os.Open(path)
	if err != nil {
		return OSRelease{}, fmt.Errorf("read os-release %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	return ParseOSRelease(f)
}

// ParseOSRelease parses key=value pairs from an os-release(5) stream.
func ParseOSRelease(r io.Reader) (OSRelease, error) {
	if r == nil {
		return OSRelease{}, fmt.Errorf("%w: nil reader", ErrInvalidOSRelease)
	}

	var out OSRelease
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, rawVal, ok := strings.Cut(line, "=")
		if !ok {
			return OSRelease{}, fmt.Errorf("%w: malformed line %q", ErrInvalidOSRelease, line)
		}
		key = strings.TrimSpace(key)
		val := unquoteOSReleaseValue(strings.TrimSpace(rawVal))

		switch key {
		case "ID":
			out.ID = strings.ToLower(strings.TrimSpace(val))
		case "VERSION_ID":
			out.VersionID = strings.TrimSpace(val)
		case "PRETTY_NAME":
			out.PrettyName = strings.TrimSpace(val)
		case "ARCH":
			out.Arch = strings.ToLower(strings.TrimSpace(val))
		}
	}
	if err := scanner.Err(); err != nil {
		return OSRelease{}, fmt.Errorf("%w: %v", ErrInvalidOSRelease, err)
	}
	if out.ID == "" {
		return OSRelease{}, fmt.Errorf("%w: missing ID field", ErrInvalidOSRelease)
	}
	if out.Arch == "" {
		out.Arch = runtime.GOARCH
	}
	return out, nil
}

func unquoteOSReleaseValue(raw string) string {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		inner := raw[1 : len(raw)-1]
		replacer := strings.NewReplacer(
			`\"`, `"`,
			`\\`, `\`,
			`\$`, `$`,
			"\\`", "`",
		)
		return replacer.Replace(inner)
	}
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return raw[1 : len(raw)-1]
	}
	return raw
}

// DetectPackageManager maps supported target Linux distros (Ubuntu 22.04/24.04,
// Debian 12, Rocky Linux 9) to their native package manager, failing closed otherwise.
func DetectPackageManager(info OSRelease) (PackageManager, error) {
	id := strings.ToLower(strings.TrimSpace(info.ID))
	ver := strings.TrimSpace(info.VersionID)

	switch id {
	case "ubuntu":
		if ver == "22.04" || strings.HasPrefix(ver, "22.04.") ||
			ver == "24.04" || strings.HasPrefix(ver, "24.04.") ||
			ver == "26.04" || strings.HasPrefix(ver, "26.04.") {
			return PkgApt, nil
		}
	case "debian":
		if ver == "12" || strings.HasPrefix(ver, "12.") ||
			ver == "13" || strings.HasPrefix(ver, "13.") {
			return PkgApt, nil
		}
	case "rocky", "almalinux", "rhel":
		if ver == "9" || strings.HasPrefix(ver, "9.") ||
			ver == "10" || strings.HasPrefix(ver, "10.") {
			return PkgDnf, nil
		}
	}

	return "", fmt.Errorf("%w: id=%q version=%q", ErrUnsupportedDistro, info.ID, info.VersionID)
}

// ValidatePackageName enforces a strict allowlist on system package names to prevent
// flag injection or shell metacharacter smuggling.
func ValidatePackageName(name string) error {
	if !pkgNameRe.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidPackageName, name)
	}
	return nil
}

// PackageInstallArgs constructs strictly argv-only arguments for installing pkgs
// with the specified PackageManager, rejecting empty lists and unsafe package names.
func PackageInstallArgs(pm PackageManager, pkgs []string) ([]string, error) {
	if len(pkgs) == 0 {
		return nil, ErrEmptyPackageList
	}

	validated := make([]string, len(pkgs))
	for i, p := range pkgs {
		if err := ValidatePackageName(p); err != nil {
			return nil, err
		}
		validated[i] = p
	}

	switch pm {
	case PkgApt:
		args := make([]string, 0, 5+len(validated))
		args = append(args, "-y", "-o", "Dpkg::Options::=--force-confdef", "install", "--")
		args = append(args, validated...)
		return args, nil
	case PkgDnf:
		args := make([]string, 0, 3+len(validated))
		args = append(args, "-y", "install", "--")
		args = append(args, validated...)
		return args, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedPackageManager, pm)
	}
}
