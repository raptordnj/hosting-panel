package server

import (
	"path"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/files"
)

const (
	maxJailRelPathBytes  = 4096
	maxJailSegmentBytes  = 255
	forbiddenSecretsPref = "/etc/platform/secrets"
)

func isForbiddenSecretsRef(p string) bool {
	if p == "" {
		return false
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	if strings.Contains(norm, forbiddenSecretsPref) {
		return true
	}
	cleaned := path.Clean("/" + norm)
	return cleaned == forbiddenSecretsPref || strings.HasPrefix(cleaned, forbiddenSecretsPref+"/")
}

// ValidateJailRelPath strictly validates a relative path inside an app jail.
// It rejects NUL/control bytes, backslashes, ".." segments, /etc/platform/secrets references,
// and oversized paths/segments. If requireNonRoot is true, root paths ("", "/", ".") are rejected.
func ValidateJailRelPath(relPath string, requireNonRoot bool) error {
	if len(relPath) > maxJailRelPathBytes {
		return invalidArg("invalid rel_path: exceeds maximum length %d", maxJailRelPathBytes)
	}
	if hasControlChars(relPath) {
		return invalidArg("invalid rel_path %q: contains NUL or control character", relPath)
	}
	if strings.Contains(relPath, "\\") {
		return invalidArg("invalid rel_path %q: backslash is forbidden", relPath)
	}
	if isForbiddenSecretsRef(relPath) {
		return invalidArg("invalid rel_path %q: access to %s is forbidden", relPath, forbiddenSecretsPref)
	}
	segments := strings.Split(relPath, "/")
	nonEmpty := 0
	for _, seg := range segments {
		if seg == ".." {
			return invalidArg("invalid rel_path %q: parent traversal \"..\" is forbidden", relPath)
		}
		if seg == "" || seg == "." {
			continue
		}
		if len(seg) > maxJailSegmentBytes {
			return invalidArg("invalid rel_path: segment exceeds %d bytes", maxJailSegmentBytes)
		}
		nonEmpty++
	}
	if requireNonRoot && nonEmpty == 0 {
		return invalidArg("rel_path must not be empty or jail root")
	}
	return nil
}

func validateSafeFileMode(mode uint32, allowZero bool) error {
	if mode == 0 {
		if allowZero {
			return nil
		}
		return invalidArg("mode must be a non-zero POSIX permission in 0001..0777")
	}
	if mode&uint32(files.ForbiddenModeMask) != 0 || mode&^0o777 != 0 {
		return invalidArg("invalid mode %#o: special (setuid/setgid/sticky) or non-permission bits are forbidden", mode)
	}
	return nil
}

// --- File Manager RPC Validators (15-26) ---

func ValidateListDirectoryRequest(req *agentv1.ListDirectoryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	return ValidateJailRelPath(req.GetRelPath(), false)
}

func ValidateStatEntryRequest(req *agentv1.StatEntryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	return ValidateJailRelPath(req.GetRelPath(), false)
}

func ValidateReadFileRequest(req *agentv1.ReadFileRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetRelPath(), true); err != nil {
		return err
	}
	if req.GetMaxBytes() < 0 {
		return invalidArg("max_bytes must be non-negative")
	}
	if req.GetOffset() < 0 {
		return invalidArg("offset must be non-negative")
	}
	return nil
}

func ValidateWriteFileAtomicRequest(req *agentv1.WriteFileAtomicRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetRelPath(), true); err != nil {
		return err
	}
	if err := validateSafeFileMode(req.GetMode(), true); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if req.GetExpectedSha256() != "" && !reSHA256Hex.MatchString(req.GetExpectedSha256()) {
		return invalidArg("invalid expected_sha256")
	}
	return nil
}

func ValidateCreateEntryRequest(req *agentv1.CreateEntryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetRelPath(), true); err != nil {
		return err
	}
	if err := validateSafeFileMode(req.GetMode(), true); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	return nil
}

func ValidateMoveEntryRequest(req *agentv1.MoveEntryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetSrcRelPath(), true); err != nil {
		return err
	}
	return ValidateJailRelPath(req.GetDstRelPath(), true)
}

func ValidateCopyEntryRequest(req *agentv1.CopyEntryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetSrcRelPath(), true); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetDstRelPath(), true); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	return nil
}

func ValidateDeleteEntriesRequest(req *agentv1.DeleteEntriesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if len(req.GetRelPaths()) == 0 {
		return invalidArg("rel_paths must not be empty")
	}
	for _, p := range req.GetRelPaths() {
		if err := ValidateJailRelPath(p, true); err != nil {
			return err
		}
	}
	return nil
}

func ValidateChmodEntriesRequest(req *agentv1.ChmodEntriesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if len(req.GetRelPaths()) == 0 {
		return invalidArg("rel_paths must not be empty")
	}
	for _, p := range req.GetRelPaths() {
		if err := ValidateJailRelPath(p, true); err != nil {
			return err
		}
	}
	return validateSafeFileMode(req.GetMode(), false)
}

func ValidateCompressEntriesRequest(req *agentv1.CompressEntriesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if len(req.GetRelPaths()) == 0 {
		return invalidArg("rel_paths must not be empty")
	}
	for _, p := range req.GetRelPaths() {
		if err := ValidateJailRelPath(p, false); err != nil {
			return err
		}
	}
	if err := ValidateJailRelPath(req.GetDstArchiveRelPath(), true); err != nil {
		return err
	}
	switch req.GetFormat() {
	case agentv1.ArchiveFormat_ARCHIVE_FORMAT_ZIP,
		agentv1.ArchiveFormat_ARCHIVE_FORMAT_TAR_GZ:
	default:
		return invalidArg("invalid archive format %v", req.GetFormat())
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	return nil
}

func ValidateExtractArchiveFileRequest(req *agentv1.ExtractArchiveFileRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetArchiveRelPath(), true); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetDstDirRelPath(), false); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if req.GetMaxTotalBytes() < 0 {
		return invalidArg("max_total_bytes must be non-negative")
	}
	return nil
}

func ValidateSearchFilesRequest(req *agentv1.SearchFilesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetRelPath(), false); err != nil {
		return err
	}
	if strings.TrimSpace(req.GetQuery()) == "" {
		return invalidArg("query must not be empty")
	}
	if hasControlChars(req.GetQuery()) {
		return invalidArg("query contains forbidden control characters")
	}
	if req.GetMaxResults() < 0 {
		return invalidArg("max_results must be non-negative")
	}
	return nil
}
