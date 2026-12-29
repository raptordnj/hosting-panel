package orchestrator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
)

type storedPayloadEnvelope struct {
	Version     int             `json:"_v,omitempty"`
	ZoneID      string          `json:"zone_id,omitempty"`
	SubzoneID   *string         `json:"subzone_id,omitempty"`
	SubmittedBy string          `json:"submitted_by,omitempty"`
	Payload     json.RawMessage `json:"payload,omitempty"`
}

// unwrapPayloadEnvelope transparently extracts the inner payload from a
// workflows/repo storedPayloadEnvelope ({"_v":1,...,"payload":{...}}) while
// passing flat JSON payloads through unchanged.
func unwrapPayloadEnvelope(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []byte("{}"), nil
	}
	var env storedPayloadEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, err
	}
	if env.Version == 1 {
		inner := bytes.TrimSpace(env.Payload)
		if len(inner) == 0 || bytes.Equal(inner, []byte("null")) {
			return []byte("{}"), nil
		}
		return inner, nil
	}
	return trimmed, nil
}

func extractEnvelopeSubmittedBy(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var env storedPayloadEnvelope
	if err := json.Unmarshal(trimmed, &env); err == nil && env.Version == 1 {
		return strings.TrimSpace(env.SubmittedBy)
	}
	return ""
}

type deployRequestAliases struct {
	CommitSHA      string `json:"commit_sha"`
	ArtifactBlobID string `json:"artifact_blob_id"`
	ArtifactType   string `json:"artifact_type"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	BinaryName     string `json:"binary_name"`
}

func parseReleaseSourceType(raw string) (agentv1.ReleaseSourceType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "unspecified", "release_source_type_unspecified":
		return agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_UNSPECIFIED, nil
	case "git", "release_source_type_git":
		return agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT, nil
	case "archive", "tar", "tar.gz", "tgz", "zip", "release_source_type_archive":
		return agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE, nil
	case "binary", "bin", "release_source_type_binary":
		return agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BINARY, nil
	case "blob", "release_source_type_blob":
		return agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB, nil
	default:
		return agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_UNSPECIFIED,
			fmt.Errorf("%w: unsupported artifact_type %q", ErrValidation, raw)
	}
}

func inferSourceTypeFromName(name string) agentv1.ReleaseSourceType {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasSuffix(lower, ".tar.gz"),
		strings.HasSuffix(lower, ".tgz"),
		strings.HasSuffix(lower, ".tar"),
		strings.HasSuffix(lower, ".zip"):
		return agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE
	default:
		return agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB
	}
}

func decodeDeployPayload(wf Workflow) (DeployPayload, error) {
	inner, err := unwrapPayloadEnvelope(wf.PayloadJSON)
	if err != nil {
		return DeployPayload{}, err
	}

	var payload DeployPayload
	if err := json.Unmarshal(inner, &payload); err != nil {
		return DeployPayload{}, err
	}

	var aliases deployRequestAliases
	if err := json.Unmarshal(inner, &aliases); err != nil {
		return DeployPayload{}, err
	}

	if payload.GitCommitSHA == "" && strings.TrimSpace(aliases.CommitSHA) != "" {
		payload.GitCommitSHA = strings.TrimSpace(aliases.CommitSHA)
	}
	if aliases.ArtifactBlobID != "" {
		if err := storage.ValidateKey(aliases.ArtifactBlobID); err != nil {
			return DeployPayload{}, fmt.Errorf("%w: invalid artifact_blob_id %q: %v", ErrValidation, aliases.ArtifactBlobID, err)
		}
		if payload.BlobKey == "" {
			payload.BlobKey = aliases.ArtifactBlobID
		}
	}
	if payload.ExpectedSHA256 == "" && strings.TrimSpace(aliases.ArtifactSHA256) != "" {
		payload.ExpectedSHA256 = strings.TrimSpace(aliases.ArtifactSHA256)
	}
	if payload.BinaryName == "" && strings.TrimSpace(aliases.BinaryName) != "" {
		payload.BinaryName = strings.TrimSpace(aliases.BinaryName)
	}
	if payload.SourceType == agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_UNSPECIFIED && strings.TrimSpace(aliases.ArtifactType) != "" {
		st, err := parseReleaseSourceType(aliases.ArtifactType)
		if err != nil {
			return DeployPayload{}, err
		}
		payload.SourceType = st
	}

	// Fill workflow-level defaults when absent in payload JSON.
	if payload.AppID == "" && strings.TrimSpace(wf.AppID) != "" {
		payload.AppID = strings.TrimSpace(wf.AppID)
	}
	if payload.TargetNodeID == "" && strings.TrimSpace(wf.NodeID) != "" {
		payload.TargetNodeID = strings.TrimSpace(wf.NodeID)
	}
	if payload.BuildNodeID == "" && strings.TrimSpace(wf.BuildNodeID) != "" {
		payload.BuildNodeID = strings.TrimSpace(wf.BuildNodeID)
	}

	return payload, nil
}

func finalizeDeployPayload(p DeployPayload) (DeployPayload, error) {
	if p.BlobKey != "" {
		if err := storage.ValidateKey(p.BlobKey); err != nil {
			return DeployPayload{}, fmt.Errorf("%w: invalid blob_key %q: %v", ErrValidation, p.BlobKey, err)
		}
	}
	if bin := strings.TrimSpace(p.BinaryName); bin != "" {
		if bin == "." || bin == ".." || strings.Contains(bin, "..") ||
			strings.ContainsAny(bin, "/\\\x00\n\r \t;\"'`$|&<>") ||
			filepath.Base(bin) != bin {
			return DeployPayload{}, fmt.Errorf("%w: invalid binary_name %q", ErrValidation, p.BinaryName)
		}
		p.BinaryName = bin
		if p.SourceType == agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_UNSPECIFIED {
			p.SourceType = agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BINARY
		}
		if p.ArtifactPath == "" && (p.BlobKey != "" || len(p.InlineArtifact) > 0) {
			p.ArtifactPath = "/" + bin
		}
	}

	if p.SourceType == agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_UNSPECIFIED {
		switch {
		case strings.TrimSpace(p.GitURL) != "":
			p.SourceType = agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT
		case p.BlobKey != "":
			p.SourceType = inferSourceTypeFromName(p.BlobKey)
		case p.ArtifactPath != "":
			p.SourceType = inferSourceTypeFromName(p.ArtifactPath)
		case len(p.InlineArtifact) > 0:
			p.SourceType = agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB
		}
	}

	if p.MigrationPolicy == "" {
		p.MigrationPolicy = MigrationPolicyManualOnly
	} else if norm, err := NormalizeMigrationPolicy(p.MigrationPolicy); err == nil {
		p.MigrationPolicy = norm
	}

	return p, nil
}

func decodeRollbackPayload(wf Workflow) (RollbackPayload, error) {
	inner, err := unwrapPayloadEnvelope(wf.PayloadJSON)
	if err != nil {
		return RollbackPayload{}, err
	}

	var payload RollbackPayload
	if err := json.Unmarshal(inner, &payload); err != nil {
		return RollbackPayload{}, err
	}

	if payload.AppID == "" && strings.TrimSpace(wf.AppID) != "" {
		payload.AppID = strings.TrimSpace(wf.AppID)
	}
	if payload.TargetNodeID == "" && strings.TrimSpace(wf.NodeID) != "" {
		payload.TargetNodeID = strings.TrimSpace(wf.NodeID)
	}
	if payload.ShortID == "" && payload.AppID != "" {
		payload.ShortID = DeriveShortID(payload.AppID)
	}

	return payload, nil
}
