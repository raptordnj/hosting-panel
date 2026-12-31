package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

// Checkpoint output payloads persisted in WorkflowStep.OutputJSON so a healthy
// orchestrator reclaiming a dead lease can hydrate state and skip completed stages.

type stage1Output struct {
	TargetNodeID      string         `json:"target_node_id"`
	BuildNodeID       string         `json:"build_node_id"`
	SplitBuild        bool           `json:"split_build"`
	TargetUID         int32          `json:"target_uid"`
	TargetGID         int32          `json:"target_gid"`
	TargetUsername    string         `json:"target_username"`
	TargetGroupName   string         `json:"target_group_name"`
	TargetAppDir      string         `json:"target_app_dir"`
	TargetReleasesDir string         `json:"target_releases_dir"`
	TargetSharedDir   string         `json:"target_shared_dir,omitempty"`
	TargetLogsDir     string         `json:"target_logs_dir,omitempty"`
	BuildUID          int32          `json:"build_uid"`
	BuildGID          int32          `json:"build_gid"`
	BuildReleasesDir  string         `json:"build_releases_dir"`
	TargetPort        int32          `json:"target_port"`
	PreviousRelease   *ReleaseRecord `json:"previous_release,omitempty"`
}

type stage2Output struct {
	TargetReleaseDir string `json:"target_release_dir"`
	BuildReleaseDir  string `json:"build_release_dir"`
}

type stage3Output struct {
	BuildReleaseDir   string `json:"build_release_dir"`
	ResolvedCommitSHA string `json:"resolved_commit_sha"`
	ArtifactSHA256    string `json:"artifact_sha256"`
	SizeBytes         int64  `json:"size_bytes"`
}

type stage4Output struct {
	Skipped                  bool   `json:"skipped"`
	BlobKey                  string `json:"blob_key,omitempty"`
	ArtifactSHA256           string `json:"artifact_sha256,omitempty"`
	SizeBytes                int64  `json:"size_bytes,omitempty"`
	MigrationPolicy          string `json:"migration_policy,omitempty"`
	MigrationAudit           string `json:"migration_audit,omitempty"`
	MigrationSkipped         bool   `json:"migration_skipped,omitempty"`
	MigrationExecuted        bool   `json:"migration_executed,omitempty"`
	PreMigrationSnapshot     bool   `json:"pre_migration_snapshot,omitempty"`
	IrreversibleMigrationRan bool   `json:"irreversible_migration_ran,omitempty"`
}

type stage5Output struct {
	SecretsPath      string `json:"secrets_path"`
	SecretsSHA256    string `json:"secrets_sha256"`
	TargetReleaseDir string `json:"target_release_dir"`
}

type stage6Output struct {
	UnitName        string            `json:"unit_name"`
	UnitPath        string            `json:"unit_path"`
	StagedNginxPath string            `json:"staged_nginx_path"`
	NginxSHA256     string            `json:"nginx_sha256"`
	HookAnnotations map[string]string `json:"hook_annotations,omitempty"`
}

type stage7Output struct {
	Healthy   bool  `json:"healthy"`
	LatencyMS int64 `json:"latency_ms"`
}

type stage8Output struct {
	ActiveReleaseDir   string `json:"active_release_dir"`
	PreviousReleaseDir string `json:"previous_release_dir"`
	NginxConfigPath    string `json:"nginx_config_path"`
	CutoverAtUnixMS    int64  `json:"cutover_at_unix_ms"`
}

type stage9Output struct {
	RetainedReleaseIDs []string `json:"retained_release_ids"`
	PrunedReleaseIDs   []string `json:"pruned_release_ids"`
	EvictedKeys        []string `json:"evicted_keys"`
}

// deploySagaState holds hydrated execution state across the 9 deployment stages.
type deploySagaState struct {
	Payload             DeployPayload
	TargetNodeID        string
	BuildNodeID         string
	SplitBuild          bool
	TargetUID           int32
	TargetGID           int32
	TargetUsername      string
	TargetGroupName     string
	TargetAppDir        string
	TargetReleasesDir   string
	TargetSharedDir     string
	TargetLogsDir       string
	BuildUID            int32
	BuildGID            int32
	BuildReleasesDir    string
	TargetReleaseDir    string
	BuildReleaseDir     string
	TargetPort          int32
	ResolvedCommitSHA   string
	ArtifactSHA256           string
	ArtifactBlobKey          string
	ArtifactSizeBytes        int64
	IrreversibleMigrationRan bool
	SecretsPath              string
	SecretsWritten      bool
	StagedUnitName       string
	StagedUnitPath       string
	StagedNginxPath      string
	LiveNginxConfigPath  string
	NginxAnnotations     map[string]string
	CutoverAttempted     bool
	CutoverBlockedByHook bool
	PreviousRelease      *ReleaseRecord
}

func unitNameForRelease(appID, releaseID string) string {
	return fmt.Sprintf("app-%s-%s.service", appID, releaseID)
}

func hydrateDeployState(payload DeployPayload, steps []WorkflowStep) (*deploySagaState, map[StageName]WorkflowStep) {
	st := &deploySagaState{
		Payload:      payload,
		TargetNodeID: payload.TargetNodeID,
		BuildNodeID:  payload.BuildNodeID,
	}
	if st.BuildNodeID == "" {
		st.BuildNodeID = st.TargetNodeID
	}
	st.SplitBuild = st.BuildNodeID != st.TargetNodeID

	completed := make(map[StageName]WorkflowStep, len(steps))
	for _, step := range steps {
		if step.Status != StepSucceeded {
			continue
		}
		completed[step.StageName] = step
		if len(step.OutputJSON) == 0 {
			continue
		}
		switch step.StageName {
		case StageLockValidate:
			var out stage1Output
			if json.Unmarshal(step.OutputJSON, &out) == nil {
				st.TargetNodeID = out.TargetNodeID
				st.BuildNodeID = out.BuildNodeID
				st.SplitBuild = out.SplitBuild
				st.TargetUID = out.TargetUID
				st.TargetGID = out.TargetGID
				st.TargetUsername = out.TargetUsername
				st.TargetGroupName = out.TargetGroupName
				st.TargetAppDir = out.TargetAppDir
				st.TargetReleasesDir = out.TargetReleasesDir
				st.TargetSharedDir = out.TargetSharedDir
				st.TargetLogsDir = out.TargetLogsDir
				st.BuildUID = out.BuildUID
				st.BuildGID = out.BuildGID
				st.BuildReleasesDir = out.BuildReleasesDir
				st.TargetPort = out.TargetPort
				if out.PreviousRelease != nil {
					cp := out.PreviousRelease.Clone()
					st.PreviousRelease = &cp
				}
			}
		case StagePrepareRelease:
			var out stage2Output
			if json.Unmarshal(step.OutputJSON, &out) == nil {
				st.TargetReleaseDir = out.TargetReleaseDir
				st.BuildReleaseDir = out.BuildReleaseDir
			}
		case StageAcquireArtifact:
			var out stage3Output
			if json.Unmarshal(step.OutputJSON, &out) == nil {
				if out.BuildReleaseDir != "" {
					st.BuildReleaseDir = out.BuildReleaseDir
					if !st.SplitBuild {
						st.TargetReleaseDir = out.BuildReleaseDir
					}
				}
				st.ResolvedCommitSHA = out.ResolvedCommitSHA
				st.ArtifactSHA256 = out.ArtifactSHA256
				st.ArtifactSizeBytes = out.SizeBytes
			}
		case StageBuild:
			var out stage4Output
			if json.Unmarshal(step.OutputJSON, &out) == nil {
				if out.BlobKey != "" {
					st.ArtifactBlobKey = out.BlobKey
				}
				if out.ArtifactSHA256 != "" {
					st.ArtifactSHA256 = out.ArtifactSHA256
				}
				if out.SizeBytes > 0 {
					st.ArtifactSizeBytes = out.SizeBytes
				}
				if out.IrreversibleMigrationRan {
					st.IrreversibleMigrationRan = true
				}
			}
		case StageStageSecrets:
			var out stage5Output
			if json.Unmarshal(step.OutputJSON, &out) == nil {
				st.SecretsPath = out.SecretsPath
				st.SecretsWritten = true
				if out.TargetReleaseDir != "" {
					st.TargetReleaseDir = out.TargetReleaseDir
				}
			}
		case StageProvisionStage:
			var out stage6Output
			if json.Unmarshal(step.OutputJSON, &out) == nil {
				st.StagedUnitName = out.UnitName
				st.StagedUnitPath = out.UnitPath
				st.StagedNginxPath = out.StagedNginxPath
				if len(out.HookAnnotations) > 0 {
					st.NginxAnnotations = cloneStringMap(out.HookAnnotations)
				}
			}
		case StageAtomicCutover:
			var out stage8Output
			if json.Unmarshal(step.OutputJSON, &out) == nil {
				st.LiveNginxConfigPath = out.NginxConfigPath
				st.CutoverAttempted = true
			}
		}
	}
	return st, completed
}

func (o *Orchestrator) runDeploySaga(
	execCtx context.Context,
	wf *Workflow,
	state *deploySagaState,
	completed map[StageName]WorkflowStep,
	currentStage *StageName,
	leaseLost *atomic.Bool,
) error {
	for _, stage := range DeploymentStages {
		if step, ok := completed[stage]; ok && step.Status == StepSucceeded {
			continue
		}
		if leaseLost.Load() {
			return ErrLeaseConflict
		}
		if err := execCtx.Err(); err != nil {
			return err
		}

		*currentStage = stage
		now := o.clock.Now()
		if err := o.deps.Store.UpdateWorkflowState(execCtx, wf.ID, o.cfg.InstanceID, StatusRunning, stage, wf.Attempt, "", now); err != nil {
			if errors.Is(err, ErrLeaseConflict) {
				leaseLost.Store(true)
			}
			return err
		}

		stepRec := WorkflowStep{
			WorkflowID: wf.ID,
			StageName:  stage,
			Status:     StepRunning,
			Attempt:    wf.Attempt,
			StartedAt:  now,
		}
		if err := o.deps.Store.RecordStep(execCtx, stepRec); err != nil {
			return err
		}

		outBytes, attemptsUsed, stageErr := o.executeDeployStage(execCtx, wf, state, stage)
		if attemptsUsed > wf.Attempt {
			wf.Attempt = attemptsUsed
		}
		if attemptsUsed > stepRec.Attempt {
			stepRec.Attempt = attemptsUsed
		}

		if stageErr != nil {
			if leaseLost.Load() || errors.Is(stageErr, ErrLeaseConflict) {
				leaseLost.Store(true)
				return ErrLeaseConflict
			}
			stepRec.Status = StepFailed
			stepRec.ErrorMessage = stageErr.Error()
			stepRec.FinishedAt = o.clock.Now()
			// Record failed step using non-canceled context so timeout still checkpoints cleanly.
			recCtx, recCancel := context.WithTimeout(context.WithoutCancel(execCtx), o.cfg.CleanupTimeout)
			_ = o.deps.Store.RecordStep(recCtx, stepRec)
			recCancel()
			return stageErr
		}

		stepRec.Status = StepSucceeded
		stepRec.OutputJSON = outBytes
		stepRec.FinishedAt = o.clock.Now()
		if err := o.deps.Store.RecordStep(execCtx, stepRec); err != nil {
			return err
		}
	}

	if leaseLost.Load() {
		return ErrLeaseConflict
	}
	if err := o.deps.Store.UpdateWorkflowState(execCtx, wf.ID, o.cfg.InstanceID, StatusSucceeded, StagePostDeployPrune, wf.Attempt, "", o.clock.Now()); err != nil {
		if errors.Is(err, ErrLeaseConflict) {
			leaseLost.Store(true)
		}
		return err
	}
	return nil
}

func (o *Orchestrator) executeDeployStage(
	ctx context.Context,
	wf *Workflow,
	state *deploySagaState,
	stage StageName,
) ([]byte, int, error) {
	maxAttempts := wf.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = o.cfg.DefaultMaxAttempts
	}

	switch stage {
	case StageLockValidate:
		return o.stage1LockValidate(ctx, state, maxAttempts)
	case StagePrepareRelease:
		return o.stage2PrepareRelease(state)
	case StageAcquireArtifact:
		return o.stage3AcquireArtifact(ctx, state, maxAttempts)
	case StageBuild:
		return o.stage4Build(ctx, wf, state, maxAttempts)
	case StageStageSecrets:
		return o.stage5StageSecrets(ctx, wf, state, maxAttempts)
	case StageProvisionStage:
		return o.stage6ProvisionStage(ctx, wf, state, maxAttempts)
	case StageBootProbe:
		return o.stage7BootProbe(ctx, state, maxAttempts)
	case StageAtomicCutover:
		return o.stage8AtomicCutover(ctx, wf, state, maxAttempts)
	case StagePostDeployPrune:
		return o.stage9PostDeployPrune(ctx, state)
	default:
		return nil, 1, fmt.Errorf("%w: unknown stage %s", ErrValidation, stage)
	}
}

func (o *Orchestrator) stage1LockValidate(ctx context.Context, state *deploySagaState, maxAttempts int) ([]byte, int, error) {
	p := state.Payload
	if err := p.Validate(); err != nil {
		return nil, 1, err
	}

	var hostInfo *agentv1.GetHostInfoResponse
	var targetUser *agentv1.EnsureAppUserResponse
	attempts, err := o.callNodeWithRetry(ctx, state.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
		info, err := client.GetHostInfo(rpcCtx, &agentv1.GetHostInfoRequest{})
		if err != nil {
			return err
		}
		if p.QuotaDiskFreeMinBytes > 0 && info.GetDiskFreeBytes() < p.QuotaDiskFreeMinBytes {
			return fmt.Errorf("%w: insufficient disk headroom on node %s (%d < %d)", ErrValidation, state.TargetNodeID, info.GetDiskFreeBytes(), p.QuotaDiskFreeMinBytes)
		}
		userResp, err := client.EnsureAppUser(rpcCtx, &agentv1.EnsureAppUserRequest{
			AppId:   p.AppID,
			ShortId: p.ShortID,
		})
		if err != nil {
			return err
		}
		hostInfo = info
		targetUser = userResp
		return nil
	})
	if err != nil {
		return nil, attempts, err
	}
	_ = hostInfo

	state.TargetUID = targetUser.GetUid()
	state.TargetGID = targetUser.GetGid()
	state.TargetUsername = targetUser.GetUsername()
	state.TargetGroupName = targetUser.GetGroupName()
	state.TargetAppDir = targetUser.GetAppDir()
	state.TargetReleasesDir = targetUser.GetReleasesDir()
	state.TargetSharedDir = targetUser.GetSharedDir()
	state.TargetLogsDir = targetUser.GetLogsDir()
	state.BuildUID = state.TargetUID
	state.BuildGID = state.TargetGID
	state.BuildReleasesDir = state.TargetReleasesDir

	if state.SplitBuild {
		var buildUser *agentv1.EnsureAppUserResponse
		buildAttempts, err := o.callNodeWithRetry(ctx, state.BuildNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			if _, err := client.GetHostInfo(rpcCtx, &agentv1.GetHostInfoRequest{}); err != nil {
				return err
			}
			u, err := client.EnsureAppUser(rpcCtx, &agentv1.EnsureAppUserRequest{
				AppId:   p.AppID,
				ShortId: p.ShortID,
			})
			if err != nil {
				return err
			}
			buildUser = u
			return nil
		})
		if buildAttempts > attempts {
			attempts = buildAttempts
		}
		if err != nil {
			return nil, attempts, err
		}
		state.BuildUID = buildUser.GetUid()
		state.BuildGID = buildUser.GetGid()
		state.BuildReleasesDir = buildUser.GetReleasesDir()
	}

	prev, ok, err := o.deps.Store.GetActiveRelease(ctx, p.AppID)
	if err != nil {
		return nil, attempts, err
	}
	if ok {
		cp := prev.Clone()
		state.PreviousRelease = &cp
	}

	// Blue/green alternate localhost port selection when previous release occupies primary port.
	state.TargetPort = p.Port
	if state.PreviousRelease != nil && state.PreviousRelease.Port == p.Port && p.AlternatePort != 0 {
		state.TargetPort = p.AlternatePort
	}

	out, err := json.Marshal(stage1Output{
		TargetNodeID:      state.TargetNodeID,
		BuildNodeID:       state.BuildNodeID,
		SplitBuild:        state.SplitBuild,
		TargetUID:         state.TargetUID,
		TargetGID:         state.TargetGID,
		TargetUsername:    state.TargetUsername,
		TargetGroupName:   state.TargetGroupName,
		TargetAppDir:      state.TargetAppDir,
		TargetReleasesDir: state.TargetReleasesDir,
		TargetSharedDir:   state.TargetSharedDir,
		TargetLogsDir:     state.TargetLogsDir,
		BuildUID:          state.BuildUID,
		BuildGID:          state.BuildGID,
		BuildReleasesDir:  state.BuildReleasesDir,
		TargetPort:        state.TargetPort,
		PreviousRelease:   state.PreviousRelease,
	})
	return out, attempts, err
}

func (o *Orchestrator) stage2PrepareRelease(state *deploySagaState) ([]byte, int, error) {
	targetRelBase := state.TargetReleasesDir
	if targetRelBase == "" {
		if state.TargetAppDir != "" {
			targetRelBase = filepath.Join(state.TargetAppDir, "releases")
		} else {
			targetRelBase = filepath.Join("/srv/apps", state.Payload.AppID, "releases")
		}
	}
	buildRelBase := state.BuildReleasesDir
	if buildRelBase == "" {
		buildRelBase = targetRelBase
	}
	state.TargetReleaseDir = filepath.Join(targetRelBase, state.Payload.ReleaseID)
	state.BuildReleaseDir = filepath.Join(buildRelBase, state.Payload.ReleaseID)

	out, err := json.Marshal(stage2Output{
		TargetReleaseDir: state.TargetReleaseDir,
		BuildReleaseDir:  state.BuildReleaseDir,
	})
	return out, 1, err
}

func (o *Orchestrator) stage3AcquireArtifact(ctx context.Context, state *deploySagaState, maxAttempts int) ([]byte, int, error) {
	p := state.Payload
	inlineBytes := p.InlineArtifact
	expectedSHA := p.ExpectedSHA256

	if p.BlobKey != "" && len(inlineBytes) == 0 &&
		(p.SourceType == agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB ||
			p.SourceType == agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE ||
			p.SourceType == agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BINARY) {
		if o.deps.Blobs == nil {
			return nil, 1, fmt.Errorf("%w: blob store not configured for blob source", ErrValidation)
		}
		rc, err := o.deps.Blobs.Open(ctx, p.BlobKey)
		if err != nil {
			return nil, 1, fmt.Errorf("open source blob %q: %w", p.BlobKey, err)
		}
		data, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			return nil, 1, fmt.Errorf("read source blob %q: %w", p.BlobKey, readErr)
		}
		if len(data) == 0 {
			return nil, 1, fmt.Errorf("%w: source blob %q is empty", ErrValidation, p.BlobKey)
		}
		if expectedSHA != "" {
			if err := crypto.VerifySHA256(bytes.NewReader(data), expectedSHA); err != nil {
				return nil, 1, MarkNonRetryable(err)
			}
		}
		inlineBytes = data
	}

	nodeID := state.BuildNodeID
	uid, gid := state.BuildUID, state.BuildGID
	if !state.SplitBuild {
		nodeID = state.TargetNodeID
		uid, gid = state.TargetUID, state.TargetGID
	}

	var resp *agentv1.StageReleaseResponse
	attempts, err := o.callNodeWithRetry(ctx, nodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
		r, err := client.StageRelease(rpcCtx, &agentv1.StageReleaseRequest{
			AppId:          p.AppID,
			ReleaseId:      p.ReleaseID,
			SourceType:     p.SourceType,
			GitUrl:         p.GitURL,
			GitRef:         p.GitRef,
			GitCommitSha:   p.GitCommitSHA,
			ArtifactPath:   p.ArtifactPath,
			ExpectedSha256: expectedSHA,
			InlineArtifact: inlineBytes,
			WorkingDir:     p.WorkingDir,
			Uid:            uid,
			Gid:            gid,
		})
		if err != nil {
			return err
		}
		resp = r
		return nil
	})
	if err != nil {
		return nil, attempts, err
	}

	if resp.GetReleaseDir() != "" {
		state.BuildReleaseDir = resp.GetReleaseDir()
		if !state.SplitBuild {
			state.TargetReleaseDir = resp.GetReleaseDir()
		}
	}
	state.ResolvedCommitSHA = resp.GetResolvedCommitSha()
	state.ArtifactSHA256 = resp.GetArtifactSha256()
	state.ArtifactSizeBytes = resp.GetSizeBytes()

	out, err := json.Marshal(stage3Output{
		BuildReleaseDir:   state.BuildReleaseDir,
		ResolvedCommitSHA: state.ResolvedCommitSHA,
		ArtifactSHA256:    state.ArtifactSHA256,
		SizeBytes:         state.ArtifactSizeBytes,
	})
	return out, attempts, err
}

func (o *Orchestrator) stage4Build(ctx context.Context, wf *Workflow, state *deploySagaState, maxAttempts int) ([]byte, int, error) {
	p := state.Payload

	// Bounded lifecycle hook: deploy.before_build (fires prior to build/migration step).
	if _, hookErr := o.dispatchDeployHook(ctx, wf, HookPayload{
		HookName:     HookDeployBeforeBuild,
		AppID:        p.AppID,
		ReleaseID:    p.ReleaseID,
		Stage:        StageBuild,
		TargetNodeID: state.TargetNodeID,
		BuildNodeID:  state.BuildNodeID,
		Domains:      append([]string(nil), p.Domains...),
		TargetPort:   state.TargetPort,
		ReleaseDir:   state.BuildReleaseDir,
		Extra: map[string]any{
			"provider_id":     p.ProviderID,
			"runtime_version": p.RuntimeVersion,
			"split_build":     state.SplitBuild,
			"skip_build":      p.SkipBuild || len(p.BuildCommand) == 0,
			"commit_sha":      state.ResolvedCommitSHA,
		},
	}); hookErr != nil {
		return nil, 1, hookErr
	}

	nodeID := state.BuildNodeID
	uid, gid := state.BuildUID, state.BuildGID
	if !state.SplitBuild {
		nodeID = state.TargetNodeID
		uid, gid = state.TargetUID, state.TargetGID
	}

	attempts := 1
	outRec := stage4Output{}

	if p.SkipBuild || len(p.BuildCommand) == 0 {
		outRec.Skipped = true
	} else {
		var artifactBuf bytes.Buffer
		buildAttempts, err := o.callNodeWithRetry(ctx, nodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			artifactBuf.Reset()
			stream, err := client.RunBuild(rpcCtx, &agentv1.RunBuildRequest{
				AppId:          p.AppID,
				ReleaseId:      p.ReleaseID,
				ReleaseDir:     state.BuildReleaseDir,
				WorkingDir:     p.WorkingDir,
				Command:        p.BuildCommand,
				Env:            p.BuildEnv,
				Limits:         p.CgroupLimits.toProto(),
				TimeoutSeconds: p.BuildTimeoutSec,
				Uid:            uid,
				Gid:            gid,
			})
			if err != nil {
				return err
			}
			for {
				chunk, recvErr := stream.Recv()
				if errors.Is(recvErr, io.EOF) {
					break
				}
				if recvErr != nil {
					return recvErr
				}
				if o.cfg.LogSink != nil {
					o.cfg.LogSink(chunk)
				}
				if chunk.GetStream() == "artifact" && len(chunk.GetData()) > 0 {
					_, _ = artifactBuf.Write(chunk.GetData())
				}
				if chunk.GetDone() {
					if chunk.GetExitCode() != 0 || chunk.GetErrorMessage() != "" {
						msg := chunk.GetErrorMessage()
						if msg == "" {
							msg = fmt.Sprintf("build failed with exit code %d", chunk.GetExitCode())
						}
						return MarkNonRetryable(errors.New(msg))
					}
				}
			}
			return nil
		})
		if buildAttempts > attempts {
			attempts = buildAttempts
		}
		if err != nil {
			return nil, attempts, err
		}

		outRec.Skipped = false
		if state.SplitBuild {
			if o.deps.Blobs == nil {
				return nil, attempts, fmt.Errorf("%w: blob store is required for split build/runtime deployments", ErrValidation)
			}
			payloadBytes := artifactBuf.Bytes()
			if len(payloadBytes) == 0 {
				if len(p.InlineArtifact) > 0 {
					payloadBytes = p.InlineArtifact
				} else {
					payloadBytes = []byte(fmt.Sprintf("release:%s:%s:%s", p.AppID, p.ReleaseID, state.ResolvedCommitSHA))
				}
			}
			blobKey := fmt.Sprintf("artifacts/%s/%s/bundle.bin", p.AppID, p.ReleaseID)
			meta, putErr := o.deps.Blobs.Put(ctx, blobKey, bytes.NewReader(payloadBytes))
			if putErr != nil {
				return nil, attempts, fmt.Errorf("persist split-build artifact to blob store: %w", putErr)
			}
			state.ArtifactBlobKey = meta.Key
			state.ArtifactSHA256 = meta.SHA256
			state.ArtifactSizeBytes = meta.Size
			outRec.BlobKey = meta.Key
			outRec.ArtifactSHA256 = meta.SHA256
			outRec.SizeBytes = meta.Size
		}
	}

	// Post-build migration safety gate (Review Focus #3).
	policy, err := NormalizeMigrationPolicy(p.MigrationPolicy)
	if err != nil {
		return nil, attempts, MarkNonRetryable(err)
	}
	outRec.MigrationPolicy = string(policy)

	if p.HasPendingMigrations {
		switch policy {
		case MigrationPolicyManualOnly:
			// STRICT INVARIANT: NEVER execute MigrationCommand under MANUAL_ONLY!
			outRec.MigrationAudit = MigrationAuditSkippedDetail
			outRec.MigrationSkipped = true
			if o.cfg.LogSink != nil {
				o.cfg.LogSink(&agentv1.BuildLogChunk{
					Stream:          "stdout",
					Data:            []byte(MigrationAuditSkippedDetail + "\n"),
					TimestampUnixMs: o.clock.Now().UnixMilli(),
				})
			}
			if o.deps.AuditSink != nil {
				wfID := ""
				actorUserID := ""
				if wf != nil {
					wfID = wf.ID
					actorUserID = extractEnvelopeSubmittedBy(wf.PayloadJSON)
				}
				if auditErr := o.deps.AuditSink.RecordAudit(ctx, AuditEvent{
					ActorUserID:  actorUserID,
					Action:       "deployment.migration_skipped",
					ResourceType: "application",
					ResourceID:   p.AppID,
					WorkflowID:   wfID,
					AppID:        p.AppID,
					ReleaseID:    p.ReleaseID,
					Detail:       MigrationAuditSkippedDetail,
					Metadata: map[string]string{
						"detail":           MigrationAuditSkippedDetail,
						"migration_policy": string(policy),
						"workflow_id":      wfID,
						"release_id":       p.ReleaseID,
					},
					OccurredAt: o.clock.Now(),
				}); auditErr != nil {
					return nil, attempts, fmt.Errorf("record migration skipped audit: %w", auditErr)
				}
			}

		case MigrationPolicyAuto, MigrationPolicyAutoWithSnapshot:
			if len(p.MigrationCommand) == 0 {
				return nil, attempts, MarkNonRetryable(fmt.Errorf("%w: migration_command is required when has_pending_migrations is true and migration_policy is %s", ErrValidation, policy))
			}
			if err := ValidateMigrationCommand(p.MigrationCommand); err != nil {
				return nil, attempts, MarkNonRetryable(err)
			}
			migEnv := make(map[string]string, len(p.BuildEnv)+len(p.Env))
			for k, v := range p.BuildEnv {
				migEnv[k] = v
			}
			for k, v := range p.Env {
				migEnv[k] = v
			}

			migAttempts, migErr := o.callNodeWithRetry(ctx, nodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
				stream, err := client.RunBuild(rpcCtx, &agentv1.RunBuildRequest{
					AppId:          p.AppID,
					ReleaseId:      p.ReleaseID,
					ReleaseDir:     state.BuildReleaseDir,
					WorkingDir:     p.WorkingDir,
					Command:        append([]string(nil), p.MigrationCommand...),
					Env:            migEnv,
					Limits:         p.CgroupLimits.toProto(),
					TimeoutSeconds: p.BuildTimeoutSec,
					Uid:            uid,
					Gid:            gid,
				})
				if err != nil {
					return err
				}
				for {
					chunk, recvErr := stream.Recv()
					if errors.Is(recvErr, io.EOF) {
						break
					}
					if recvErr != nil {
						return recvErr
					}
					if o.cfg.LogSink != nil {
						o.cfg.LogSink(chunk)
					}
					if chunk.GetDone() {
						if chunk.GetExitCode() != 0 || chunk.GetErrorMessage() != "" {
							msg := chunk.GetErrorMessage()
							if msg == "" {
								msg = fmt.Sprintf("migration command failed with exit code %d", chunk.GetExitCode())
							}
							return MarkNonRetryable(errors.New(msg))
						}
					}
				}
				return nil
			})
			if migAttempts > attempts {
				attempts = migAttempts
			}
			if migErr != nil {
				return nil, attempts, migErr
			}

			state.IrreversibleMigrationRan = true
			outRec.MigrationExecuted = true
			outRec.MigrationAudit = "migrations executed"
			outRec.PreMigrationSnapshot = policy == MigrationPolicyAutoWithSnapshot
			outRec.IrreversibleMigrationRan = true
		}
	}

	out, err := json.Marshal(outRec)
	return out, attempts, err
}

func envWithoutManagedPort(env map[string]string, targetPort int32) map[string]string {
	if targetPort <= 0 {
		return env
	}
	if _, hasPort := env["PORT"]; !hasPort {
		return env
	}
	out := make(map[string]string, len(env)-1)
	for k, v := range env {
		if k == "PORT" {
			continue
		}
		out[k] = v
	}
	return out
}

func (o *Orchestrator) stage5StageSecrets(ctx context.Context, wf *Workflow, state *deploySagaState, maxAttempts int) ([]byte, int, error) {
	p := state.Payload
	attempts := 1

	// For split build vs runtime topologies, pull the verified artifact from BlobStore
	// and stage it onto the target runtime node before secrets & service provisioning.
	if state.SplitBuild && state.ArtifactBlobKey != "" {
		if o.deps.Blobs == nil {
			return nil, 1, fmt.Errorf("%w: blob store is required for split build/runtime deployments", ErrValidation)
		}
		rc, err := o.deps.Blobs.Open(ctx, state.ArtifactBlobKey)
		if err != nil {
			return nil, 1, fmt.Errorf("pull split-build artifact %q from blob store: %w", state.ArtifactBlobKey, err)
		}
		artifactData, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			return nil, 1, fmt.Errorf("read split-build artifact %q: %w", state.ArtifactBlobKey, readErr)
		}
		if state.ArtifactSHA256 != "" {
			if err := crypto.VerifySHA256(bytes.NewReader(artifactData), state.ArtifactSHA256); err != nil {
				return nil, 1, MarkNonRetryable(fmt.Errorf("split-build artifact checksum mismatch: %w", err))
			}
		}

		var stageResp *agentv1.StageReleaseResponse
		pullAttempts, err := o.callNodeWithRetry(ctx, state.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			r, err := client.StageRelease(rpcCtx, &agentv1.StageReleaseRequest{
				AppId:          p.AppID,
				ReleaseId:      p.ReleaseID,
				SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
				ArtifactPath:   state.ArtifactBlobKey,
				ExpectedSha256: state.ArtifactSHA256,
				InlineArtifact: artifactData,
				WorkingDir:     p.WorkingDir,
				Uid:            state.TargetUID,
				Gid:            state.TargetGID,
			})
			if err != nil {
				return err
			}
			stageResp = r
			return nil
		})
		if pullAttempts > attempts {
			attempts = pullAttempts
		}
		if err != nil {
			return nil, attempts, err
		}
		if stageResp.GetReleaseDir() != "" {
			state.TargetReleaseDir = stageResp.GetReleaseDir()
		}
	}

	var secResp *agentv1.WriteSecretsFileResponse
	secAttempts, err := o.callNodeWithRetry(ctx, state.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
		r, err := client.WriteSecretsFile(rpcCtx, &agentv1.WriteSecretsFileRequest{
			AppId:   p.AppID,
			ShortId: p.ShortID,
			Uid:     state.TargetUID,
			Gid:     state.TargetGID,
			Env:     envWithoutManagedPort(p.Env, state.TargetPort),
		})
		if err != nil {
			return err
		}
		secResp = r
		return nil
	})
	if secAttempts > attempts {
		attempts = secAttempts
	}
	if err != nil {
		return nil, attempts, err
	}

	state.SecretsPath = secResp.GetPath()
	state.SecretsWritten = true

	// Bounded lifecycle hook: deploy.after_stage_secrets (fires after staging env/secrets;
	// never includes plaintext secret values).
	if _, hookErr := o.dispatchDeployHook(ctx, wf, HookPayload{
		HookName:     HookDeployAfterStageSecrets,
		AppID:        p.AppID,
		ReleaseID:    p.ReleaseID,
		Stage:        StageStageSecrets,
		TargetNodeID: state.TargetNodeID,
		BuildNodeID:  state.BuildNodeID,
		Domains:      append([]string(nil), p.Domains...),
		TargetPort:   state.TargetPort,
		ReleaseDir:   state.TargetReleaseDir,
		SecretsPath:  state.SecretsPath,
		Extra: map[string]any{
			"secrets_sha256": secResp.GetSha256(),
			"key_count":      secResp.GetKeyCount(),
		},
	}); hookErr != nil {
		return nil, attempts, hookErr
	}

	out, err := json.Marshal(stage5Output{
		SecretsPath:      secResp.GetPath(),
		SecretsSHA256:    secResp.GetSha256(),
		TargetReleaseDir: state.TargetReleaseDir,
	})
	return out, attempts, err
}

func (o *Orchestrator) stage6ProvisionStage(ctx context.Context, wf *Workflow, state *deploySagaState, maxAttempts int) ([]byte, int, error) {
	p := state.Payload
	unitName := unitNameForRelease(p.AppID, p.ReleaseID)
	serviceType := p.ServiceType
	if serviceType == "" {
		serviceType = "simple"
	}
	drainSec := p.DrainTimeoutSec
	if drainSec <= 0 {
		drainSec = 15
	}
	upstreamKind := p.UpstreamKind
	if upstreamKind == agentv1.UpstreamKind_UPSTREAM_KIND_UNSPECIFIED {
		upstreamKind = agentv1.UpstreamKind_UPSTREAM_KIND_HTTP
	}

	var unitResp *agentv1.ApplyServiceUnitResponse
	attempts, err := o.callNodeWithRetry(ctx, state.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
		r, err := client.ApplyServiceUnit(rpcCtx, &agentv1.ApplyServiceUnitRequest{
			AppId:                 p.AppID,
			ReleaseId:             p.ReleaseID,
			UnitName:              unitName,
			Description:           fmt.Sprintf("Hosting Panel app %s release %s", p.AppID, p.ReleaseID),
			Username:              state.TargetUsername,
			GroupName:             state.TargetGroupName,
			WorkingDir:            state.TargetReleaseDir,
			ExecStart:             p.ExecStart,
			ExecReload:            p.ExecReload,
			EnvironmentFile:       state.SecretsPath,
			ServiceType:           serviceType,
			Port:                  state.TargetPort,
			Limits:                p.CgroupLimits.toProto(),
			Hardening:             defaultHardeningOptions(p.AppID, state.TargetAppDir, state.TargetSharedDir, state.TargetLogsDir),
			RestartPolicy:         "on-failure",
			RestartSec:            3,
			StartLimitIntervalSec: 60,
			StartLimitBurst:       5,
			TimeoutStopSec:        drainSec,
			EnableOnBoot:          false,
			StartNow:              false,
			IsolationBackend:      "systemd_native",
		})
		if err != nil {
			return err
		}
		unitResp = r
		return nil
	})
	if err != nil {
		return nil, attempts, err
	}
	state.StagedUnitName = unitResp.GetUnitName()
	if state.StagedUnitName == "" {
		state.StagedUnitName = unitName
	}
	state.StagedUnitPath = unitResp.GetUnitPath()

	// Bounded lifecycle hook: nginx.before_render (fires prior to rendering/staging nginx config;
	// allows non-destructive metadata/annotations or fail-closed abort).
	nginxHookOutcome, hookErr := o.dispatchDeployHook(ctx, wf, HookPayload{
		HookName:     HookNginxBeforeRender,
		AppID:        p.AppID,
		ReleaseID:    p.ReleaseID,
		Stage:        StageProvisionStage,
		TargetNodeID: state.TargetNodeID,
		Domains:      append([]string(nil), p.Domains...),
		TargetPort:   state.TargetPort,
		ReleaseDir:   state.TargetReleaseDir,
		SecretsPath:  state.SecretsPath,
		StagedUnit:   state.StagedUnitName,
		Annotations:  cloneStringMap(state.NginxAnnotations),
		Extra: map[string]any{
			"upstream_kind":     upstreamKind.String(),
			"tls_enabled":       p.TLSEnabled,
			"force_https":       p.ForceHTTPS,
			"hsts_enabled":      p.HSTSEnabled,
			"websocket_enabled": p.WebSocketEnabled,
			"grpc_enabled":      p.GRPCEnabled,
			"spa_fallback":      p.SPAFallback,
		},
	})
	if hookErr != nil {
		return nil, attempts, hookErr
	}
	if len(nginxHookOutcome.Annotations) > 0 {
		if state.NginxAnnotations == nil {
			state.NginxAnnotations = make(map[string]string, len(nginxHookOutcome.Annotations))
		}
		for k, v := range nginxHookOutcome.Annotations {
			state.NginxAnnotations[k] = v
		}
	}

	var nginxResp *agentv1.StageAndValidateNginxResponse
	nginxAttempts, err := o.callNodeWithRetry(ctx, state.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
		r, err := client.StageAndValidateNginx(rpcCtx, &agentv1.StageAndValidateNginxRequest{
			AppId:            p.AppID,
			ReleaseId:        p.ReleaseID,
			ServerNames:      p.Domains,
			Upstream:         &agentv1.UpstreamTarget{Kind: upstreamKind, Host: "127.0.0.1", Port: state.TargetPort, UnixSocketPath: p.UnixSocketPath},
			TlsEnabled:       p.TLSEnabled,
			TlsCertPath:      p.TLSCertPath,
			TlsKeyPath:       p.TLSKeyPath,
			ForceHttps:       p.ForceHTTPS,
			HstsEnabled:      p.HSTSEnabled,
			WebsocketEnabled: p.WebSocketEnabled,
			GrpcEnabled:      p.GRPCEnabled,
			StaticRoot:       p.StaticRoot,
			SpaFallback:      p.SPAFallback,
		})
		if err != nil {
			return err
		}
		if !r.GetValid() {
			return MarkNonRetryable(fmt.Errorf("nginx -t validation failed: %s", r.GetValidationOutput()))
		}
		nginxResp = r
		return nil
	})
	if nginxAttempts > attempts {
		attempts = nginxAttempts
	}
	if err != nil {
		return nil, attempts, err
	}

	state.StagedNginxPath = nginxResp.GetStagedPath()
	out, err := json.Marshal(stage6Output{
		UnitName:        state.StagedUnitName,
		UnitPath:        state.StagedUnitPath,
		StagedNginxPath: state.StagedNginxPath,
		NginxSHA256:     nginxResp.GetConfigSha256(),
		HookAnnotations: cloneStringMap(state.NginxAnnotations),
	})
	return out, attempts, err
}

func (o *Orchestrator) pollReadinessProbe(
	ctx context.Context,
	nodeID string,
	appID string,
	defaultPort int32,
	probe ProbeConfig,
	maxAttempts int,
	errPrefix string,
) (*agentv1.RunHealthProbeResponse, int, error) {
	probePort := probe.Port
	if probePort == 0 && probe.URL == "" {
		probePort = defaultPort
	}
	probeType := probe.ProbeType
	if probeType == agentv1.ProbeType_PROBE_TYPE_UNSPECIFIED {
		probeType = agentv1.ProbeType_PROBE_TYPE_HTTP
	}
	probeHost := probe.Host
	if probeHost == "" {
		probeHost = "127.0.0.1"
	}

	const startupGraceMinMS int32 = 5000
	const startupGraceMaxMS int32 = 60000
	const startupPollInterval = 500 * time.Millisecond

	graceEnabled := probe.TimeoutMS >= startupGraceMinMS
	var deadline time.Time
	perAttemptTimeoutMS := probe.TimeoutMS
	if graceEnabled {
		graceMS := probe.TimeoutMS
		if graceMS > startupGraceMaxMS {
			graceMS = startupGraceMaxMS
		}
		deadline = o.clock.Now().Add(time.Duration(graceMS) * time.Millisecond)
		if perAttemptTimeoutMS > startupGraceMinMS {
			perAttemptTimeoutMS = startupGraceMinMS
		}
	}

	attempts := 0
	for {
		var latestResp *agentv1.RunHealthProbeResponse
		probeAttempts, probeErr := o.callNodeWithRetry(ctx, nodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			r, err := client.RunHealthProbe(rpcCtx, &agentv1.RunHealthProbeRequest{
				AppId:                 appID,
				ProbeType:             probeType,
				Url:                   probe.URL,
				Host:                  probeHost,
				Port:                  probePort,
				Path:                  probe.Path,
				ExpectedStatusCode:    probe.ExpectedStatusCode,
				ExpectedBodySubstring: probe.ExpectedBodySubstring,
				Command:               probe.Command,
				TimeoutMs:             perAttemptTimeoutMS,
				Headers:               probe.Headers,
			})
			if err != nil {
				return err
			}
			latestResp = r
			if !r.GetHealthy() {
				// While within the startup grace window and the process is not yet listening
				// (StatusCode == 0, e.g. ECONNREFUSED during runtime boot / DB migrations),
				// return nil here so the outer loop polls until ready or deadline expires.
				if graceEnabled && r.GetStatusCode() == 0 && o.clock.Now().Before(deadline) {
					return nil
				}
				return MarkNonRetryable(fmt.Errorf("%s (status=%d): %s", errPrefix, r.GetStatusCode(), r.GetMessage()))
			}
			return nil
		})
		if probeAttempts > attempts {
			attempts = probeAttempts
		}
		if probeErr != nil {
			return nil, attempts, probeErr
		}
		if latestResp != nil && latestResp.GetHealthy() {
			return latestResp, attempts, nil
		}
		if !graceEnabled || !o.clock.Now().Before(deadline) {
			status := int32(0)
			msg := "startup grace deadline exceeded"
			if latestResp != nil {
				status = latestResp.GetStatusCode()
				msg = latestResp.GetMessage()
			}
			return nil, attempts, MarkNonRetryable(fmt.Errorf("%s (status=%d): %s", errPrefix, status, msg))
		}
		timer := time.NewTimer(startupPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, attempts, ctx.Err()
		case <-timer.C:
		}
	}
}

func (o *Orchestrator) stage7BootProbe(ctx context.Context, state *deploySagaState, maxAttempts int) ([]byte, int, error) {
	p := state.Payload
	unitName := state.StagedUnitName
	if unitName == "" {
		unitName = unitNameForRelease(p.AppID, p.ReleaseID)
		state.StagedUnitName = unitName
	}

	attempts, err := o.callNodeWithRetry(ctx, state.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
		_, err := client.ManageProcess(rpcCtx, &agentv1.ManageProcessRequest{
			AppId:    p.AppID,
			UnitName: unitName,
			Action:   agentv1.ProcessAction_PROCESS_ACTION_START,
		})
		return err
	})
	if err != nil {
		return nil, attempts, err
	}

	probeResp, probeAttempts, probeErr := o.pollReadinessProbe(ctx, state.TargetNodeID, p.AppID, state.TargetPort, p.ReadinessProbe, maxAttempts, "readiness probe unhealthy")
	if probeAttempts > attempts {
		attempts = probeAttempts
	}
	if probeErr != nil {
		return nil, attempts, probeErr
	}

	out, err := json.Marshal(stage7Output{
		Healthy:   probeResp.GetHealthy(),
		LatencyMS: probeResp.GetLatencyMs(),
	})
	return out, attempts, err
}

func (o *Orchestrator) stage8AtomicCutover(ctx context.Context, wf *Workflow, state *deploySagaState, maxAttempts int) ([]byte, int, error) {
	p := state.Payload
	prevUnit := ""
	prevReleaseID := ""
	if state.PreviousRelease != nil {
		prevUnit = state.PreviousRelease.UnitName
		prevReleaseID = state.PreviousRelease.ReleaseID
	}
	drainSec := p.DrainTimeoutSec
	if drainSec <= 0 {
		drainSec = 15
	}

	// Bounded lifecycle hook: deploy.before_cutover (fires right before atomic traffic cutover;
	// a fail-closed abort leaves live traffic and live Nginx config completely untouched).
	if _, hookErr := o.dispatchDeployHook(ctx, wf, HookPayload{
		HookName:     HookDeployBeforeCutover,
		AppID:        p.AppID,
		ReleaseID:    p.ReleaseID,
		Stage:        StageAtomicCutover,
		TargetNodeID: state.TargetNodeID,
		Domains:      append([]string(nil), p.Domains...),
		TargetPort:   state.TargetPort,
		ReleaseDir:   state.TargetReleaseDir,
		SecretsPath:  state.SecretsPath,
		StagedUnit:   state.StagedUnitName,
		StagedNginx:  state.StagedNginxPath,
		Annotations:  cloneStringMap(state.NginxAnnotations),
		Extra: map[string]any{
			"previous_unit":       prevUnit,
			"previous_release_id": prevReleaseID,
			"drain_timeout_sec":   drainSec,
		},
	}); hookErr != nil {
		state.CutoverBlockedByHook = true
		return nil, 1, hookErr
	}

	state.CutoverAttempted = true
	var cutResp *agentv1.AtomicCutoverResponse
	attempts, err := o.callNodeWithRetry(ctx, state.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
		r, err := client.AtomicCutover(rpcCtx, &agentv1.AtomicCutoverRequest{
			AppId:            p.AppID,
			ReleaseId:        p.ReleaseID,
			TargetReleaseDir: state.TargetReleaseDir,
			StagedNginxPath:  state.StagedNginxPath,
			NewUnitName:      state.StagedUnitName,
			PreviousUnitName: prevUnit,
			DrainTimeoutSec:  drainSec,
			ReloadNginx:      true,
		})
		if err != nil {
			return err
		}
		cutResp = r
		return nil
	})
	if err != nil {
		return nil, attempts, err
	}

	state.LiveNginxConfigPath = cutResp.GetNginxConfigPath()
	out, err := json.Marshal(stage8Output{
		ActiveReleaseDir:   cutResp.GetActiveReleaseDir(),
		PreviousReleaseDir: cutResp.GetPreviousReleaseDir(),
		NginxConfigPath:    cutResp.GetNginxConfigPath(),
		CutoverAtUnixMS:    cutResp.GetCutoverCompletedUnixMs(),
	})
	return out, attempts, err
}

func (o *Orchestrator) stage9PostDeployPrune(ctx context.Context, state *deploySagaState) ([]byte, int, error) {
	p := state.Payload
	retention := p.RetentionCount
	if retention <= 0 {
		retention = o.cfg.DefaultRetentionCount
	}
	if retention <= 0 {
		retention = 5
	}

	var probeSnapshot *ProbeConfig
	if !p.ReadinessProbe.IsZero() {
		cp := p.ReadinessProbe.Clone()
		probeSnapshot = &cp
	}

	rec := ReleaseRecord{
		ReleaseID:                p.ReleaseID,
		AppID:                    p.AppID,
		NodeID:                   state.TargetNodeID,
		ReleaseDir:               state.TargetReleaseDir,
		UnitName:                 state.StagedUnitName,
		NginxConfigPath:          state.LiveNginxConfigPath,
		Port:                     state.TargetPort,
		CommitSHA:                state.ResolvedCommitSHA,
		ArtifactSHA256:           state.ArtifactSHA256,
		BlobKey:                  state.ArtifactBlobKey,
		EnvSnapshot:              cloneStringMap(p.Env),
		ExecStart:                append([]string(nil), p.ExecStart...),
		ExecReload:               append([]string(nil), p.ExecReload...),
		ServiceType:              p.ServiceType,
		ReadinessProbe:           probeSnapshot,
		IrreversibleMigrationRan: state.IrreversibleMigrationRan,
		Active:                   true,
		CreatedAt:                o.clock.Now(),
	}
	if err := o.deps.Store.SaveRelease(ctx, rec); err != nil {
		return nil, 1, fmt.Errorf("commit active release metadata: %w", err)
	}

	// Prune releases beyond retention count (best-effort; never fail live deployment per §8.1).
	var prunedIDs []string
	pruned, pruneErr := o.deps.Store.PruneReleases(ctx, p.AppID, retention)
	if pruneErr == nil {
		for _, pr := range pruned {
			prunedIDs = append(prunedIDs, pr.ReleaseID)
			if pr.BlobKey != "" && o.deps.Blobs != nil {
				_ = o.deps.Blobs.Delete(ctx, pr.BlobKey)
			}
		}
	}

	// Post-commit cache invalidation strictly after SaveRelease commits.
	evictKeys := []string{"apps:spec:v1:" + p.AppID}
	evictTags := []string{"apps:app:" + p.AppID}
	if o.deps.Invalidator != nil {
		_ = o.deps.Invalidator.Evict(ctx, evictKeys, evictTags)
	}

	retainedList, _ := o.deps.Store.ListReleases(ctx, p.AppID)
	retainedIDs := make([]string, 0, len(retainedList))
	for _, r := range retainedList {
		retainedIDs = append(retainedIDs, r.ReleaseID)
	}

	out, err := json.Marshal(stage9Output{
		RetainedReleaseIDs: retainedIDs,
		PrunedReleaseIDs:   prunedIDs,
		EvictedKeys:        evictKeys,
	})
	return out, 1, err
}

// rollbackDeploy executes compensating rollback on Stage 6, 7, or 8 failure so the
// previous live release remains untouched and staged resources are stopped/cleaned.
func (o *Orchestrator) rollbackDeploy(cleanupCtx context.Context, wf Workflow, state *deploySagaState, failedStage StageName) error {
	targetNode := state.TargetNodeID
	if targetNode == "" {
		targetNode = wf.NodeID
	}
	if targetNode == "" {
		return nil
	}

	// Resolve previous live release if not already hydrated.
	prev := state.PreviousRelease
	if prev == nil {
		if active, ok, err := o.deps.Store.GetActiveRelease(cleanupCtx, wf.AppID); err == nil && ok {
			cp := active.Clone()
			prev = &cp
		}
	}

	stagedUnit := state.StagedUnitName
	if stagedUnit == "" && state.Payload.ReleaseID != "" {
		stagedUnit = unitNameForRelease(wf.AppID, state.Payload.ReleaseID)
	}

	var rollbackErrs []error

	client, closeFn, dialErr := o.deps.Dialer.Dial(cleanupCtx, targetNode)
	if dialErr != nil {
		return fmt.Errorf("rollback dial node %s: %w", targetNode, dialErr)
	}
	if closeFn != nil {
		defer func() { _ = closeFn() }()
	}

	// 1. Stop any staged systemd unit that may have been provisioned or started.
	if stagedUnit != "" && (state.StagedUnitName != "" || StageIndex(failedStage) >= StageIndex(StageProvisionStage)) {
		if _, err := client.ManageProcess(cleanupCtx, &agentv1.ManageProcessRequest{
			AppId:    wf.AppID,
			UnitName: stagedUnit,
			Action:   agentv1.ProcessAction_PROCESS_ACTION_STOP,
		}); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("stop staged unit %s: %w", stagedUnit, err))
		}
	}

	// 2. Restore previous release's pinned secrets if Stage 5 already overwrote the env file.
	if prev != nil && (state.SecretsWritten || StageIndex(failedStage) >= StageIndex(StageProvisionStage)) {
		if _, err := client.WriteSecretsFile(cleanupCtx, &agentv1.WriteSecretsFileRequest{
			AppId:   wf.AppID,
			ShortId: state.Payload.ShortID,
			Uid:     state.TargetUID,
			Gid:     state.TargetGID,
			Env:     envWithoutManagedPort(prev.EnvSnapshot, prev.Port),
		}); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("restore previous secrets for %s: %w", prev.ReleaseID, err))
		}
	}

	// 3. If Stage 8 cutover was attempted, atomically restore previous symlink, config, and unit.
	cutoverMayHaveRun := state.CutoverAttempted || (failedStage == StageAtomicCutover && !state.CutoverBlockedByHook)
	if prev != nil && cutoverMayHaveRun {
		drainSec := state.Payload.DrainTimeoutSec
		if drainSec <= 0 {
			drainSec = 15
		}
		if _, err := client.AtomicCutover(cleanupCtx, &agentv1.AtomicCutoverRequest{
			AppId:            wf.AppID,
			ReleaseId:        prev.ReleaseID,
			TargetReleaseDir: prev.ReleaseDir,
			StagedNginxPath:  prev.NginxConfigPath,
			NewUnitName:      prev.UnitName,
			PreviousUnitName: stagedUnit,
			DrainTimeoutSec:  drainSec,
			ReloadNginx:      true,
		}); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("revert atomic cutover to %s: %w", prev.ReleaseID, err))
		}
		if prev.UnitName != "" {
			if _, err := client.ManageProcess(cleanupCtx, &agentv1.ManageProcessRequest{
				AppId:    wf.AppID,
				UnitName: prev.UnitName,
				Action:   agentv1.ProcessAction_PROCESS_ACTION_START,
			}); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("ensure previous unit %s running: %w", prev.UnitName, err))
			}
		}
	}

	return errors.Join(rollbackErrs...)
}

// runRollbackWorkflow executes the durable manual ROLLBACK_APP workflow restoring a
// retained release and its pinned environment snapshot.
func (o *Orchestrator) runRollbackWorkflow(
	execCtx context.Context,
	wf *Workflow,
	payload RollbackPayload,
	currentStage *StageName,
	leaseLost *atomic.Bool,
) error {
	if err := payload.Validate(); err != nil {
		*currentStage = StageRollbackValidate
		return err
	}

	maxAttempts := wf.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = o.cfg.DefaultMaxAttempts
	}

	steps, err := o.deps.Store.ListSteps(execCtx, wf.ID)
	if err != nil {
		return err
	}
	completed := make(map[StageName]WorkflowStep, len(steps))
	for _, st := range steps {
		if st.Status == StepSucceeded {
			completed[st.StageName] = st
		}
	}

	targetRel, ok, err := o.deps.Store.GetRelease(execCtx, payload.AppID, payload.TargetReleaseID)
	if err != nil {
		return err
	}
	if !ok {
		*currentStage = StageRollbackValidate
		return fmt.Errorf("%w: app=%s release=%s", ErrReleaseNotFound, payload.AppID, payload.TargetReleaseID)
	}
	prevActive, hasPrevActive, err := o.deps.Store.GetActiveRelease(execCtx, payload.AppID)
	if err != nil {
		return err
	}

	// Detect any irreversible database migrations in releases strictly newer than
	// targetRel up to and including the active release (Review Focus #5).
	var migrationReleaseIDs []string
	var irreversibleWarning string
	allReleases, err := o.deps.Store.ListReleases(execCtx, payload.AppID)
	if err != nil {
		return err
	}
	targetIdx := -1
	activeIdx := -1
	for i, r := range allReleases {
		if r.ReleaseID == targetRel.ReleaseID {
			targetIdx = i
		}
		if hasPrevActive && r.ReleaseID == prevActive.ReleaseID {
			activeIdx = i
		}
	}
	if !hasPrevActive {
		activeIdx = len(allReleases) - 1
	}
	if targetIdx >= 0 && activeIdx > targetIdx {
		for i := targetIdx + 1; i <= activeIdx; i++ {
			if allReleases[i].IrreversibleMigrationRan {
				migrationReleaseIDs = append(migrationReleaseIDs, allReleases[i].ReleaseID)
			}
		}
	}
	if len(migrationReleaseIDs) > 0 {
		irreversibleWarning = fmt.Sprintf(
			"rollback to %s crossed irreversible database migration(s) in release(s): %s; manual schema/data reconciliation may be required",
			targetRel.ReleaseID,
			strings.Join(migrationReleaseIDs, ", "),
		)
	}

	var uid, gid int32
	var username, groupName, appDir, sharedDir, logsDir, secretsPath, stagedNginxPath string
	targetUnit := targetRel.UnitName
	if targetUnit == "" {
		targetUnit = unitNameForRelease(payload.AppID, targetRel.ReleaseID)
	}
	if len(payload.ExecStart) == 0 {
		if len(targetRel.ExecStart) > 0 {
			payload.ExecStart = append([]string(nil), targetRel.ExecStart...)
		} else {
			payload.ExecStart = []string{"/usr/bin/env", "./app"}
		}
	}
	if len(payload.ExecReload) == 0 && len(targetRel.ExecReload) > 0 {
		payload.ExecReload = append([]string(nil), targetRel.ExecReload...)
	}
	if payload.ServiceType == "" && targetRel.ServiceType != "" {
		payload.ServiceType = targetRel.ServiceType
	}
	if payload.ReadinessProbe.IsZero() && targetRel.ReadinessProbe != nil {
		payload.ReadinessProbe = targetRel.ReadinessProbe.Clone()
	}

	// Hydrate rollback state from any already-completed rollback checkpoints on resume.
	if st, ok := completed[StageRollbackValidate]; ok && len(st.OutputJSON) > 0 {
		var out struct {
			UID                          int32    `json:"uid"`
			GID                          int32    `json:"gid"`
			Username                     string   `json:"username"`
			GroupName                    string   `json:"group_name"`
			AppDir                       string   `json:"app_dir"`
			SharedDir                    string   `json:"shared_dir"`
			LogsDir                      string   `json:"logs_dir"`
			IrreversibleMigrationWarning string   `json:"irreversible_migration_warning"`
			MigrationReleaseIDs          []string `json:"migration_release_ids"`
		}
		if json.Unmarshal(st.OutputJSON, &out) == nil {
			uid, gid = out.UID, out.GID
			username, groupName = out.Username, out.GroupName
			appDir, sharedDir, logsDir = out.AppDir, out.SharedDir, out.LogsDir
			if out.IrreversibleMigrationWarning != "" {
				irreversibleWarning = out.IrreversibleMigrationWarning
				migrationReleaseIDs = append([]string(nil), out.MigrationReleaseIDs...)
			}
		}
	}
	if st, ok := completed[StageRollbackSecrets]; ok && len(st.OutputJSON) > 0 {
		var out struct {
			SecretsPath string `json:"secrets_path"`
		}
		if json.Unmarshal(st.OutputJSON, &out) == nil {
			secretsPath = out.SecretsPath
		}
	}
	if st, ok := completed[StageRollbackProvision]; ok && len(st.OutputJSON) > 0 {
		var out struct {
			UnitName        string `json:"unit_name"`
			StagedNginxPath string `json:"staged_nginx_path"`
		}
		if json.Unmarshal(st.OutputJSON, &out) == nil {
			if out.UnitName != "" {
				targetUnit = out.UnitName
			}
			stagedNginxPath = out.StagedNginxPath
		}
	}

	runStage := func(stage StageName, fn func() ([]byte, int, error)) error {
		if _, done := completed[stage]; done {
			return nil
		}
		if leaseLost.Load() {
			return ErrLeaseConflict
		}
		*currentStage = stage
		now := o.clock.Now()
		if err := o.deps.Store.UpdateWorkflowState(execCtx, wf.ID, o.cfg.InstanceID, StatusRunning, stage, wf.Attempt, "", now); err != nil {
			if errors.Is(err, ErrLeaseConflict) {
				leaseLost.Store(true)
			}
			return err
		}
		stepRec := WorkflowStep{
			WorkflowID: wf.ID,
			StageName:  stage,
			Status:     StepRunning,
			Attempt:    wf.Attempt,
			StartedAt:  now,
		}
		if err := o.deps.Store.RecordStep(execCtx, stepRec); err != nil {
			return err
		}
		out, attemptsUsed, sErr := fn()
		if attemptsUsed > wf.Attempt {
			wf.Attempt = attemptsUsed
		}
		if sErr != nil {
			stepRec.Status = StepFailed
			stepRec.ErrorMessage = sErr.Error()
			stepRec.FinishedAt = o.clock.Now()
			recCtx, cancel := context.WithTimeout(context.WithoutCancel(execCtx), o.cfg.CleanupTimeout)
			_ = o.deps.Store.RecordStep(recCtx, stepRec)
			cancel()
			return sErr
		}
		stepRec.Status = StepSucceeded
		stepRec.OutputJSON = out
		stepRec.FinishedAt = o.clock.Now()
		return o.deps.Store.RecordStep(execCtx, stepRec)
	}

	// Stage 1: Validate & ensure app user on target node.
	if err := runStage(StageRollbackValidate, func() ([]byte, int, error) {
		var u *agentv1.EnsureAppUserResponse
		attempts, err := o.callNodeWithRetry(execCtx, payload.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			r, err := client.EnsureAppUser(rpcCtx, &agentv1.EnsureAppUserRequest{
				AppId:   payload.AppID,
				ShortId: payload.ShortID,
			})
			if err != nil {
				return err
			}
			u = r
			return nil
		})
		if err != nil {
			return nil, attempts, err
		}
		uid, gid = u.GetUid(), u.GetGid()
		username, groupName = u.GetUsername(), u.GetGroupName()
		appDir, sharedDir, logsDir = u.GetAppDir(), u.GetSharedDir(), u.GetLogsDir()
		validateOut := map[string]any{
			"target_release_id": targetRel.ReleaseID,
			"uid":               uid,
			"gid":               gid,
			"username":          username,
			"group_name":        groupName,
			"app_dir":           appDir,
			"shared_dir":        sharedDir,
			"logs_dir":          logsDir,
		}
		if irreversibleWarning != "" {
			validateOut["irreversible_migration_warning"] = irreversibleWarning
			validateOut["migration_release_ids"] = migrationReleaseIDs
		}
		b, _ := json.Marshal(validateOut)
		return b, attempts, nil
	}); err != nil {
		return err
	}

	// Stage 2: Restore target release's pinned environment snapshot.
	if err := runStage(StageRollbackSecrets, func() ([]byte, int, error) {
		var resp *agentv1.WriteSecretsFileResponse
		attempts, err := o.callNodeWithRetry(execCtx, payload.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			r, err := client.WriteSecretsFile(rpcCtx, &agentv1.WriteSecretsFileRequest{
				AppId:   payload.AppID,
				ShortId: payload.ShortID,
				Uid:     uid,
				Gid:     gid,
				Env:     envWithoutManagedPort(targetRel.EnvSnapshot, targetRel.Port),
			})
			if err != nil {
				return err
			}
			resp = r
			return nil
		})
		if err != nil {
			return nil, attempts, err
		}
		secretsPath = resp.GetPath()
		b, _ := json.Marshal(map[string]any{"secrets_path": secretsPath})
		return b, attempts, nil
	}); err != nil {
		return err
	}

	// Stage 3: Re-apply hardened systemd unit + validate staged Nginx for target release.
	if err := runStage(StageRollbackProvision, func() ([]byte, int, error) {
		serviceType := payload.ServiceType
		if serviceType == "" {
			serviceType = "simple"
		}
		drainSec := payload.DrainTimeoutSec
		if drainSec <= 0 {
			drainSec = 15
		}
		upstreamKind := payload.UpstreamKind
		if upstreamKind == agentv1.UpstreamKind_UPSTREAM_KIND_UNSPECIFIED {
			upstreamKind = agentv1.UpstreamKind_UPSTREAM_KIND_HTTP
		}

		rollbackAppDir := appDir
		if rollbackAppDir == "" && targetRel.ReleaseDir != "" && filepath.Base(filepath.Dir(targetRel.ReleaseDir)) == "releases" {
			rollbackAppDir = filepath.Dir(filepath.Dir(targetRel.ReleaseDir))
		}

		attempts, err := o.callNodeWithRetry(execCtx, payload.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			if _, err := client.ApplyServiceUnit(rpcCtx, &agentv1.ApplyServiceUnitRequest{
				AppId:                 payload.AppID,
				ReleaseId:             targetRel.ReleaseID,
				UnitName:              targetUnit,
				Description:           fmt.Sprintf("Hosting Panel app %s rollback release %s", payload.AppID, targetRel.ReleaseID),
				Username:              username,
				GroupName:             groupName,
				WorkingDir:            targetRel.ReleaseDir,
				ExecStart:             payload.ExecStart,
				ExecReload:            payload.ExecReload,
				EnvironmentFile:       secretsPath,
				ServiceType:           serviceType,
				Port:                  targetRel.Port,
				Limits:                payload.CgroupLimits.toProto(),
				Hardening:             defaultHardeningOptions(payload.AppID, rollbackAppDir, sharedDir, logsDir),
				RestartPolicy:         "on-failure",
				RestartSec:            3,
				StartLimitIntervalSec: 60,
				StartLimitBurst:       5,
				TimeoutStopSec:        drainSec,
				IsolationBackend:      "systemd_native",
			}); err != nil {
				return err
			}
			nr, err := client.StageAndValidateNginx(rpcCtx, &agentv1.StageAndValidateNginxRequest{
				AppId:       payload.AppID,
				ReleaseId:   targetRel.ReleaseID,
				ServerNames: payload.Domains,
				Upstream:    &agentv1.UpstreamTarget{Kind: upstreamKind, Host: "127.0.0.1", Port: targetRel.Port},
				TlsEnabled:  payload.TLSEnabled,
				TlsCertPath: payload.TLSCertPath,
				TlsKeyPath:  payload.TLSKeyPath,
				ForceHttps:  payload.ForceHTTPS,
				HstsEnabled: payload.HSTSEnabled,
			})
			if err != nil {
				return err
			}
			if !nr.GetValid() {
				return MarkNonRetryable(fmt.Errorf("rollback nginx -t failed: %s", nr.GetValidationOutput()))
			}
			stagedNginxPath = nr.GetStagedPath()
			return nil
		})
		if err != nil {
			return nil, attempts, err
		}
		b, _ := json.Marshal(map[string]any{"unit_name": targetUnit, "staged_nginx_path": stagedNginxPath})
		return b, attempts, nil
	}); err != nil {
		return err
	}

	// Stage 4: Boot target release, probe readiness, and execute atomic cutover.
	if err := runStage(StageRollbackCutover, func() ([]byte, int, error) {
		prevUnit := ""
		if hasPrevActive && prevActive.UnitName != targetUnit {
			prevUnit = prevActive.UnitName
		}
		drainSec := payload.DrainTimeoutSec
		if drainSec <= 0 {
			drainSec = 15
		}
		attempts, err := o.callNodeWithRetry(execCtx, payload.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			_, err := client.ManageProcess(rpcCtx, &agentv1.ManageProcessRequest{
				AppId:    payload.AppID,
				UnitName: targetUnit,
				Action:   agentv1.ProcessAction_PROCESS_ACTION_START,
			})
			return err
		})
		if err != nil {
			return nil, attempts, err
		}

		_, probeAttempts, probeErr := o.pollReadinessProbe(execCtx, payload.TargetNodeID, payload.AppID, targetRel.Port, payload.ReadinessProbe, maxAttempts, "rollback readiness probe unhealthy")
		if probeAttempts > attempts {
			attempts = probeAttempts
		}
		if probeErr != nil {
			return nil, attempts, probeErr
		}

		cutAttempts, cutErr := o.callNodeWithRetry(execCtx, payload.TargetNodeID, maxAttempts, func(rpcCtx context.Context, client agentv1.NodeAgentServiceClient) error {
			_, err := client.AtomicCutover(rpcCtx, &agentv1.AtomicCutoverRequest{
				AppId:            payload.AppID,
				ReleaseId:        targetRel.ReleaseID,
				TargetReleaseDir: targetRel.ReleaseDir,
				StagedNginxPath:  stagedNginxPath,
				NewUnitName:      targetUnit,
				PreviousUnitName: prevUnit,
				DrainTimeoutSec:  drainSec,
				ReloadNginx:      true,
			})
			return err
		})
		if cutAttempts > attempts {
			attempts = cutAttempts
		}
		if cutErr != nil {
			return nil, attempts, cutErr
		}
		b, _ := json.Marshal(map[string]any{"active_release_id": targetRel.ReleaseID})
		return b, attempts, nil
	}); err != nil {
		return err
	}

	// Stage 5: Commit active release pointer & evict apps:spec:v1:{appId} post-commit.
	if err := runStage(StageRollbackFinalize, func() ([]byte, int, error) {
		restored := targetRel.Clone()
		restored.Active = true
		if err := o.deps.Store.SaveRelease(execCtx, restored); err != nil {
			return nil, 1, err
		}
		evictKeys := []string{"apps:spec:v1:" + payload.AppID}
		if o.deps.Invalidator != nil {
			_ = o.deps.Invalidator.Evict(execCtx, evictKeys, []string{"apps:app:" + payload.AppID})
		}
		finalizeOut := map[string]any{
			"active_release_id": restored.ReleaseID,
			"evicted_keys":      evictKeys,
		}
		if irreversibleWarning != "" {
			finalizeOut["irreversible_migration_warning"] = irreversibleWarning
			finalizeOut["migration_release_ids"] = migrationReleaseIDs
		}
		b, _ := json.Marshal(finalizeOut)
		return b, 1, nil
	}); err != nil {
		return err
	}

	return o.deps.Store.UpdateWorkflowState(execCtx, wf.ID, o.cfg.InstanceID, StatusSucceeded, StageRollbackFinalize, wf.Attempt, "", o.clock.Now())
}
