package server

import (
	"context"
	"errors"
	"io"
	"os"
	osexec "os/exec"
	"sync/atomic"
	"syscall"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/files"
	agenthosting "github.com/hosting-panel/hosting-panel/internal/agent/hosting"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Compile-time assertion that AgentServer implements all 62 NodeAgentService RPCs.
var _ agentv1.NodeAgentServiceServer = (*AgentServer)(nil)

// AgentServer implements agentv1.NodeAgentServiceServer with fail-closed schema
// validation ahead of every host primitive delegation.
type AgentServer struct {
	agentv1.UnimplementedNodeAgentServiceServer
	deps Dependencies
}

// New constructs an AgentServer backed by the supplied narrow host primitive interfaces.
func New(deps Dependencies) *AgentServer {
	return &AgentServer{deps: deps}
}

// Close releases background resources held by wired dependencies (such as active PTY sessions).
func (s *AgentServer) Close() error {
	if s == nil || s.deps.Terminal == nil {
		return nil
	}
	if closer, ok := s.deps.Terminal.(interface{ CloseAll() error }); ok {
		return closer.CloseAll()
	}
	return nil
}

func mapError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	case errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, access.ErrIdleTimeout):
		return status.Error(codes.DeadlineExceeded, err.Error())

	// PermissionDenied: jail escapes, archive slip, forbidden mode bits, disallowed services/shells, OS EACCES/EPERM.
	case errors.Is(err, files.ErrPathEscape),
		errors.Is(err, files.ErrArchiveSlip),
		errors.Is(err, files.ErrForbiddenMode),
		errors.Is(err, ops.ErrShellForbidden),
		errors.Is(err, ops.ErrServiceNotAllowed),
		errors.Is(err, ops.ErrServiceProtected),
		errors.Is(err, ops.ErrBackupTarSlip),
		errors.Is(err, ops.ErrBackupSymlinkEscape),
		errors.Is(err, os.ErrPermission),
		errors.Is(err, syscall.EACCES),
		errors.Is(err, syscall.EPERM):
		return status.Error(codes.PermissionDenied, err.Error())

	// NotFound: missing files, trash entries, PTY sessions, uninstalled host services.
	case errors.Is(err, files.ErrNotFound),
		errors.Is(err, files.ErrTrashNotFound),
		errors.Is(err, access.ErrSessionNotFound),
		errors.Is(err, ops.ErrServiceNotInstalled),
		errors.Is(err, os.ErrNotExist):
		return status.Error(codes.NotFound, err.Error())

	// AlreadyExists: destination collision.
	case errors.Is(err, files.ErrAlreadyExists),
		errors.Is(err, agenthosting.ErrUIDConflict),
		errors.Is(err, os.ErrExist):
		return status.Error(codes.AlreadyExists, err.Error())

	// FailedPrecondition: size/archive bounds, dir/file type mismatch, checksum/encryption/config validation failures.
	case errors.Is(err, files.ErrFileTooLarge),
		errors.Is(err, files.ErrArchiveTooLarge),
		errors.Is(err, files.ErrIsDirectory),
		errors.Is(err, files.ErrNotDirectory),
		errors.Is(err, access.ErrValidationFailed),
		errors.Is(err, access.ErrSessionClosed),
		errors.Is(err, agenthosting.ErrBackupAuthFailed),
		errors.Is(err, ops.ErrChecksumMismatch),
		errors.Is(err, ops.ErrEncryptionKeyRequired),
		errors.Is(err, ops.ErrUnexpectedPlaintext),
		errors.Is(err, ops.ErrUnsafeArchiveEntry),
		errors.Is(err, ops.ErrArchiveLimitExceeded),
		errors.Is(err, ops.ErrMissingRunner),
		errors.Is(err, ops.ErrServiceActionUnsupported),
		errors.Is(err, ops.ErrServiceCommandFailed):
		return status.Error(codes.FailedPrecondition, err.Error())

	// InvalidArgument: domain validation errors.
	case errors.Is(err, files.ErrInvalidPath),
		errors.Is(err, files.ErrInvalidAppID),
		errors.Is(err, files.ErrUnsupportedFormat),
		errors.Is(err, access.ErrInvalidUsername),
		errors.Is(err, access.ErrInvalidPath),
		errors.Is(err, access.ErrInvalidSubpath),
		errors.Is(err, access.ErrInvalidCIDR),
		errors.Is(err, access.ErrInvalidSSHKey),
		errors.Is(err, access.ErrInvalidConfig),
		errors.Is(err, access.ErrInvalidPassword),
		errors.Is(err, access.ErrInvalidCommand),
		errors.Is(err, ops.ErrInvalidCronSpec),
		errors.Is(err, ops.ErrInvalidCronSchedule),
		errors.Is(err, ops.ErrInvalidDBEngine),
		errors.Is(err, ops.ErrInvalidDBIdentifier),
		errors.Is(err, ops.ErrInvalidDBPassword),
		errors.Is(err, ops.ErrInvalidValkeyPrefix),
		errors.Is(err, ops.ErrInvalidEncryptionKey),
		errors.Is(err, ops.ErrInvalidSHA256),
		errors.Is(err, ops.ErrInvalidS3Config),
		errors.Is(err, ops.ErrInvalidS3Key),
		errors.Is(err, ops.ErrInvalidFirewallRule),
		errors.Is(err, ops.ErrInvalidFail2BanInput),
		errors.Is(err, ops.ErrInvalidHtpasswd),
		errors.Is(err, ops.ErrInvalidNginxAccess),
		errors.Is(err, ops.ErrInvalidCommand),
		errors.Is(err, ops.ErrInvalidPath),
		errors.Is(err, ops.ErrInvalidServiceAction),
		errors.Is(err, agenthosting.ErrInvalidInput):
		return status.Error(codes.InvalidArgument, err.Error())

	default:
		return status.Error(codes.Internal, err.Error())
	}
}

func (s *AgentServer) GetHostInfo(ctx context.Context, req *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	if err := ValidateGetHostInfoRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.GetHostInfo(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) EnsureAppUser(ctx context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error) {
	if err := ValidateEnsureAppUserRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.EnsureAppUser(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) StageRelease(ctx context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
	if err := ValidateStageReleaseRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.StageRelease(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RunBuild(req *agentv1.RunBuildRequest, stream grpc.ServerStreamingServer[agentv1.BuildLogChunk]) error {
	if err := ValidateRunBuildRequest(req); err != nil {
		return err
	}
	if s.deps.Exec == nil {
		return status.Error(codes.Unimplemented, "exec runner backend not configured")
	}
	err := s.deps.Exec.RunBuild(stream.Context(), req, func(chunk *agentv1.BuildLogChunk) error {
		if chunk == nil {
			return nil
		}
		return stream.Send(chunk)
	})
	return mapError(err)
}

func (s *AgentServer) WriteSecretsFile(ctx context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
	if err := ValidateWriteSecretsFileRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.WriteSecretsFile(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ApplyServiceUnit(ctx context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
	if err := ValidateApplyServiceUnitRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Systemd == nil {
		return nil, status.Error(codes.Unimplemented, "systemd backend not configured")
	}
	resp, err := s.deps.Systemd.ApplyServiceUnit(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) StageAndValidateNginx(ctx context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	if err := ValidateStageAndValidateNginxRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Nginx == nil {
		return nil, status.Error(codes.Unimplemented, "nginx manager backend not configured")
	}
	resp, err := s.deps.Nginx.StageAndValidateNginx(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RemoveNginxSite(ctx context.Context, req *agentv1.RemoveNginxSiteRequest) (*agentv1.RemoveNginxSiteResponse, error) {
	if err := ValidateRemoveNginxSiteRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Nginx == nil {
		return nil, status.Error(codes.Unimplemented, "nginx manager backend not configured")
	}
	resp, err := s.deps.Nginx.RemoveNginxSite(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) AtomicCutover(ctx context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error) {
	if err := ValidateAtomicCutoverRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.AtomicCutover(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ManageProcess(ctx context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	if err := ValidateManageProcessRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Systemd == nil {
		return nil, status.Error(codes.Unimplemented, "systemd backend not configured")
	}
	resp, err := s.deps.Systemd.ManageProcess(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RunHealthProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
	if err := ValidateRunHealthProbeRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Probe == nil {
		return nil, status.Error(codes.Unimplemented, "health prober backend not configured")
	}
	resp, err := s.deps.Probe.RunHealthProbe(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) GetMetrics(ctx context.Context, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error) {
	if err := ValidateGetMetricsRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Cgroup == nil {
		return nil, status.Error(codes.Unimplemented, "cgroup reader backend not configured")
	}
	resp, err := s.deps.Cgroup.GetMetrics(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) StreamLogs(req *agentv1.StreamLogsRequest, stream grpc.ServerStreamingServer[agentv1.LogChunk]) error {
	if err := ValidateStreamLogsRequest(req); err != nil {
		return err
	}
	if s.deps.Logs == nil {
		return status.Error(codes.Unimplemented, "log streamer backend not configured")
	}
	err := s.deps.Logs.StreamLogs(stream.Context(), req, func(chunk *agentv1.LogChunk) error {
		if chunk == nil {
			return nil
		}
		return stream.Send(chunk)
	})
	return mapError(err)
}

func (s *AgentServer) CheckDrift(ctx context.Context, req *agentv1.CheckDriftRequest) (*agentv1.CheckDriftResponse, error) {
	if err := ValidateCheckDriftRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Drift == nil {
		return nil, status.Error(codes.Unimplemented, "drift detector backend not configured")
	}
	resp, err := s.deps.Drift.CheckDrift(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RunHostRuntimeCommand(ctx context.Context, req *agentv1.RunHostRuntimeCommandRequest) (*agentv1.RunHostRuntimeCommandResponse, error) {
	if err := ValidateRunHostRuntimeCommandRequest(req); err != nil {
		return nil, err
	}
	if s.deps.RuntimeHost == nil {
		return nil, status.Error(codes.Unimplemented, "runtime host runner backend not configured")
	}
	resp, err := s.deps.RuntimeHost.RunHostRuntimeCommand(ctx, req)
	return resp, mapError(err)
}

// =============================================================================
// FILE MANAGER RPCS (15-26)
// =============================================================================

func (s *AgentServer) ListDirectory(ctx context.Context, req *agentv1.ListDirectoryRequest) (*agentv1.ListDirectoryResponse, error) {
	if err := ValidateListDirectoryRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.ListDirectory(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) StatEntry(ctx context.Context, req *agentv1.StatEntryRequest) (*agentv1.StatEntryResponse, error) {
	if err := ValidateStatEntryRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.StatEntry(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ReadFile(ctx context.Context, req *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error) {
	if err := ValidateReadFileRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.ReadFile(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) WriteFileAtomic(ctx context.Context, req *agentv1.WriteFileAtomicRequest) (*agentv1.WriteFileAtomicResponse, error) {
	if err := ValidateWriteFileAtomicRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.WriteFileAtomic(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) CreateEntry(ctx context.Context, req *agentv1.CreateEntryRequest) (*agentv1.CreateEntryResponse, error) {
	if err := ValidateCreateEntryRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.CreateEntry(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) MoveEntry(ctx context.Context, req *agentv1.MoveEntryRequest) (*agentv1.MoveEntryResponse, error) {
	if err := ValidateMoveEntryRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.MoveEntry(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) CopyEntry(ctx context.Context, req *agentv1.CopyEntryRequest) (*agentv1.CopyEntryResponse, error) {
	if err := ValidateCopyEntryRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.CopyEntry(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) DeleteEntries(ctx context.Context, req *agentv1.DeleteEntriesRequest) (*agentv1.DeleteEntriesResponse, error) {
	if err := ValidateDeleteEntriesRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.DeleteEntries(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ChmodEntries(ctx context.Context, req *agentv1.ChmodEntriesRequest) (*agentv1.ChmodEntriesResponse, error) {
	if err := ValidateChmodEntriesRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.ChmodEntries(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) CompressEntries(ctx context.Context, req *agentv1.CompressEntriesRequest) (*agentv1.CompressEntriesResponse, error) {
	if err := ValidateCompressEntriesRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.CompressEntries(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ExtractArchiveFile(ctx context.Context, req *agentv1.ExtractArchiveFileRequest) (*agentv1.ExtractArchiveFileResponse, error) {
	if err := ValidateExtractArchiveFileRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.ExtractArchiveFile(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) SearchFiles(ctx context.Context, req *agentv1.SearchFilesRequest) (*agentv1.SearchFilesResponse, error) {
	if err := ValidateSearchFilesRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Files == nil {
		return nil, status.Error(codes.Unimplemented, "file manager backend not configured")
	}
	resp, err := s.deps.Files.SearchFiles(ctx, req)
	return resp, mapError(err)
}

// =============================================================================
// ACCESS & TERMINAL RPCS (27-32)
// =============================================================================

func (s *AgentServer) SyncAccessAccount(ctx context.Context, req *agentv1.SyncAccessAccountRequest) (*agentv1.SyncAccessAccountResponse, error) {
	if err := ValidateSyncAccessAccountRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Access == nil {
		return nil, status.Error(codes.Unimplemented, "access manager backend not configured")
	}
	resp, err := s.deps.Access.SyncAccessAccount(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) DeleteAccessAccount(ctx context.Context, req *agentv1.DeleteAccessAccountRequest) (*agentv1.DeleteAccessAccountResponse, error) {
	if err := ValidateDeleteAccessAccountRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Access == nil {
		return nil, status.Error(codes.Unimplemented, "access manager backend not configured")
	}
	resp, err := s.deps.Access.DeleteAccessAccount(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) SyncSSHKeys(ctx context.Context, req *agentv1.SyncSSHKeysRequest) (*agentv1.SyncSSHKeysResponse, error) {
	if err := ValidateSyncSSHKeysRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Access == nil {
		return nil, status.Error(codes.Unimplemented, "access manager backend not configured")
	}
	resp, err := s.deps.Access.SyncSSHKeys(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ListActiveAccessSessions(ctx context.Context, req *agentv1.ListActiveAccessSessionsRequest) (*agentv1.ListActiveAccessSessionsResponse, error) {
	if err := ValidateListActiveAccessSessionsRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Access == nil {
		return nil, status.Error(codes.Unimplemented, "access manager backend not configured")
	}
	resp, err := s.deps.Access.ListActiveAccessSessions(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) KickAccessSession(ctx context.Context, req *agentv1.KickAccessSessionRequest) (*agentv1.KickAccessSessionResponse, error) {
	if err := ValidateKickAccessSessionRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Access == nil {
		return nil, status.Error(codes.Unimplemented, "access manager backend not configured")
	}
	resp, err := s.deps.Access.KickAccessSession(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) OpenTerminalStream(stream grpc.BidiStreamingServer[agentv1.TerminalInput, agentv1.TerminalOutput]) error {
	if s.deps.Terminal == nil {
		return status.Error(codes.Unimplemented, "terminal manager backend not configured")
	}

	firstFrame, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return invalidArg("terminal stream closed before init frame")
		}
		return mapError(err)
	}
	initFrame := firstFrame.GetInit()
	if err := ValidateTerminalInit(initFrame); err != nil {
		return err
	}

	sessCtx, cancelSess := context.WithCancel(stream.Context())
	defer cancelSess()

	sess, err := s.deps.Terminal.OpenTerminal(sessCtx, initFrame)
	if err != nil {
		return mapError(err)
	}
	defer func() {
		cancelSess()
		_ = sess.Close()
	}()

	// Emit initial ready frame carrying the allocated session ID.
	if err := stream.Send(&agentv1.TerminalOutput{
		SessionId:       sess.ID(),
		TimestampUnixMs: time.Now().UnixMilli(),
	}); err != nil {
		return mapError(err)
	}

	var handlerDone atomic.Bool
	recvErrCh := make(chan error, 1)
	go func() {
		defer close(recvErrCh)
		for {
			in, rerr := stream.Recv()
			if handlerDone.Load() {
				return
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					recvErrCh <- rerr
				}
				_ = sess.Close()
				return
			}

			switch p := in.GetPayload().(type) {
			case *agentv1.TerminalInput_StdinData:
				if len(p.StdinData) == 0 {
					continue
				}
				if _, werr := sess.Write(p.StdinData); werr != nil {
					if errors.Is(werr, access.ErrSessionClosed) || errors.Is(werr, os.ErrClosed) || errors.Is(werr, io.EOF) {
						return
					}
					recvErrCh <- werr
					_ = sess.Close()
					return
				}

			case *agentv1.TerminalInput_Resize:
				if verr := ValidateTerminalResize(p.Resize); verr != nil {
					recvErrCh <- verr
					_ = sess.Close()
					return
				}
				if rserr := sess.Resize(uint16(p.Resize.GetCols()), uint16(p.Resize.GetRows())); rserr != nil {
					if errors.Is(rserr, access.ErrSessionClosed) || errors.Is(rserr, os.ErrClosed) {
						return
					}
					recvErrCh <- rserr
					_ = sess.Close()
					return
				}

			case *agentv1.TerminalInput_Close:
				if p.Close {
					_ = sess.Close()
					return
				}

			case *agentv1.TerminalInput_Init:
				recvErrCh <- invalidArg("duplicate terminal init frame")
				_ = sess.Close()
				return

			default:
				recvErrCh <- invalidArg("terminal input frame missing payload")
				_ = sess.Close()
				return
			}
		}
	}()

	// Pump PTY stdout -> client in the handler goroutine (single Send caller).
	buf := make([]byte, 32*1024)
	var readErr error
	for {
		n, rerr := sess.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if sendErr := stream.Send(&agentv1.TerminalOutput{
				StdoutData:      chunk,
				SessionId:       sess.ID(),
				TimestampUnixMs: time.Now().UnixMilli(),
			}); sendErr != nil {
				handlerDone.Store(true)
				return mapError(sendErr)
			}
		}
		if rerr != nil {
			readErr = rerr
			break
		}
	}

	handlerDone.Store(true)

	// Collect exit status cleanly; ensure session is reaped before emitting exit frame.
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		_ = sess.Close()
	}
	waitErr := sess.Wait()

	var recvErr error
	select {
	case err, ok := <-recvErrCh:
		if ok {
			recvErr = err
		}
	default:
	}
	if recvErr != nil {
		return mapError(recvErr)
	}

	if stream.Context().Err() != nil {
		return mapError(stream.Context().Err())
	}

	exitCode := int32(0)
	var exitMsg string
	if waitErr != nil {
		var ee *osexec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = int32(ee.ExitCode())
		} else {
			exitCode = 1
			exitMsg = waitErr.Error()
		}
	}
	if errors.Is(readErr, access.ErrIdleTimeout) || errors.Is(sess.TerminationReason(), access.ErrIdleTimeout) {
		exitMsg = access.ErrIdleTimeout.Error()
		if exitCode == 0 {
			exitCode = 124
		}
	} else if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, os.ErrClosed) && exitMsg == "" {
		exitMsg = readErr.Error()
	}

	if sendErr := stream.Send(&agentv1.TerminalOutput{
		Exited:          true,
		ExitCode:        exitCode,
		ErrorMessage:    exitMsg,
		SessionId:       sess.ID(),
		TimestampUnixMs: time.Now().UnixMilli(),
	}); sendErr != nil {
		return mapError(sendErr)
	}

	return nil
}

// =============================================================================
// OPS RPCS: CRON, DATABASES, BACKUPS, SECURITY, HOST SERVICES (33-47)
// =============================================================================

func (s *AgentServer) ApplyCronUnit(ctx context.Context, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	if err := ValidateApplyCronUnitRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Cron == nil {
		return nil, status.Error(codes.Unimplemented, "cron manager backend not configured")
	}
	resp, err := s.deps.Cron.ApplyCronUnit(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RemoveCronUnit(ctx context.Context, req *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	if err := ValidateRemoveCronUnitRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Cron == nil {
		return nil, status.Error(codes.Unimplemented, "cron manager backend not configured")
	}
	resp, err := s.deps.Cron.RemoveCronUnit(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RunCronNow(ctx context.Context, req *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error) {
	if err := ValidateRunCronNowRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Cron == nil {
		return nil, status.Error(codes.Unimplemented, "cron manager backend not configured")
	}
	resp, err := s.deps.Cron.RunCronNow(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ProvisionDatabase(ctx context.Context, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	if err := ValidateProvisionDatabaseRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Database == nil {
		return nil, status.Error(codes.Unimplemented, "database manager backend not configured")
	}
	resp, err := s.deps.Database.ProvisionDatabase(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) DropDatabase(ctx context.Context, req *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	if err := ValidateDropDatabaseRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Database == nil {
		return nil, status.Error(codes.Unimplemented, "database manager backend not configured")
	}
	resp, err := s.deps.Database.DropDatabase(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) DumpDatabase(ctx context.Context, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error) {
	if err := ValidateDumpDatabaseRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Database == nil {
		return nil, status.Error(codes.Unimplemented, "database manager backend not configured")
	}
	resp, err := s.deps.Database.DumpDatabase(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RestoreDatabase(ctx context.Context, req *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error) {
	if err := ValidateRestoreDatabaseRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Database == nil {
		return nil, status.Error(codes.Unimplemented, "database manager backend not configured")
	}
	resp, err := s.deps.Database.RestoreDatabase(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) CreateAppBackup(ctx context.Context, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error) {
	if err := ValidateCreateAppBackupRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Backup == nil {
		return nil, status.Error(codes.Unimplemented, "backup manager backend not configured")
	}
	resp, err := s.deps.Backup.CreateAppBackup(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RestoreAppBackup(ctx context.Context, req *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error) {
	if err := ValidateRestoreAppBackupRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Backup == nil {
		return nil, status.Error(codes.Unimplemented, "backup manager backend not configured")
	}
	resp, err := s.deps.Backup.RestoreAppBackup(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ApplyFirewallRule(ctx context.Context, req *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	if err := ValidateApplyFirewallRuleRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Security == nil {
		return nil, status.Error(codes.Unimplemented, "security manager backend not configured")
	}
	resp, err := s.deps.Security.ApplyFirewallRule(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) DeleteFirewallRule(ctx context.Context, req *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	if err := ValidateDeleteFirewallRuleRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Security == nil {
		return nil, status.Error(codes.Unimplemented, "security manager backend not configured")
	}
	resp, err := s.deps.Security.DeleteFirewallRule(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ListFail2BanJails(ctx context.Context, req *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	if err := ValidateListFail2BanJailsRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Security == nil {
		return nil, status.Error(codes.Unimplemented, "security manager backend not configured")
	}
	resp, err := s.deps.Security.ListFail2BanJails(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) UnbanIP(ctx context.Context, req *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error) {
	if err := ValidateUnbanIPRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Security == nil {
		return nil, status.Error(codes.Unimplemented, "security manager backend not configured")
	}
	resp, err := s.deps.Security.UnbanIP(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ListHostServices(ctx context.Context, req *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	if err := ValidateListHostServicesRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Services == nil {
		return nil, status.Error(codes.Unimplemented, "host service manager backend not configured")
	}
	resp, err := s.deps.Services.ListHostServices(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ManageHostService(ctx context.Context, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	if err := ValidateManageHostServiceRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Services == nil {
		return nil, status.Error(codes.Unimplemented, "host service manager backend not configured")
	}
	resp, err := s.deps.Services.ManageHostService(ctx, req)
	return resp, mapError(err)
}

// =============================================================================
// CPANEL/WHM HOSTING USER, CAGE, QUOTA, VALKEY ACL & LOOPBACK FIREWALL (48-58)
// =============================================================================

func (s *AgentServer) ProvisionHostingUser(ctx context.Context, req *agentv1.ProvisionHostingUserRequest) (*agentv1.ProvisionHostingUserResponse, error) {
	if err := ValidateProvisionHostingUserRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.ProvisionHostingUser(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) UpdateHostingUserLimits(ctx context.Context, req *agentv1.UpdateHostingUserLimitsRequest) (*agentv1.UpdateHostingUserLimitsResponse, error) {
	if err := ValidateUpdateHostingUserLimitsRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.UpdateHostingUserLimits(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) SetHostingUserSuspended(ctx context.Context, req *agentv1.SetHostingUserSuspendedRequest) (*agentv1.SetHostingUserSuspendedResponse, error) {
	if err := ValidateSetHostingUserSuspendedRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.SetHostingUserSuspended(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) TerminateHostingUser(ctx context.Context, req *agentv1.TerminateHostingUserRequest) (*agentv1.TerminateHostingUserResponse, error) {
	if err := ValidateTerminateHostingUserRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.TerminateHostingUser(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ApplyHostingDomainVhost(ctx context.Context, req *agentv1.ApplyHostingDomainVhostRequest) (*agentv1.ApplyHostingDomainVhostResponse, error) {
	if err := ValidateApplyHostingDomainVhostRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.ApplyHostingDomainVhost(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ProvisionUserDatabase(ctx context.Context, req *agentv1.ProvisionUserDatabaseRequest) (*agentv1.ProvisionUserDatabaseResponse, error) {
	if err := ValidateProvisionUserDatabaseRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.ProvisionUserDatabase(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ProvisionValkeyACL(ctx context.Context, req *agentv1.ProvisionValkeyACLRequest) (*agentv1.ProvisionValkeyACLResponse, error) {
	if err := ValidateProvisionValkeyACLRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.ProvisionValkeyACL(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) SyncLoopbackFirewall(ctx context.Context, req *agentv1.SyncLoopbackFirewallRequest) (*agentv1.SyncLoopbackFirewallResponse, error) {
	if err := ValidateSyncLoopbackFirewallRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.SyncLoopbackFirewall(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) MeasureHostingUsage(ctx context.Context, req *agentv1.MeasureHostingUsageRequest) (*agentv1.MeasureHostingUsageResponse, error) {
	if err := ValidateMeasureHostingUsageRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.MeasureHostingUsage(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RunAccountBackup(ctx context.Context, req *agentv1.RunAccountBackupRequest) (*agentv1.RunAccountBackupResponse, error) {
	if err := ValidateRunAccountBackupRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.RunAccountBackup(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RestoreAccountBackup(ctx context.Context, req *agentv1.RestoreAccountBackupRequest) (*agentv1.RestoreAccountBackupResponse, error) {
	if err := ValidateRestoreAccountBackupRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.RestoreAccountBackup(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ManageHostingFTPAccount(ctx context.Context, req *agentv1.ManageHostingFTPAccountRequest) (*agentv1.ManageHostingFTPAccountResponse, error) {
	if err := ValidateManageHostingFTPAccountRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.ManageHostingFTPAccount(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ManageHostingCronJob(ctx context.Context, req *agentv1.ManageHostingCronJobRequest) (*agentv1.ManageHostingCronJobResponse, error) {
	if err := ValidateManageHostingCronJobRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.ManageHostingCronJob(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ManageHostingFiles(ctx context.Context, req *agentv1.ManageHostingFilesRequest) (*agentv1.ManageHostingFilesResponse, error) {
	if err := ValidateManageHostingFilesRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Hosting == nil {
		return nil, status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	resp, err := s.deps.Hosting.ManageHostingFiles(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) StreamAccountBackup(req *agentv1.StreamAccountBackupRequest, stream grpc.ServerStreamingServer[agentv1.StreamAccountBackupChunk]) error {
	if err := ValidateStreamAccountBackupRequest(req); err != nil {
		return err
	}
	if s.deps.Hosting == nil {
		return status.Error(codes.Unimplemented, "hosting ops backend not configured")
	}
	err := s.deps.Hosting.StreamAccountBackup(stream.Context(), req, func(chunk *agentv1.StreamAccountBackupChunk) error {
		if chunk == nil {
			return nil
		}
		return stream.Send(chunk)
	})
	return mapError(err)
}
