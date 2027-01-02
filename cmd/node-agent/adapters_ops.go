package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/files"
	agenthosting "github.com/hosting-panel/hosting-panel/internal/agent/hosting"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- 10. AccessManager & TerminalManager Adapters ---

type persistedSSHAccount struct {
	AppID  string               `json:"app_id"`
	Config access.SSHUserConfig `json:"config"`
}

type persistedFTPAccount struct {
	AppID  string               `json:"app_id"`
	Config access.FTPUserConfig `json:"config"`
}

type accessRegistryState struct {
	SSH map[string]persistedSSHAccount `json:"ssh"`
	FTP map[string]persistedFTPAccount `json:"ftp"`
}

type accessAdapter struct {
	cfg    AgentRuntimeConfig
	sshMgr *access.SSHManager
	ftpMgr *access.ProFTPDManager
	ptyMgr *access.PTYManager
	flock  *linux.FlockManager

	mu     sync.Mutex
	loaded bool
	state  accessRegistryState
}

func newAccessAdapter(cfg AgentRuntimeConfig, sshMgr *access.SSHManager, ftpMgr *access.ProFTPDManager, ptyMgr *access.PTYManager, flock *linux.FlockManager) *accessAdapter {
	return &accessAdapter{
		cfg:    cfg,
		sshMgr: sshMgr,
		ftpMgr: ftpMgr,
		ptyMgr: ptyMgr,
		flock:  flock,
		state: accessRegistryState{
			SSH: make(map[string]persistedSSHAccount),
			FTP: make(map[string]persistedFTPAccount),
		},
	}
}

func (a *accessAdapter) stateFilePath() string {
	return filepath.Join(a.cfg.AccessStateDir, "accounts.json")
}

func (a *accessAdapter) loadStateLocked() {
	if a.loaded {
		return
	}
	a.loaded = true
	raw, err := os.ReadFile(a.stateFilePath())
	if err != nil {
		return
	}
	var st accessRegistryState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	if st.SSH == nil {
		st.SSH = make(map[string]persistedSSHAccount)
	}
	if st.FTP == nil {
		st.FTP = make(map[string]persistedFTPAccount)
	}
	a.state = st
}

func (a *accessAdapter) saveStateLocked() error {
	if err := os.MkdirAll(a.cfg.AccessStateDir, 0o750); err != nil {
		return fmt.Errorf("create access state dir: %w", err)
	}
	data, err := json.MarshalIndent(a.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal access state: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(a.cfg.AccessStateDir, ".accounts-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp access state: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, a.stateFilePath()); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (a *accessAdapter) sshUsersSliceLocked() []access.SSHUserConfig {
	out := make([]access.SSHUserConfig, 0, len(a.state.SSH))
	for _, rec := range a.state.SSH {
		out = append(out, rec.Config)
	}
	return out
}

func (a *accessAdapter) ftpUsersSliceLocked() []access.FTPUserConfig {
	out := make([]access.FTPUserConfig, 0, len(a.state.FTP))
	for _, rec := range a.state.FTP {
		out = append(out, rec.Config)
	}
	return out
}

func resolveFTPOwnership(req *agentv1.SyncAccessAccountRequest, appRoot string) (int, int) {
	uid := int(req.GetUid())
	gid := int(req.GetGid())
	if uid > 0 && gid > 0 {
		return uid, gid
	}
	if shortID := req.GetShortId(); shortID != "" {
		if u, err := user.Lookup("app_" + shortID); err == nil {
			if parsedUID, err1 := strconv.Atoi(u.Uid); err1 == nil && uid <= 0 {
				uid = parsedUID
			}
			if parsedGID, err2 := strconv.Atoi(u.Gid); err2 == nil && gid <= 0 {
				gid = parsedGID
			}
		}
	}
	if uid <= 0 || gid <= 0 {
		if fi, err := os.Stat(appRoot); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				if uid <= 0 && st.Uid > 0 {
					uid = int(st.Uid)
				}
				if gid <= 0 && st.Gid > 0 {
					gid = int(st.Gid)
				}
			}
		}
	}
	if uid <= 0 && os.Getuid() > 0 {
		uid = os.Getuid()
	}
	if gid <= 0 && os.Getgid() > 0 {
		gid = os.Getgid()
	}
	return uid, gid
}

func (a *accessAdapter) SyncAccessAccount(ctx context.Context, req *agentv1.SyncAccessAccountRequest) (*agentv1.SyncAccessAccountResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "access")
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadStateLocked()

	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	resolvedHome, err := access.ResolveWithinRoot(appRoot, req.GetHomeSubpath())
	if err != nil {
		return nil, err
	}

	username := req.GetUsername()
	proto := req.GetProtocol()
	wantsSSH := req.GetEnabled() && (proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS)
	wantsFTP := req.GetEnabled() && (proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS)

	_, prevHadSSH := a.state.SSH[username]
	_, prevHadFTP := a.state.FTP[username]
	prevSSHRec := a.state.SSH[username]
	prevFTPRec := a.state.FTP[username]

	// Fail closed if username is already owned by a different application.
	if prevHadSSH && prevSSHRec.AppID != "" && prevSSHRec.AppID != req.GetAppId() {
		return nil, status.Errorf(codes.AlreadyExists, "access username %q is already owned by another application", username)
	}
	if prevHadFTP && prevFTPRec.AppID != "" && prevFTPRec.AppID != req.GetAppId() {
		return nil, status.Errorf(codes.AlreadyExists, "access username %q is already owned by another application", username)
	}

	if wantsSSH {
		mode := access.AccessModeSFTP
		chrootDir := appRoot
		startSubdir := req.GetHomeSubpath()
		if startSubdir == "" {
			startSubdir = "/"
		}
		if proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH {
			mode = access.AccessModeSSH
			chrootDir = ""
			startSubdir = ""
		}
		a.state.SSH[username] = persistedSSHAccount{
			AppID: req.GetAppId(),
			Config: access.SSHUserConfig{
				Username:          username,
				Mode:              mode,
				ChrootDir:         chrootDir,
				StartSubdir:       startSubdir,
				KeyOnly:           !req.GetPasswordAuthEnabled(),
				AllowPasswordAuth: req.GetPasswordAuthEnabled(),
				AllowedCIDRs:      append([]string(nil), req.GetIpAllowlist()...),
			},
		}
	} else {
		delete(a.state.SSH, username)
	}

	if wantsFTP {
		uid, gid := resolveFTPOwnership(req, appRoot)
		appUser := ""
		if req.GetShortId() != "" {
			appUser = "app_" + req.GetShortId()
		}
		a.state.FTP[username] = persistedFTPAccount{
			AppID: req.GetAppId(),
			Config: access.FTPUserConfig{
				Username:     username,
				PasswordHash: req.GetPasswordHash(),
				AppUser:      appUser,
				UID:          uid,
				GID:          gid,
				AppRoot:      appRoot,
				Subdir:       req.GetHomeSubpath(),
				ReadOnly:     req.GetReadOnly(),
				AllowedCIDRs: append([]string(nil), req.GetIpAllowlist()...),
			},
		}
	} else {
		delete(a.state.FTP, username)
	}

	restoreState := func() {
		if prevHadSSH {
			a.state.SSH[username] = prevSSHRec
		} else {
			delete(a.state.SSH, username)
		}
		if prevHadFTP {
			a.state.FTP[username] = prevFTPRec
		} else {
			delete(a.state.FTP, username)
		}
	}

	sshChanged := wantsSSH || prevHadSSH
	ftpChanged := wantsFTP || prevHadFTP

	var sshReloaded, ftpReloaded bool
	if sshChanged {
		if wantsSSH && !a.cfg.DryRunOS && os.Geteuid() == 0 && a.sshMgr.Runner != nil {
			shell := "/usr/sbin/nologin"
			if proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH {
				shell = "/bin/bash"
			}
			sysSpec := access.SystemUserSpec{
				Username: username,
				UID:      int(req.GetUid()),
				GID:      int(req.GetGid()),
				HomeDir:  resolvedHome,
				Shell:    shell,
			}
			if _, lookupErr := user.Lookup(username); lookupErr != nil {
				if err := a.sshMgr.EnsureSystemUser(ctx, sysSpec); err != nil {
					restoreState()
					return nil, err
				}
			} else {
				if err := a.sshMgr.UpdateSystemUser(ctx, sysSpec); err != nil {
					restoreState()
					return nil, err
				}
			}
		}
		if err := a.sshMgr.Apply(ctx, a.sshUsersSliceLocked()); err != nil {
			restoreState()
			return nil, err
		}
		sshReloaded = a.sshMgr.Runner != nil
	}

	if ftpChanged {
		if err := a.ftpMgr.Apply(ctx, a.ftpUsersSliceLocked()); err != nil {
			restoreState()
			return nil, err
		}
		ftpReloaded = a.ftpMgr.Runner != nil
	}

	if err := a.saveStateLocked(); err != nil {
		return nil, err
	}

	h := sha256.New()
	if sshChanged {
		if b, rerr := os.ReadFile(a.sshMgr.ConfigPath); rerr == nil {
			h.Write(b)
		}
	}
	if ftpChanged {
		if b, rerr := os.ReadFile(a.ftpMgr.ConfigPath); rerr == nil {
			h.Write(b)
		}
		if b, rerr := os.ReadFile(a.ftpMgr.AuthUserFilePath); rerr == nil {
			h.Write(b)
		}
	}

	return &agentv1.SyncAccessAccountResponse{
		Username:        username,
		ResolvedHomeDir: resolvedHome,
		SshReloaded:     sshReloaded,
		FtpReloaded:     ftpReloaded,
		ConfigSha256:    hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func (a *accessAdapter) DeleteAccessAccount(ctx context.Context, req *agentv1.DeleteAccessAccountRequest) (*agentv1.DeleteAccessAccountResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "access")
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadStateLocked()

	username := req.GetUsername()
	proto := req.GetProtocol()
	delSSH := proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS
	delFTP := proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS

	// Verify ownership fail-closed before deleting either SSH or FTP entries.
	if delSSH {
		if rec, ok := a.state.SSH[username]; ok && rec.AppID != "" && rec.AppID != req.GetAppId() {
			return nil, status.Errorf(codes.PermissionDenied, "access account %q belongs to another application", username)
		}
	}
	if delFTP {
		if rec, ok := a.state.FTP[username]; ok && rec.AppID != "" && rec.AppID != req.GetAppId() {
			return nil, status.Errorf(codes.PermissionDenied, "access account %q belongs to another application", username)
		}
	}

	var removedSSH, removedFTP bool
	if delSSH {
		if _, ok := a.state.SSH[username]; ok {
			delete(a.state.SSH, username)
			removedSSH = true
		}
	}
	if delFTP {
		if _, ok := a.state.FTP[username]; ok {
			delete(a.state.FTP, username)
			removedFTP = true
		}
	}

	var sshReloaded, ftpReloaded bool
	if removedSSH {
		if err := a.sshMgr.Apply(ctx, a.sshUsersSliceLocked()); err != nil {
			return nil, err
		}
		sshReloaded = a.sshMgr.Runner != nil
	}
	if removedFTP {
		if err := a.ftpMgr.Apply(ctx, a.ftpUsersSliceLocked()); err != nil {
			return nil, err
		}
		ftpReloaded = a.ftpMgr.Runner != nil
	}
	if removedSSH || removedFTP {
		if err := a.saveStateLocked(); err != nil {
			return nil, err
		}
	}

	return &agentv1.DeleteAccessAccountResponse{
		Deleted:     removedSSH || removedFTP,
		SshReloaded: sshReloaded,
		FtpReloaded: ftpReloaded,
	}, nil
}

func (a *accessAdapter) SyncSSHKeys(ctx context.Context, req *agentv1.SyncSSHKeysRequest) (*agentv1.SyncSSHKeysResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	homeDir := req.GetHomeDir()
	if homeDir == "" {
		homeDir = appRoot
	}
	if err := ensureContained(appRoot, homeDir); err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "home_dir escapes app root: %v", err)
	}

	rawKeys := make([]string, 0, len(req.GetKeys()))
	for _, k := range req.GetKeys() {
		rawKeys = append(rawKeys, k.GetPublicKey())
	}

	parsed, err := a.sshMgr.SyncAuthorizedKeys(homeDir, int(req.GetUid()), int(req.GetGid()), rawKeys)
	if err != nil {
		return nil, err
	}

	authKeysPath := filepath.Join(filepath.Clean(homeDir), ".ssh", "authorized_keys")
	sum, err := fileSHA256(authKeysPath)
	if err != nil {
		return nil, fmt.Errorf("hash authorized_keys: %w", err)
	}

	return &agentv1.SyncSSHKeysResponse{
		AuthorizedKeysPath: authKeysPath,
		KeyCount:           int32(len(parsed)),
		Sha256:             sum,
	}, nil
}

func (a *accessAdapter) ListActiveAccessSessions(ctx context.Context, req *agentv1.ListActiveAccessSessionsRequest) (*agentv1.ListActiveAccessSessionsResponse, error) {
	filterAppID := req.GetAppId()
	filterUser := req.GetUsername()

	a.mu.Lock()
	a.loadStateLocked()
	appUsers := make(map[string]struct{})
	if filterAppID != "" {
		for u, rec := range a.state.SSH {
			if rec.AppID == filterAppID {
				appUsers[u] = struct{}{}
			}
		}
		for u, rec := range a.state.FTP {
			if rec.AppID == filterAppID {
				appUsers[u] = struct{}{}
			}
		}
	}
	a.mu.Unlock()

	appRoot := ""
	if filterAppID != "" {
		appRoot = filepath.Join(a.cfg.AppsRoot, filterAppID)
	}

	sessions := make([]*agentv1.ActiveAccessSession, 0)

	// 1. Live interactive PTY web terminal sessions.
	for _, p := range a.ptyMgr.List() {
		if filterUser != "" && p.Username != filterUser {
			continue
		}
		if filterAppID != "" && ensureContained(appRoot, p.WorkDir) != nil {
			continue
		}
		sessions = append(sessions, &agentv1.ActiveAccessSession{
			SessionId:            p.ID,
			Username:             p.Username,
			Protocol:             agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH,
			RemoteIp:             "127.0.0.1",
			Pid:                  int32(p.PID),
			ConnectedSinceUnixMs: p.StartedAt.UnixMilli(),
			CurrentActivity:      p.WorkDir,
		})
	}

	// 2. Host FTP/FTPS and SSH/SFTP sessions when runner is configured.
	if a.ftpMgr.Runner != nil {
		appendHostSessions := func(list []access.ActiveSession, defaultProto agentv1.AccessProtocol) {
			for _, s := range list {
				if filterUser != "" && s.Username != filterUser {
					continue
				}
				if filterAppID != "" {
					if _, ok := appUsers[s.Username]; !ok {
						continue
					}
				}
				proto := defaultProto
				switch strings.ToLower(s.Protocol) {
				case "ftps", "ftp":
					proto = agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS
				case "sftp":
					proto = agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP
				case "ssh":
					proto = agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH
				}
				sessions = append(sessions, &agentv1.ActiveAccessSession{
					SessionId:       fmt.Sprintf("%s-%d", strings.ToLower(s.Protocol), s.PID),
					Username:        s.Username,
					Protocol:        proto,
					RemoteIp:        s.RemoteIP,
					Pid:             int32(s.PID),
					CurrentActivity: s.State,
				})
			}
		}

		if ftpList, err := a.ftpMgr.ListActiveSessions(ctx); err == nil {
			appendHostSessions(ftpList, agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS)
		}
		if sshList, err := a.ftpMgr.ListActiveSSHSessions(ctx); err == nil {
			appendHostSessions(sshList, agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH)
		}
	}

	return &agentv1.ListActiveAccessSessionsResponse{
		Sessions: sessions,
	}, nil
}

func (a *accessAdapter) ptySessionMatchesScope(info access.PTYSessionInfo, appID, username string) bool {
	if appID != "" {
		appRoot := filepath.Join(a.cfg.AppsRoot, appID)
		if ensureContained(appRoot, info.WorkDir) != nil {
			return false
		}
	}
	if username != "" && info.Username != username {
		return false
	}
	return true
}

func sessionProtocolMatches(requested, actual agentv1.AccessProtocol) bool {
	if requested == agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED {
		return true
	}
	if requested == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS {
		return actual == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP ||
			actual == agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS ||
			actual == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS
	}
	return requested == actual
}

func (a *accessAdapter) KickAccessSession(ctx context.Context, req *agentv1.KickAccessSessionRequest) (*agentv1.KickAccessSessionResponse, error) {
	reqAppID := req.GetAppId()
	reqUser := req.GetUsername()
	reqSID := req.GetSessionId()
	reqPID := int(req.GetPid())

	// 1. Check live PTY sessions with strict per-app / username ownership enforcement.
	for _, info := range a.ptyMgr.List() {
		sidMatch := reqSID != "" && info.ID == reqSID
		pidMatch := reqPID > 1 && info.PID == reqPID
		if !sidMatch && !pidMatch {
			continue
		}
		if !a.ptySessionMatchesScope(info, reqAppID, reqUser) {
			return nil, status.Errorf(codes.PermissionDenied, "terminal session %q does not belong to requested scope", info.ID)
		}
		if reqSID != "" && reqPID > 1 && (info.ID != reqSID || info.PID != reqPID) {
			continue
		}
		if err := a.ptyMgr.CloseSession(info.ID); err != nil {
			return nil, err
		}
		return &agentv1.KickAccessSessionResponse{
			Terminated: true,
			Message:    fmt.Sprintf("terminal session %s (pid %d) closed", info.ID, info.PID),
		}, nil
	}

	// 2. Host SSH/FTPS sessions: ONLY terminate a PID verified to be an active SSH/FTPS
	// session belonging to reqAppID (and optional reqUser / reqProtocol). Never kill arbitrary PIDs.
	if a.ftpMgr.Runner != nil && (reqPID > 1 || reqSID != "") {
		activeResp, err := a.ListActiveAccessSessions(ctx, &agentv1.ListActiveAccessSessionsRequest{
			AppId:    reqAppID,
			Username: reqUser,
		})
		if err != nil {
			return nil, err
		}
		for _, s := range activeResp.GetSessions() {
			if reqSID != "" && s.GetSessionId() != reqSID {
				continue
			}
			if reqPID > 1 && int(s.GetPid()) != reqPID {
				continue
			}
			if !sessionProtocolMatches(req.GetProtocol(), s.GetProtocol()) {
				continue
			}
			targetPID := int(s.GetPid())
			if targetPID <= 1 {
				continue
			}
			if err := a.ftpMgr.KickSession(ctx, targetPID); err != nil {
				return nil, err
			}
			return &agentv1.KickAccessSessionResponse{
				Terminated: true,
				Message:    fmt.Sprintf("terminated session %s (pid %d)", s.GetSessionId(), targetPID),
			}, nil
		}
	}

	return nil, fmt.Errorf("%w: no active session matching request", access.ErrSessionNotFound)
}

type terminalAdapter struct {
	cfg    AgentRuntimeConfig
	ptyMgr *access.PTYManager
}

func (a *terminalAdapter) CloseAll() error {
	return a.ptyMgr.CloseAll()
}

func resolveAppOwnerUIDGID(appRoot, username string, euid int) (uint32, uint32, error) {
	var uid, gid uint32
	if u := strings.TrimSpace(username); u != "" {
		if acct, err := user.Lookup(u); err == nil {
			if parsedUID, err1 := strconv.ParseUint(acct.Uid, 10, 32); err1 == nil {
				if parsedGID, err2 := strconv.ParseUint(acct.Gid, 10, 32); err2 == nil {
					if parsedUID > 0 && parsedGID > 0 {
						uid = uint32(parsedUID)
						gid = uint32(parsedGID)
					}
				}
			}
		}
	}
	if uid == 0 || gid == 0 {
		if fi, err := os.Stat(appRoot); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				uid = st.Uid
				gid = st.Gid
			}
		}
	}
	if euid == 0 && (uid == 0 || gid == 0) {
		return 0, 0, status.Errorf(codes.PermissionDenied, "refusing to resolve root ownership (uid=%d gid=%d) for %s", uid, gid, appRoot)
	}
	return uid, gid, nil
}

func (a *terminalAdapter) OpenTerminal(ctx context.Context, init *agentv1.TerminalInit) (server.TerminalSession, error) {
	appRoot := filepath.Join(a.cfg.AppsRoot, init.GetAppId())
	realAppRoot, err := filepath.EvalSymlinks(appRoot)
	if err != nil {
		return nil, err
	}

	workDir := appRoot
	if wd := init.GetWorkingDir(); wd != "" {
		if filepath.IsAbs(wd) {
			if err := ensureContained(appRoot, wd); err != nil {
				return nil, fmt.Errorf("%w: working_dir escapes app root", files.ErrPathEscape)
			}
			workDir = filepath.Clean(wd)
		} else {
			resolved, rerr := access.ResolveWithinRoot(appRoot, wd)
			if rerr != nil {
				return nil, rerr
			}
			workDir = resolved
		}
	}

	realWorkDir, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		return nil, err
	}
	if err := ensureContained(realAppRoot, realWorkDir); err != nil {
		return nil, fmt.Errorf("%w: resolved working_dir escapes app root", files.ErrPathEscape)
	}

	uid := uint32(init.GetUid())
	gid := uint32(init.GetGid())
	euid := os.Geteuid()
	if uid == 0 || gid == 0 {
		resolvedUID, resolvedGID, rerr := resolveAppOwnerUIDGID(realAppRoot, init.GetUsername(), euid)
		if rerr != nil {
			return nil, rerr
		}
		uid = resolvedUID
		gid = resolvedGID
	}
	if euid == 0 && (uid == 0 || gid == 0) {
		return nil, status.Error(codes.PermissionDenied, "refusing to open root terminal for application")
	}

	return a.ptyMgr.Spawn(ctx, access.PTYSpawnRequest{
		WorkDir:     realWorkDir,
		HomeDir:     realAppRoot,
		Username:    init.GetUsername(),
		UID:         uid,
		GID:         gid,
		Cols:        uint16(init.GetCols()),
		Rows:        uint16(init.GetRows()),
		IdleTimeout: time.Duration(init.GetIdleTimeoutSeconds()) * time.Second,
		ExtraEnv:    init.GetEnv(),
	})
}

// --- 11. Ops Adapters (Cron, Database, Backup, Security, Host Services) ---

type dryRunOpsRunner struct{}

func (dryRunOpsRunner) Run(ctx context.Context, spec ops.CommandSpec) (ops.CommandResult, error) {
	if err := ops.ValidateCommandSpec(spec); err != nil {
		return ops.CommandResult{}, err
	}
	if spec.Stdin != nil {
		_, _ = io.Copy(io.Discard, spec.Stdin)
	}
	base := filepath.Base(spec.Binary)
	switch base {
	case "pg_dump", "mysqldump":
		if spec.Stdout != nil {
			_, _ = io.WriteString(spec.Stdout, "-- dry-run logical dump\n")
		}
		return ops.CommandResult{ExitCode: 0}, nil
	case "systemctl":
		if len(spec.Args) > 0 && spec.Args[0] == "show" {
			var b strings.Builder
			for i, svc := range ops.AllowedHostServices {
				if i > 0 {
					b.WriteByte('\n')
				}
				fmt.Fprintf(&b, "Id=%s.service\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\nCanReload=yes\nMemoryCurrent=0\nMainPID=1000\nNRestarts=0\nResult=success\nDescription=%s service\n", svc, svc)
			}
			return ops.CommandResult{Stdout: b.String(), ExitCode: 0}, nil
		}
		return ops.CommandResult{Stdout: "dry-run ok\n", ExitCode: 0}, nil
	case "fail2ban-client":
		if len(spec.Args) == 1 && spec.Args[0] == "status" {
			return ops.CommandResult{Stdout: "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n", ExitCode: 0}, nil
		}
		if len(spec.Args) >= 2 && spec.Args[0] == "status" {
			return ops.CommandResult{Stdout: "Status for the jail: " + spec.Args[1] + "\n|- Filter\n|  |- Currently failed:\t0\n|  |- Total failed:\t0\n`- Actions\n   |- Currently banned:\t0\n   |- Total banned:\t0\n   `- Banned IP list:\t\n", ExitCode: 0}, nil
		}
		return ops.CommandResult{Stdout: "dry-run ok\n", ExitCode: 0}, nil
	default:
		return ops.CommandResult{Stdout: "dry-run ok\n", ExitCode: 0}, nil
	}
}

type cronAdapter struct {
	cfg     AgentRuntimeConfig
	cronMgr *ops.CronManager
	flock   *linux.FlockManager
}

func (a *cronAdapter) ApplyCronUnit(ctx context.Context, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	workingDir := strings.TrimSpace(req.GetWorkingDir())
	if workingDir == "" {
		workingDir = filepath.Join(appRoot, "current")
	}
	if err := ensureContained(appRoot, workingDir); err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "working_dir escapes app root: %v", err)
	}
	if envFile := req.GetEnvironmentFile(); envFile != "" {
		expectedSecrets := filepath.Join(a.cfg.SecretsDir, req.GetAppId()+".env")
		if !sameCleanPath(envFile, expectedSecrets) && ensureContained(appRoot, envFile) != nil {
			return nil, status.Errorf(codes.PermissionDenied, "environment_file %q outside app scope", envFile)
		}
	}

	shortID := req.GetShortId()
	if shortID == "" && strings.HasPrefix(req.GetUsername(), "app_") {
		shortID = strings.TrimPrefix(req.GetUsername(), "app_")
	}
	memMax := ""
	if req.GetMemoryMaxMb() > 0 {
		memMax = fmt.Sprintf("%dM", req.GetMemoryMaxMb())
	}

	spec := ops.CronJobSpec{
		AppID:            req.GetAppId(),
		ShortID:          shortID,
		JobID:            req.GetJobId(),
		Description:      req.GetName(),
		Schedule:         req.GetSchedule(),
		WorkingDirectory: workingDir,
		EnvironmentFile:  req.GetEnvironmentFile(),
		ExecStart:        req.GetCommandArgv(),
		MemoryMax:        memMax,
		TimeoutStartSec:  int(req.GetTimeoutSeconds()),
	}

	baseName, err := ops.CronUnitBaseName(spec.AppID, spec.JobID)
	if err != nil {
		return nil, err
	}
	onCalendar, err := ops.CronToOnCalendar(spec.Schedule)
	if err != nil {
		return nil, err
	}

	if req.GetEnabled() {
		if err := a.cronMgr.ApplyCronUnit(ctx, spec); err != nil {
			return nil, err
		}
	} else {
		svcContent, tmrContent, err := a.cronMgr.RenderCronUnits(spec)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(a.cronMgr.UnitDir, 0o755); err != nil {
			return nil, fmt.Errorf("create cron unit dir: %w", err)
		}
		svcPath := filepath.Join(a.cronMgr.UnitDir, baseName+".service")
		tmrPath := filepath.Join(a.cronMgr.UnitDir, baseName+".timer")
		if err := writeAtomically(svcPath, []byte(svcContent), 0o644); err != nil {
			return nil, fmt.Errorf("write cron service unit: %w", err)
		}
		if err := writeAtomically(tmrPath, []byte(tmrContent), 0o644); err != nil {
			return nil, fmt.Errorf("write cron timer unit: %w", err)
		}
		bin := a.cronMgr.SystemctlBinary
		if bin == "" {
			bin = "systemctl"
		}
		if _, err := a.cronMgr.Runner.Run(ctx, ops.CommandSpec{
			Binary: bin,
			Args:   []string{"daemon-reload"},
		}); err != nil {
			return nil, fmt.Errorf("systemctl daemon-reload: %w", err)
		}
		_, _ = a.cronMgr.Runner.Run(ctx, ops.CommandSpec{
			Binary: bin,
			Args:   []string{"disable", "--now", "--", baseName + ".timer"},
		})
	}

	svcBytes, err := os.ReadFile(filepath.Join(a.cronMgr.UnitDir, baseName+".service"))
	if err != nil {
		return nil, fmt.Errorf("read cron service unit: %w", err)
	}
	tmrBytes, err := os.ReadFile(filepath.Join(a.cronMgr.UnitDir, baseName+".timer"))
	if err != nil {
		return nil, fmt.Errorf("read cron timer unit: %w", err)
	}
	h := sha256.New()
	h.Write(svcBytes)
	h.Write([]byte("\n"))
	h.Write(tmrBytes)

	return &agentv1.ApplyCronUnitResponse{
		ServiceUnitName: baseName + ".service",
		TimerUnitName:   baseName + ".timer",
		OnCalendar:      onCalendar,
		UnitSha256:      hex.EncodeToString(h.Sum(nil)),
		Enabled:         req.GetEnabled(),
	}, nil
}

func (a *cronAdapter) RemoveCronUnit(ctx context.Context, req *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	if err := a.cronMgr.RemoveCronUnit(ctx, req.GetAppId(), req.GetJobId()); err != nil {
		return nil, err
	}
	return &agentv1.RemoveCronUnitResponse{Removed: true}, nil
}

func (a *cronAdapter) RunCronNow(ctx context.Context, req *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if req.GetTimeoutSeconds() > 0 {
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(req.GetTimeoutSeconds())*time.Second)
		defer cancel()
	}

	startedMs := time.Now().UnixMilli()
	res, err := a.cronMgr.RunCronNow(runCtx, req.GetAppId(), req.GetJobId())
	finishedMs := time.Now().UnixMilli()
	if err != nil {
		var cmdErr *ops.CommandError
		if errors.As(err, &cmdErr) {
			out := res.Output
			if out == "" {
				out = cmdErr.Stderr
			}
			return &agentv1.RunCronNowResponse{
				ExitCode:         int32(cmdErr.ExitCode),
				Output:           out,
				StartedAtUnixMs:  startedMs,
				FinishedAtUnixMs: finishedMs,
			}, nil
		}
		return nil, err
	}
	return &agentv1.RunCronNowResponse{
		ExitCode:         0,
		Output:           res.Output,
		StartedAtUnixMs:  startedMs,
		FinishedAtUnixMs: finishedMs,
	}, nil
}

func writeAtomically(dstPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, ".agent-atomic-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// --- Security Adapter ---

type securityAdapter struct {
	cfg    AgentRuntimeConfig
	secMgr *ops.SecurityManager
}

func (a *securityAdapter) ApplyFirewallRule(ctx context.Context, req *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	rule := ops.FirewallRule{
		Action:    req.GetAction(),
		Direction: req.GetDirection(),
		Protocol:  req.GetProtocol(),
		Port:      req.GetPortRange(),
		Source:    req.GetSourceCidr(),
		Comment:   req.GetComment(),
	}
	if err := a.secMgr.Firewall.ApplyRule(ctx, rule); err != nil {
		return nil, err
	}
	return &agentv1.ApplyFirewallRuleResponse{
		Applied: true,
		Output:  "firewall rule applied",
	}, nil
}

func (a *securityAdapter) DeleteFirewallRule(ctx context.Context, req *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	rule := ops.FirewallRule{
		Action:    req.GetAction(),
		Direction: req.GetDirection(),
		Protocol:  req.GetProtocol(),
		Port:      req.GetPortRange(),
		Source:    req.GetSourceCidr(),
	}
	if err := a.secMgr.Firewall.DeleteRule(ctx, rule); err != nil {
		return nil, err
	}
	return &agentv1.DeleteFirewallRuleResponse{
		Deleted: true,
		Output:  "firewall rule deleted",
	}, nil
}

func (a *securityAdapter) ListFail2BanJails(ctx context.Context, _ *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	names, err := a.secMgr.Fail2Ban.ListJails(ctx)
	if err != nil {
		if errors.Is(err, osexec.ErrNotFound) {
			return &agentv1.ListFail2BanJailsResponse{Available: false}, nil
		}
		return nil, err
	}
	jails := make([]*agentv1.Fail2BanJailInfo, 0, len(names))
	for _, name := range names {
		st, err := a.secMgr.Fail2Ban.JailStatus(ctx, name)
		if err != nil {
			return nil, err
		}
		jails = append(jails, &agentv1.Fail2BanJailInfo{
			Name:            st.Jail,
			CurrentlyFailed: int32(st.CurrentlyFailed),
			TotalFailed:     int32(st.TotalFailed),
			CurrentlyBanned: int32(st.CurrentlyBanned),
			TotalBanned:     int32(st.TotalBanned),
			BannedIps:       st.BannedIPs,
		})
	}
	return &agentv1.ListFail2BanJailsResponse{
		Available: true,
		Jails:     jails,
	}, nil
}

func (a *securityAdapter) UnbanIP(ctx context.Context, req *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error) {
	if err := a.secMgr.Fail2Ban.UnbanIP(ctx, req.GetJail(), req.GetIpAddress()); err != nil {
		return nil, err
	}
	return &agentv1.UnbanIPResponse{
		Unbanned: true,
		Message:  fmt.Sprintf("unbanned %s from %s", req.GetIpAddress(), req.GetJail()),
	}, nil
}

// --- Host Services Adapter ---

type hostServiceAdapter struct {
	cfg    AgentRuntimeConfig
	svcMgr *ops.ServiceManager
	flock  *linux.FlockManager
}

func serviceStatusToProto(s ops.ServiceStatus) *agentv1.HostServiceInfo {
	return &agentv1.HostServiceInfo{
		Name:               s.Name,
		UnitName:           s.Name + ".service",
		LoadState:          s.LoadState,
		ActiveState:        s.ActiveState,
		SubState:           s.SubState,
		MainPid:            int32(s.MainPID),
		MemoryCurrentBytes: s.MemoryBytes,
		UptimeSeconds:      int64(s.Uptime.Seconds()),
		Enabled:            s.Enabled,
		Description:        s.Description,
		Installed:          s.Installed,
		UnitFileState:      s.UnitFileState,
		CanReload:          s.CanReload,
		CanStop:            s.CanStop,
		ProtectionTier:     s.ProtectionTier,
		NRestarts:          s.NRestarts,
		Result:             s.Result,
	}
}

func (a *hostServiceAdapter) ListHostServices(ctx context.Context, _ *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	list, err := a.svcMgr.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	services := make([]*agentv1.HostServiceInfo, 0, len(list))
	for _, s := range list {
		services = append(services, serviceStatusToProto(s))
	}
	return &agentv1.ListHostServicesResponse{
		Services: services,
	}, nil
}

func (a *hostServiceAdapter) ManageHostService(ctx context.Context, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	var verb string
	switch req.GetAction() {
	case agentv1.ProcessAction_PROCESS_ACTION_START:
		verb = "start"
	case agentv1.ProcessAction_PROCESS_ACTION_STOP:
		verb = "stop"
	case agentv1.ProcessAction_PROCESS_ACTION_RESTART:
		verb = "restart"
	case agentv1.ProcessAction_PROCESS_ACTION_RELOAD:
		verb = "reload"
	case agentv1.ProcessAction_PROCESS_ACTION_STATUS:
		verb = ""
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported host service action %v", req.GetAction())
	}

	if a.flock != nil && verb != "" {
		unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "host-svc-"+req.GetName())
		if err != nil {
			return nil, mapPrimitiveErr(err)
		}
		defer func() { _ = unlock() }()
	}

	var outcome ops.ManageServiceOutcome
	if verb != "" {
		var err error
		outcome, err = a.svcMgr.ManageServiceWithOutcome(ctx, req.GetName(), verb)
		if err != nil {
			return nil, err
		}
	}

	var svcInfo *agentv1.HostServiceInfo
	if list, err := a.svcMgr.ListServices(ctx); err == nil {
		for _, s := range list {
			if s.Name == req.GetName() {
				svcInfo = serviceStatusToProto(s)
				break
			}
		}
	}
	if svcInfo == nil {
		svcInfo = &agentv1.HostServiceInfo{
			Name:           req.GetName(),
			UnitName:       req.GetName() + ".service",
			ProtectionTier: ops.ServiceProtectionTier(req.GetName()),
			CanStop:        !ops.IsProtectedFromStop(req.GetName()),
		}
	}
	svcInfo.Deferred = outcome.Deferred

	msg := "status queried"
	if verb != "" {
		if outcome.Deferred {
			msg = fmt.Sprintf("service %s %s scheduled", req.GetName(), verb)
		} else {
			msg = fmt.Sprintf("service %s %s completed", req.GetName(), verb)
		}
	}
	return &agentv1.ManageHostServiceResponse{
		Service: svcInfo,
		Message: msg,
	}, nil
}

// --- 12. cPanel/WHM Hosting Isolation Adapter (with --dry-run-os support) ---

func newHostingOpsAdapter(cfg AgentRuntimeConfig, opsRunner ops.CommandRunner, quotaEnforcer *linux.SoftQuotaEnforcer) server.HostingOps {
	runner := opsRunner
	if cfg.HostingRunner != nil {
		runner = cfg.HostingRunner
	} else if cfg.DryRunOS {
		runner = dryRunHostingRunner{}
	}
	mgr := agenthosting.NewManager(runner)
	mgr.HomeRoot = cfg.HostingHomeRoot
	mgr.SocketRoot = cfg.HostingSocketRoot
	mgr.CageRoot = cfg.HostingCageRoot
	mgr.BackupRoot = cfg.HostingBackupRoot
	mgr.SystemdDir = cfg.SystemdUnitsDir
	mgr.NginxConfDir = cfg.NginxManagedDir
	mgr.NginxStagingDir = cfg.NginxStagingDir
	mgr.SuspendedPageDir = cfg.HostingSuspendedPageDir
	mgr.SecretsRoot = cfg.HostingSecretsRoot
	mgr.FirewallRulesPath = cfg.HostingFirewallRulesPath
	mgr.ProFTPDAuthUserFile = cfg.ProFTPDAuthUserFile
	mgr.NginxBinary = cfg.NginxBinary
	mgr.SoftQuota = quotaEnforcer
	if cfg.DryRunOS || os.Geteuid() != 0 {
		mgr.SkipChown = true
	}
	return mgr
}

type dryRunHostingRunner struct{}

func (dryRunHostingRunner) Run(ctx context.Context, spec ops.CommandSpec) (ops.CommandResult, error) {
	if err := ops.ValidateCommandSpec(spec); err != nil {
		return ops.CommandResult{}, err
	}
	if spec.Stdin != nil {
		_, _ = io.Copy(io.Discard, spec.Stdin)
	}
	base := filepath.Base(spec.Binary)
	switch base {
	case "pg_dump", "mysqldump":
		if spec.Stdout != nil {
			_, _ = io.WriteString(spec.Stdout, "-- dry-run hosting logical dump\n")
		}
		return ops.CommandResult{ExitCode: 0}, nil
	case "valkey-cli", "redis-cli":
		return ops.CommandResult{Stdout: "OK\n", ExitCode: 0}, nil
	default:
		return ops.CommandResult{Stdout: "dry-run ok\n", ExitCode: 0}, nil
	}
}
