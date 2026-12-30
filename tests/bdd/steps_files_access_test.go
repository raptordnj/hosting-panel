package bdd_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cucumber/godog"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"golang.org/x/crypto/ssh"
)

const (
	bddWSMagicGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	bddWSOpContinuation    = byte(0x0)
	bddWSOpText            = byte(0x1)
	bddWSOpBinary          = byte(0x2)
	bddWSOpClose           = byte(0x8)
	bddWSOpPing            = byte(0x9)
	bddWSOpPong            = byte(0xA)
	bddWSCloseNormal       = uint16(1000)
	bddWSDefaultWriteWait  = 5 * time.Second
	bddInitialSFTPPassword = "BddSftpSecret!2026"
)

type httpProbeResult struct {
	name          string
	status        int
	hdr           http.Header
	body          []byte
	expectNoStore bool
}

type bddWSClient struct {
	conn      net.Conn
	br        *bufio.Reader
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    bool
}

func (c *bddWSClient) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed {
		return net.ErrClosed
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(bddWSDefaultWriteWait))

	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}

	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f) // FIN=1
	n := len(payload)
	pos := 2
	switch {
	case n <= 125:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		pos = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		pos = 10
	}
	copy(hdr[pos:pos+4], maskKey[:])
	pos += 4

	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ maskKey[i&3]
	}

	if _, err := c.conn.Write(hdr[:pos]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (c *bddWSClient) SendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(bddWSOpText, b)
}

func (c *bddWSClient) ReadMessage() (byte, []byte, error) {
	var (
		msgOp  byte
		msgBuf bytes.Buffer
	)

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7f)

		if masked {
			return 0, nil, errors.New("websocket: server frame must not be masked")
		}
		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}

		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, nil, err
			}
		}

		if opcode >= 0x8 {
			switch opcode {
			case bddWSOpPing:
				_ = c.writeFrame(bddWSOpPong, payload)
				continue
			case bddWSOpPong:
				continue
			case bddWSOpClose:
				_ = c.Close()
				return bddWSOpClose, payload, io.EOF
			default:
				return opcode, payload, fmt.Errorf("websocket: unknown control opcode %x", opcode)
			}
		}

		switch opcode {
		case bddWSOpText, bddWSOpBinary:
			if msgOp != 0 {
				return 0, nil, errors.New("websocket: expected continuation frame")
			}
			msgOp = opcode
			msgBuf.Write(payload)
		case bddWSOpContinuation:
			if msgOp == 0 {
				return 0, nil, errors.New("websocket: unexpected continuation frame")
			}
			msgBuf.Write(payload)
		default:
			return 0, nil, fmt.Errorf("websocket: unknown data opcode %x", opcode)
		}

		if fin {
			return msgOp, msgBuf.Bytes(), nil
		}
	}
}

func (c *bddWSClient) ReadUntil(substr string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	_ = c.conn.SetReadDeadline(deadline)
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()

	var outputBuf strings.Builder
	var rawBuf strings.Builder

	for {
		op, payload, err := c.ReadMessage()
		if err != nil {
			return outputBuf.String(), fmt.Errorf("ReadUntil(%q) ended before match (output=%q raw=%q): %w",
				substr, outputBuf.String(), rawBuf.String(), err)
		}
		if op != bddWSOpText && op != bddWSOpBinary {
			continue
		}
		rawBuf.Write(payload)
		rawBuf.WriteByte('\n')

		var frame struct {
			Type  string `json:"type"`
			Data  string `json:"data"`
			Error string `json:"error"`
		}
		if json.Unmarshal(payload, &frame) == nil && frame.Type == "output" {
			outputBuf.WriteString(frame.Data)
		}

		if strings.Contains(outputBuf.String(), substr) {
			return outputBuf.String(), nil
		}
		if strings.Contains(rawBuf.String(), substr) {
			return rawBuf.String(), nil
		}
	}
}

func (c *bddWSClient) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		payload := make([]byte, 2)
		binary.BigEndian.PutUint16(payload, bddWSCloseNormal)
		_ = c.writeFrame(bddWSOpClose, payload)
		c.writeMu.Lock()
		c.closed = true
		c.writeMu.Unlock()
		closeErr = c.conn.Close()
	})
	return closeErr
}

func (h *bddHarness) dialTerminalWS(sess *apiSession, appID, origin string) (*bddWSClient, int, http.Header, error) {
	u, err := url.Parse(h.panelURL)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("parse panel URL %q: %w", h.panelURL, err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("tcp dial %s: %w", u.Host, err)
	}

	rawKey := make([]byte, 16)
	if _, err := rand.Read(rawKey); err != nil {
		_ = conn.Close()
		return nil, 0, nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(rawKey)
	wsPath := "/api/v1/apps/" + url.PathEscape(appID) + "/terminal/ws"

	var reqBuf strings.Builder
	reqBuf.WriteString("GET " + wsPath + " HTTP/1.1\r\n")
	reqBuf.WriteString("Host: " + u.Host + "\r\n")
	reqBuf.WriteString("Connection: keep-alive, Upgrade\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	reqBuf.WriteString("Sec-WebSocket-Key: " + wsKey + "\r\n")
	if origin != "" {
		reqBuf.WriteString("Origin: " + origin + "\r\n")
	}
	if sess != nil && sess.cookie != nil {
		reqBuf.WriteString("Cookie: " + sess.cookie.Name + "=" + sess.cookie.Value + "\r\n")
	}
	reqBuf.WriteString("\r\n")

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		return nil, 0, nil, fmt.Errorf("write ws upgrade request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, 0, nil, fmt.Errorf("read ws upgrade response: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	hdr := resp.Header.Clone()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, resp.StatusCode, hdr, nil
	}

	sum := sha1.New()
	_, _ = io.WriteString(sum, wsKey+bddWSMagicGUID)
	wantAccept := base64.StdEncoding.EncodeToString(sum.Sum(nil))
	if got := hdr.Get("Sec-WebSocket-Accept"); got != wantAccept {
		_ = conn.Close()
		return nil, resp.StatusCode, hdr, fmt.Errorf("Sec-WebSocket-Accept mismatch: got %q, want %q", got, wantAccept)
	}

	return &bddWSClient{conn: conn, br: br}, resp.StatusCode, hdr, nil
}

type filesAccessSteps struct {
	h *bddHarness

	app       applications.AppSpec
	appDir    string
	ownerSess apiSession
	otherSess apiSession

	// File Manager state
	backupRelPath   string
	traversalProbes []httpProbeResult
	symlinkProbes   []httpProbeResult
	createdSymlinks []string
	lastChmodProbe  httpProbeResult
	lastTrashedID   string
	idorFMProbes    []httpProbeResult

	// Access & Terminal state
	accountsByUser map[string]access.AccessAccount
	lastCreateBody []byte
	lastSSHKey     access.SSHKey
	expectedSSHFP  string
	addedSSHPubKey string
	wsClient       *bddWSClient
	wsUpgradeCode  int
	wsUpgradeHdr   http.Header
	idorAccProbes  []httpProbeResult
}

func newFilesAccessSteps(h *bddHarness) *filesAccessSteps {
	return &filesAccessSteps{
		h:              h,
		accountsByUser: make(map[string]access.AccessAccount),
	}
}

func (s *filesAccessSteps) cleanup() {
	if s.wsClient != nil {
		_ = s.wsClient.SendJSON(map[string]any{"type": "close"})
		_ = s.wsClient.Close()
		s.wsClient = nil
	}
	for _, sym := range s.createdSymlinks {
		_ = os.Remove(sym)
	}
	s.createdSymlinks = nil
	if s.app.ID != "" {
		for _, acct := range s.accountsByUser {
			_, _, _, _ = s.h.doJSON(http.MethodDelete, "/api/v1/apps/"+s.app.ID+"/access/accounts/"+acct.ID, &s.ownerSess, "", nil)
		}
	}
	if s.appDir != "" {
		_ = os.RemoveAll(s.appDir)
		s.appDir = ""
	}
}

func (s *filesAccessSteps) register(ctx *godog.ScenarioContext) {
	// Shared Background step
	ctx.Step(`^an isolated application "([^"]*)" with a jailed root directory and an out-of-scope sibling tenant$`, s.givenIsolatedAppAndSiblingTenant)

	// File Manager steps
	ctx.Step(`^I create directory "([^"]*)" and file "([^"]*)" inside the File Manager$`, s.whenCreateDirAndFile)
	ctx.Step(`^I write initial content "([^"]*)" and then update "([^"]*)" to "([^"]*)" with atomic backup enabled$`, s.whenWriteInitialAndUpdateWithBackup)
	ctx.Step(`^reading "([^"]*)" from the File Manager returns "([^"]*)"$`, s.thenReadFileReturns)
	ctx.Step(`^the atomic backup file preserves the previous content "([^"]*)"$`, s.thenAtomicBackupPreserves)
	ctx.Step(`^I probe path traversal "([^"]*)" and absolute path "([^"]*)" via the File Manager$`, s.whenProbePathTraversal)
	ctx.Step(`^every path traversal probe is rejected with HTTP (\d+) and Cache-Control no-store$`, s.thenTraversalProbesRejected)
	ctx.Step(`^a symlink "([^"]*)" targeting "([^"]*)" exists inside the app root$`, s.whenCreateSymlinkInAppRoot)
	ctx.Step(`^I attempt to read, stat, and download "([^"]*)" via the File Manager$`, s.whenAttemptReadStatDownloadSymlink)
	ctx.Step(`^every kernel-jailed symlink escape attempt is rejected with HTTP (\d+) and leaks zero "([^"]*)" contents$`, s.thenSymlinkEscapeRejected)
	ctx.Step(`^a file "([^"]*)" exists inside the File Manager$`, s.givenFileExists)
	ctx.Step(`^I chmod "([^"]*)" to mode "([^"]*)" via the File Manager$`, s.whenChmodFile)
	ctx.Step(`^the File Manager reports mode "([^"]*)" for "([^"]*)"$`, s.thenFileManagerReportsMode)
	ctx.Step(`^I attempt to chmod "([^"]*)" to setuid mode "([^"]*)" via the File Manager$`, s.whenAttemptSetuidChmod)
	ctx.Step(`^the dangerous chmod request is rejected with HTTP (\d+) and Cache-Control no-store$`, s.thenDangerousChmodRejected)
	ctx.Step(`^a file "([^"]*)" containing "([^"]*)" exists inside the File Manager$`, s.givenFileWithContentExists)
	ctx.Step(`^I compress "([^"]*)" into "([^"]*)" as "([^"]*)" and extract it to "([^"]*)"$`, s.whenCompressAndExtract)
	ctx.Step(`^I soft-delete "([^"]*)" via the File Manager$`, s.whenSoftDeleteFile)
	ctx.Step(`^"([^"]*)" is absent with HTTP (\d+) and appears in the "([^"]*)" directory$`, s.thenFileAbsentAndInTrash)
	ctx.Step(`^the out-of-scope tenant probes the File Manager list and content endpoints for "([^"]*)"$`, s.whenOutOfScopeProbesFileManager)
	ctx.Step(`^every out-of-scope File Manager probe fails closed with HTTP (\d+) and Cache-Control no-store$`, s.thenOutOfScopeFileManagerFailsClosed)

	// Isolated SFTP / SSH Keys / Web Terminal steps
	ctx.Step(`^I create an SFTP account "([^"]*)" with home subpath "([^"]*)" for "([^"]*)"$`, s.whenCreateSFTPAccount)
	ctx.Step(`^the created SFTP account response and listing omit "([^"]*)"$`, s.thenAccountResponsesOmitField)
	ctx.Step(`^exporting the FileZilla XML for "([^"]*)" succeeds with Cache-Control no-store and contains zero "([^"]*)" tags$`, s.thenExportFileZillaXML)
	ctx.Step(`^an SFTP account "([^"]*)" exists for "([^"]*)"$`, s.givenSFTPAccountExists)
	ctx.Step(`^I add a generated Ed25519 SSH public key labeled "([^"]*)" for "([^"]*)"$`, s.whenAddEd25519SSHKey)
	ctx.Step(`^the SSH key response and listing record the exact "([^"]*)" fingerprint with Cache-Control no-store$`, s.thenSSHKeyRecordsFingerprint)
	ctx.Step(`^the node-agent syncs the Ed25519 public key into the app's authorized_keys file$`, s.thenNodeAgentSyncsAuthorizedKeys)
	ctx.Step(`^I open an authenticated Web Terminal WebSocket session for "([^"]*)"$`, s.whenOpenWebTerminalWS)
	ctx.Step(`^the WebSocket upgrade returns HTTP (\d+) with Cache-Control no-store$`, s.thenWSUpgradeReturns)
	ctx.Step(`^executing a shell command in the Web Terminal produces genuine output inside the app root directory$`, s.thenExecuteShellCommandInWebTerminal)
	ctx.Step(`^the out-of-scope tenant requests SFTP accounts, SSH keys, FileZilla XML, and the Web Terminal WebSocket for "([^"]*)"$`, s.whenOutOfScopeRequestsAccessAndTerminal)
	ctx.Step(`^every out-of-scope access and Web Terminal request fails closed with HTTP (\d+)$`, s.thenOutOfScopeAccessFailsClosed)
}

func (s *filesAccessSteps) filesBase() string {
	return "/api/v1/apps/" + s.app.ID + "/files"
}

func (s *filesAccessSteps) accessBase() string {
	return "/api/v1/apps/" + s.app.ID + "/access"
}

func (s *filesAccessSteps) createScopedSession(label string, binding tenancy.CreateRoleBindingRequest) (apiSession, error) {
	email := fmt.Sprintf("%s-%d@iso.bdd.test", label, s.h.nextSeq())
	password := "IsoTenantPass!2026"
	u, err := s.h.identitySvc.CreateUser(context.Background(), identity.CreateUserInput{
		Email:       email,
		DisplayName: label,
		Password:    password,
	})
	if err != nil {
		return apiSession{}, fmt.Errorf("CreateUser(%s): %w", email, err)
	}
	binding.UserID = u.ID
	status, _, body, err := s.h.doJSON(http.MethodPost, "/api/v1/role-bindings", nil, s.h.adminBearer, binding)
	if err != nil {
		return apiSession{}, err
	}
	if status != http.StatusCreated {
		return apiSession{}, fmt.Errorf("POST /api/v1/role-bindings (%s): status=%d body=%s", label, status, string(body))
	}
	return s.h.login(email, password)
}

func (s *filesAccessSteps) givenIsolatedAppAndSiblingTenant(appName string) error {
	seq := s.h.nextSeq()
	zoneSlug := fmt.Sprintf("iso-%s-%d", appName, seq)
	domainRoot := fmt.Sprintf("%s.bdd.test", zoneSlug)

	zone, err := s.h.createZone(zoneSlug, "Isolated Zone "+appName, []string{domainRoot, "*." + domainRoot})
	if err != nil {
		return err
	}
	subOwner, err := s.h.createSubzone(zone.ID, "sub-a", "Owner Subzone", []string{"*.a." + domainRoot})
	if err != nil {
		return err
	}
	subSibling, err := s.h.createSubzone(zone.ID, "sub-b", "Sibling Subzone", []string{"*.b." + domainRoot})
	if err != nil {
		return err
	}

	port, err := s.h.allocateManagedPort()
	if err != nil {
		return err
	}
	app, err := s.h.createApp(applications.CreateAppRequest{
		Name:          appName,
		Slug:          appName,
		ZoneID:        zone.ID,
		SubzoneID:     strPtr(subOwner.ID),
		BuildNodeID:   s.h.primaryNodeID,
		TargetNodeID:  s.h.primaryNodeID,
		ProviderID:    "static",
		Port:          int(port),
		PrimaryDomain: fmt.Sprintf("%s.a.%s", appName, domainRoot),
		Resources: applications.ResourceLimits{
			CPUMillicores: 500,
			MemoryMB:      512,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if err != nil {
		return err
	}
	s.app = app

	// Materialize the application jail root directory on disk.
	appDir := filepath.Join(s.h.primaryNode.appsRoot, app.ID)
	if err := os.MkdirAll(appDir, 0o750); err != nil {
		return fmt.Errorf("mkdir app root %s: %w", appDir, err)
	}
	s.appDir = appDir

	ownerSess, err := s.createScopedSession("owner-"+appName, tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(subOwner.ID),
		Role:      tenancy.RoleOwner,
	})
	if err != nil {
		return err
	}
	s.ownerSess = ownerSess

	otherSess, err := s.createScopedSession("sibling-"+appName, tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(subSibling.ID),
		Role:      tenancy.RoleOwner,
	})
	if err != nil {
		return err
	}
	s.otherSess = otherSess
	return nil
}

// --- File Manager Steps ---

func (s *filesAccessSteps) ensureParentDirsViaAPI(relPath string) error {
	dir := filepath.Dir(relPath)
	if dir == "." || dir == "" || dir == "/" {
		return nil
	}
	parts := strings.Split(filepath.ToSlash(dir), "/")
	cur := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		st, hdr, body, err := s.h.doJSON(http.MethodPost, s.filesBase()+"/create", &s.ownerSess, "", map[string]any{
			"path":   cur,
			"is_dir": true,
			"mode":   "0750",
		})
		if err != nil {
			return err
		}
		if err := s.h.assertNoStore(hdr, "POST files/create dir "+cur); err != nil {
			return err
		}
		if st != http.StatusCreated && st != http.StatusConflict {
			return fmt.Errorf("POST files/create dir %q: status=%d body=%s", cur, st, string(body))
		}
	}
	return nil
}

func (s *filesAccessSteps) whenCreateDirAndFile(dirPath, filePath string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.filesBase()+"/create", &s.ownerSess, "", map[string]any{
		"path":   dirPath,
		"is_dir": true,
		"mode":   "0750",
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST files/create dir %q: status=%d body=%s", dirPath, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST files/create dir"); err != nil {
		return err
	}
	var createdDir files.FileEntry
	if err := json.Unmarshal(body, &createdDir); err != nil {
		return err
	}
	if !createdDir.IsDir || createdDir.RelPath != dirPath {
		return fmt.Errorf("unexpected created dir entry: %+v", createdDir)
	}

	st, hdr, body, err = s.h.doJSON(http.MethodPost, s.filesBase()+"/create", &s.ownerSess, "", map[string]any{
		"path":   filePath,
		"is_dir": false,
		"mode":   "0644",
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST files/create file %q: status=%d body=%s", filePath, st, string(body))
	}
	return s.h.assertNoStore(hdr, "POST files/create file")
}

func (s *filesAccessSteps) whenWriteInitialAndUpdateWithBackup(v1Content, filePath, v2Content string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPut, s.filesBase()+"/content", &s.ownerSess, "", map[string]any{
		"path":    filePath,
		"content": v1Content,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("PUT files/content v1 (%s): status=%d body=%s", filePath, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "PUT files/content v1"); err != nil {
		return err
	}

	st, hdr, body, err = s.h.doJSON(http.MethodPut, s.filesBase()+"/content", &s.ownerSess, "", map[string]any{
		"path":          filePath,
		"content":       v2Content,
		"create_backup": true,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("PUT files/content v2 (%s): status=%d body=%s", filePath, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "PUT files/content v2"); err != nil {
		return err
	}
	var resp files.WriteFileResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return err
	}
	if resp.BackupRelPath == "" {
		return fmt.Errorf("expected non-empty backup_rel_path when create_backup=true, got %+v", resp)
	}
	s.backupRelPath = resp.BackupRelPath
	return nil
}

func (s *filesAccessSteps) thenReadFileReturns(filePath, wantContent string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, s.filesBase()+"/content?path="+url.QueryEscape(filePath), &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET files/content (%s): status=%d body=%s", filePath, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET files/content"); err != nil {
		return err
	}
	var resp files.FileContentResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return err
	}
	if resp.Content != wantContent {
		return fmt.Errorf("GET files/content (%s) = %q, want %q", filePath, resp.Content, wantContent)
	}
	return nil
}

func (s *filesAccessSteps) thenAtomicBackupPreserves(wantContent string) error {
	if s.backupRelPath == "" {
		return errors.New("no backup_rel_path recorded from atomic update")
	}
	return s.thenReadFileReturns(s.backupRelPath, wantContent)
}

func (s *filesAccessSteps) whenProbePathTraversal(relTraversal, absPath string) error {
	s.traversalProbes = nil
	probes := []struct {
		name string
		path string
	}{
		{"list traversal", s.filesBase() + "/list?path=" + url.QueryEscape(relTraversal)},
		{"content traversal", s.filesBase() + "/content?path=" + url.QueryEscape(relTraversal)},
		{"list absolute", s.filesBase() + "/list?path=" + url.QueryEscape(absPath)},
		{"content absolute", s.filesBase() + "/content?path=" + url.QueryEscape(absPath)},
	}
	for _, p := range probes {
		st, hdr, body, err := s.h.doJSON(http.MethodGet, p.path, &s.ownerSess, "", nil)
		if err != nil {
			return err
		}
		s.traversalProbes = append(s.traversalProbes, httpProbeResult{
			name:          p.name,
			status:        st,
			hdr:           hdr,
			body:          body,
			expectNoStore: true,
		})
	}
	return nil
}

func (s *filesAccessSteps) thenTraversalProbesRejected(wantStatus int) error {
	if len(s.traversalProbes) == 0 {
		return errors.New("no traversal probes recorded")
	}
	for _, p := range s.traversalProbes {
		if p.status != wantStatus {
			return fmt.Errorf("traversal probe %q: status=%d, want %d (body=%s)", p.name, p.status, wantStatus, string(p.body))
		}
		if err := s.h.assertNoStore(p.hdr, "traversal probe "+p.name); err != nil {
			return err
		}
		if strings.Contains(string(p.body), "root:") {
			return fmt.Errorf("traversal probe %q leaked /etc/passwd contents!", p.name)
		}
	}
	return nil
}

func (s *filesAccessSteps) whenCreateSymlinkInAppRoot(relLink, target string) error {
	fullPath := filepath.Join(s.appDir, filepath.FromSlash(relLink))
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o750); err != nil {
		return err
	}
	if err := os.Symlink(target, fullPath); err != nil {
		return fmt.Errorf("symlink %s -> %s: %w", fullPath, target, err)
	}
	s.createdSymlinks = append(s.createdSymlinks, fullPath)
	return nil
}

func (s *filesAccessSteps) whenAttemptReadStatDownloadSymlink(relLink string) error {
	s.symlinkProbes = nil
	probes := []struct {
		name string
		path string
	}{
		{"content symlink", s.filesBase() + "/content?path=" + url.QueryEscape(relLink)},
		{"stat symlink", s.filesBase() + "/stat?path=" + url.QueryEscape(relLink)},
		{"download symlink", s.filesBase() + "/download?path=" + url.QueryEscape(relLink)},
	}
	for _, p := range probes {
		st, hdr, body, err := s.h.doJSON(http.MethodGet, p.path, &s.ownerSess, "", nil)
		if err != nil {
			return err
		}
		s.symlinkProbes = append(s.symlinkProbes, httpProbeResult{
			name:          p.name,
			status:        st,
			hdr:           hdr,
			body:          body,
			expectNoStore: true,
		})
	}
	return nil
}

func (s *filesAccessSteps) thenSymlinkEscapeRejected(wantStatus int, sensitiveTarget string) error {
	if len(s.symlinkProbes) == 0 {
		return errors.New("no symlink escape probes recorded")
	}
	for _, p := range s.symlinkProbes {
		if p.status != wantStatus {
			return fmt.Errorf("symlink probe %q: status=%d, want %d (body=%s)", p.name, p.status, wantStatus, string(p.body))
		}
		if err := s.h.assertNoStore(p.hdr, "symlink probe "+p.name); err != nil {
			return err
		}
		if strings.Contains(string(p.body), "root:") {
			return fmt.Errorf("symlink probe %q leaked %s contents!", p.name, sensitiveTarget)
		}
	}
	return nil
}

func (s *filesAccessSteps) givenFileExists(filePath string) error {
	return s.givenFileWithContentExists(filePath, "initial-bdd-content")
}

func (s *filesAccessSteps) givenFileWithContentExists(filePath, content string) error {
	if err := s.ensureParentDirsViaAPI(filePath); err != nil {
		return err
	}
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.filesBase()+"/create", &s.ownerSess, "", map[string]any{
		"path":   filePath,
		"is_dir": false,
		"mode":   "0644",
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST files/create %q: status=%d body=%s", filePath, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST files/create "+filePath); err != nil {
		return err
	}

	st, hdr, body, err = s.h.doJSON(http.MethodPut, s.filesBase()+"/content", &s.ownerSess, "", map[string]any{
		"path":    filePath,
		"content": content,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("PUT files/content %q: status=%d body=%s", filePath, st, string(body))
	}
	return s.h.assertNoStore(hdr, "PUT files/content "+filePath)
}

func (s *filesAccessSteps) whenChmodFile(filePath, mode string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.filesBase()+"/chmod", &s.ownerSess, "", map[string]any{
		"paths": []string{filePath},
		"mode":  mode,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("POST files/chmod (%s -> %s): status=%d body=%s", filePath, mode, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST files/chmod "+mode); err != nil {
		return err
	}
	var resp files.ChmodEntriesResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return err
	}
	if resp.UpdatedCount != 1 || resp.ModeOctal != mode {
		return fmt.Errorf("unexpected chmod response: %+v", resp)
	}
	return nil
}

func (s *filesAccessSteps) thenFileManagerReportsMode(wantMode, filePath string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, s.filesBase()+"/stat?path="+url.QueryEscape(filePath), &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET files/stat (%s): status=%d body=%s", filePath, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET files/stat"); err != nil {
		return err
	}
	var entry files.FileEntry
	if err := json.Unmarshal(body, &entry); err != nil {
		return err
	}
	if entry.ModeOctal != wantMode {
		return fmt.Errorf("stat %s mode_octal = %q, want %q", filePath, entry.ModeOctal, wantMode)
	}
	return nil
}

func (s *filesAccessSteps) whenAttemptSetuidChmod(filePath, mode string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.filesBase()+"/chmod", &s.ownerSess, "", map[string]any{
		"paths": []string{filePath},
		"mode":  mode,
	})
	if err != nil {
		return err
	}
	s.lastChmodProbe = httpProbeResult{
		name:          "chmod " + mode,
		status:        st,
		hdr:           hdr,
		body:          body,
		expectNoStore: true,
	}
	return nil
}

func (s *filesAccessSteps) thenDangerousChmodRejected(wantStatus int) error {
	if s.lastChmodProbe.status != wantStatus {
		return fmt.Errorf("%s: status=%d, want %d (body=%s)",
			s.lastChmodProbe.name, s.lastChmodProbe.status, wantStatus, string(s.lastChmodProbe.body))
	}
	return s.h.assertNoStore(s.lastChmodProbe.hdr, s.lastChmodProbe.name)
}

func (s *filesAccessSteps) whenCompressAndExtract(srcPath, archivePath, format, destDir string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.filesBase()+"/compress", &s.ownerSess, "", map[string]any{
		"paths":       []string{srcPath},
		"destination": archivePath,
		"format":      format,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("POST files/compress (%s -> %s): status=%d body=%s", srcPath, archivePath, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST files/compress"); err != nil {
		return err
	}
	var comp files.CompressEntriesResponse
	if err := json.Unmarshal(body, &comp); err != nil {
		return err
	}
	if comp.SizeBytes <= 0 || comp.EntryCount < 1 {
		return fmt.Errorf("unexpected compress response: %+v", comp)
	}

	st, hdr, body, err = s.h.doJSON(http.MethodPost, s.filesBase()+"/extract", &s.ownerSess, "", map[string]any{
		"archive_path": archivePath,
		"destination":  destDir,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("POST files/extract (%s -> %s): status=%d body=%s", archivePath, destDir, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST files/extract"); err != nil {
		return err
	}
	var ext files.ExtractArchiveResponse
	if err := json.Unmarshal(body, &ext); err != nil {
		return err
	}
	if ext.ExtractedCount < 1 {
		return fmt.Errorf("expected extracted_count >= 1, got %+v", ext)
	}
	return nil
}

func (s *filesAccessSteps) whenSoftDeleteFile(filePath string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.filesBase()+"/delete", &s.ownerSess, "", map[string]any{
		"paths":     []string{filePath},
		"permanent": false,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("POST files/delete soft (%s): status=%d body=%s", filePath, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST files/delete soft"); err != nil {
		return err
	}
	var delResp files.DeleteEntriesResponse
	if err := json.Unmarshal(body, &delResp); err != nil {
		return err
	}
	if delResp.DeletedCount != 1 || len(delResp.TrashedIDs) != 1 || delResp.TrashedIDs[0] == "" {
		return fmt.Errorf("expected 1 trashed entry, got %+v", delResp)
	}
	s.lastTrashedID = delResp.TrashedIDs[0]
	return nil
}

func (s *filesAccessSteps) thenFileAbsentAndInTrash(filePath string, wantAbsentStatus int, trashDir string) error {
	st, hdr, body, err := s.h.doJSON(http.MethodGet, s.filesBase()+"/stat?path="+url.QueryEscape(filePath), &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != wantAbsentStatus {
		return fmt.Errorf("GET files/stat (%s) after soft delete: status=%d, want %d (body=%s)", filePath, st, wantAbsentStatus, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET files/stat after soft delete"); err != nil {
		return err
	}

	st, hdr, body, err = s.h.doJSON(http.MethodGet, s.filesBase()+"/list?path="+url.QueryEscape(trashDir)+"&hidden=true", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET files/list %s: status=%d body=%s", trashDir, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET files/list "+trashDir); err != nil {
		return err
	}
	var listResp files.ListDirectoryResponse
	if err := json.Unmarshal(body, &listResp); err != nil {
		return err
	}
	for _, e := range listResp.Entries {
		if e.Name == s.lastTrashedID {
			return nil
		}
	}
	return fmt.Errorf("expected trashed entry %q in %s listing, got %+v", s.lastTrashedID, trashDir, listResp.Entries)
}

func (s *filesAccessSteps) whenOutOfScopeProbesFileManager(appName string) error {
	if s.app.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.app.Name)
	}
	s.idorFMProbes = nil
	endpoints := []struct {
		name string
		path string
	}{
		{"GET files/list", s.filesBase() + "/list"},
		{"GET files/content", s.filesBase() + "/content?path=" + url.QueryEscape("shared/secret-note.txt")},
		{"GET files/stat", s.filesBase() + "/stat?path=" + url.QueryEscape("shared/secret-note.txt")},
	}
	for _, ep := range endpoints {
		st, hdr, body, err := s.h.doJSON(http.MethodGet, ep.path, &s.otherSess, "", nil)
		if err != nil {
			return err
		}
		s.idorFMProbes = append(s.idorFMProbes, httpProbeResult{
			name:          ep.name,
			status:        st,
			hdr:           hdr,
			body:          body,
			expectNoStore: true,
		})
	}
	return nil
}

func (s *filesAccessSteps) thenOutOfScopeFileManagerFailsClosed(wantStatus int) error {
	if len(s.idorFMProbes) == 0 {
		return errors.New("no out-of-scope File Manager probes recorded")
	}
	for _, p := range s.idorFMProbes {
		if p.status != wantStatus {
			return fmt.Errorf("out-of-scope %s: status=%d, want %d (body=%s)", p.name, p.status, wantStatus, string(p.body))
		}
		if err := s.h.assertNoStore(p.hdr, "out-of-scope "+p.name); err != nil {
			return err
		}
	}
	return nil
}

// --- Isolated SFTP / SSH Keys / Web Terminal Steps ---

func (s *filesAccessSteps) givenSFTPAccountExists(username, appName string) error {
	return s.whenCreateSFTPAccount(username, "shared", appName)
}

func (s *filesAccessSteps) whenCreateSFTPAccount(username, homeSubpath, appName string) error {
	if s.app.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.app.Name)
	}
	if homeSubpath != "" {
		if err := os.MkdirAll(filepath.Join(s.appDir, filepath.FromSlash(homeSubpath)), 0o750); err != nil {
			return fmt.Errorf("mkdir home subpath %s: %w", homeSubpath, err)
		}
	}

	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.accessBase()+"/accounts", &s.ownerSess, "", access.CreateAccountRequest{
		Username:    username,
		Protocol:    access.ProtocolSFTPFTPS,
		HomeSubpath: homeSubpath,
		ReadOnly:    false,
		Password:    bddInitialSFTPPassword,
		IPAllowlist: []string{"192.0.2.10"},
		QuotaMB:     512,
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST access/accounts (%s): status=%d body=%s", username, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST access/accounts"); err != nil {
		return err
	}
	var acct access.AccessAccount
	if err := json.Unmarshal(body, &acct); err != nil {
		return err
	}
	if acct.ID == "" || acct.Username != username || !acct.HasPassword {
		return fmt.Errorf("unexpected created SFTP account: %+v", acct)
	}
	s.accountsByUser[username] = acct
	s.lastCreateBody = body
	return nil
}

func (s *filesAccessSteps) thenAccountResponsesOmitField(forbiddenField string) error {
	if strings.Contains(string(s.lastCreateBody), forbiddenField) {
		return fmt.Errorf("POST access/accounts response leaked %q: %s", forbiddenField, string(s.lastCreateBody))
	}
	st, _, body, err := s.h.doJSON(http.MethodGet, s.accessBase()+"/accounts", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET access/accounts: status=%d body=%s", st, string(body))
	}
	if strings.Contains(string(body), forbiddenField) {
		return fmt.Errorf("GET access/accounts response leaked %q: %s", forbiddenField, string(body))
	}
	var list []access.AccessAccount
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	if len(list) == 0 {
		return errors.New("expected at least 1 SFTP account in listing")
	}
	return nil
}

func (s *filesAccessSteps) thenExportFileZillaXML(username, forbiddenTag string) error {
	acct, ok := s.accountsByUser[username]
	if !ok {
		return fmt.Errorf("unknown SFTP account %q", username)
	}
	st, hdr, xmlBytes, err := s.h.doJSON(http.MethodGet, s.accessBase()+"/accounts/"+acct.ID+"/filezilla", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET filezilla (%s): status=%d body=%s", username, st, string(xmlBytes))
	}
	if err := s.h.assertNoStore(hdr, "GET access/accounts/{id}/filezilla"); err != nil {
		return err
	}
	xmlStr := string(xmlBytes)
	if !strings.Contains(xmlStr, "<FileZilla3") {
		return fmt.Errorf("FileZilla XML missing <FileZilla3 root element: %s", xmlStr)
	}
	if !strings.Contains(xmlStr, "<User>"+username+"</User>") {
		return fmt.Errorf("FileZilla XML missing <User>%s</User>: %s", username, xmlStr)
	}
	if !strings.Contains(xmlStr, "<Logontype>2</Logontype>") {
		return fmt.Errorf("FileZilla XML missing <Logontype>2</Logontype>: %s", xmlStr)
	}
	lowerTag := strings.TrimSuffix(strings.ToLower(forbiddenTag), ">")
	if strings.Contains(strings.ToLower(xmlStr), lowerTag) || strings.Contains(xmlStr, bddInitialSFTPPassword) {
		return fmt.Errorf("FileZilla XML must never contain %q or password secret: %s", forbiddenTag, xmlStr)
	}
	return nil
}

func (s *filesAccessSteps) whenAddEd25519SSHKey(label, username string) error {
	acct, ok := s.accountsByUser[username]
	if !ok {
		return fmt.Errorf("unknown SFTP account %q", username)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ed25519 key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(edPub)
	if err != nil {
		return fmt.Errorf("ssh.NewPublicKey: %w", err)
	}
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " bdd-test@hosting-panel"
	s.expectedSSHFP = ssh.FingerprintSHA256(sshPub)
	s.addedSSHPubKey = authLine

	st, hdr, body, err := s.h.doJSON(http.MethodPost, s.accessBase()+"/ssh-keys", &s.ownerSess, "", access.AddSSHKeyRequest{
		AccountID: acct.ID,
		Label:     label,
		PublicKey: authLine,
	})
	if err != nil {
		return err
	}
	if st != http.StatusCreated {
		return fmt.Errorf("POST access/ssh-keys: status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST access/ssh-keys"); err != nil {
		return err
	}
	var added access.SSHKey
	if err := json.Unmarshal(body, &added); err != nil {
		return err
	}
	s.lastSSHKey = added
	return nil
}

func (s *filesAccessSteps) thenSSHKeyRecordsFingerprint(fpPrefix string) error {
	if s.lastSSHKey.ID == "" {
		return errors.New("expected non-empty SSH key ID")
	}
	if s.lastSSHKey.KeyType != "ssh-ed25519" {
		return fmt.Errorf("expected key_type ssh-ed25519, got %q", s.lastSSHKey.KeyType)
	}
	if !strings.HasPrefix(s.lastSSHKey.FingerprintSHA256, fpPrefix) || s.lastSSHKey.FingerprintSHA256 != s.expectedSSHFP {
		return fmt.Errorf("SSH key fingerprint = %q, want %q (prefix %q)", s.lastSSHKey.FingerprintSHA256, s.expectedSSHFP, fpPrefix)
	}

	st, hdr, body, err := s.h.doJSON(http.MethodGet, s.accessBase()+"/ssh-keys", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET access/ssh-keys: status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET access/ssh-keys"); err != nil {
		return err
	}
	var keys []access.SSHKey
	if err := json.Unmarshal(body, &keys); err != nil {
		return err
	}
	for _, k := range keys {
		if k.ID == s.lastSSHKey.ID && k.FingerprintSHA256 == s.expectedSSHFP {
			return nil
		}
	}
	return fmt.Errorf("SSH key %s with fingerprint %s missing from GET access/ssh-keys: %+v",
		s.lastSSHKey.ID, s.expectedSSHFP, keys)
}

func (s *filesAccessSteps) thenNodeAgentSyncsAuthorizedKeys() error {
	authKeysPath := filepath.Join(s.appDir, ".ssh", "authorized_keys")
	raw, err := os.ReadFile(authKeysPath)
	if err != nil {
		return fmt.Errorf("read synced authorized_keys at %s: %w", authKeysPath, err)
	}
	fields := strings.Fields(s.addedSSHPubKey)
	if len(fields) < 2 {
		return fmt.Errorf("unexpected added SSH public key format: %q", s.addedSSHPubKey)
	}
	if !strings.Contains(string(raw), fields[1]) {
		return fmt.Errorf("authorized_keys (%s) missing synced key material: %s", authKeysPath, string(raw))
	}
	return nil
}

func (s *filesAccessSteps) whenOpenWebTerminalWS(appName string) error {
	if s.app.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.app.Name)
	}
	ws, status, hdr, err := s.h.dialTerminalWS(&s.ownerSess, s.app.ID, s.h.panelURL)
	if err != nil {
		return err
	}
	s.wsClient = ws
	s.wsUpgradeCode = status
	s.wsUpgradeHdr = hdr
	return nil
}

func (s *filesAccessSteps) thenWSUpgradeReturns(wantStatus int) error {
	if s.wsUpgradeCode != wantStatus {
		return fmt.Errorf("WebSocket upgrade status = %d, want %d", s.wsUpgradeCode, wantStatus)
	}
	return s.h.assertNoStore(s.wsUpgradeHdr, "GET /api/v1/apps/{id}/terminal/ws")
}

func (s *filesAccessSteps) thenExecuteShellCommandInWebTerminal() error {
	if s.wsClient == nil {
		return errors.New("WebSocket terminal client not connected")
	}
	if err := s.wsClient.SendJSON(map[string]any{
		"type": "resize",
		"cols": 100,
		"rows": 30,
	}); err != nil {
		return fmt.Errorf("ws send resize: %w", err)
	}

	// Prove genuine shell execution (output marker never appears verbatim in the input command)
	// AND verify that $PWD is inside the jailed application root directory.
	if err := s.wsClient.SendJSON(map[string]any{
		"type": "input",
		"data": "printf '%s%s:%s\\n' BDD_PTY _EXECUTED \"$PWD\"\n",
	}); err != nil {
		return fmt.Errorf("ws send command: %w", err)
	}

	wantMarker := "BDD_PTY_EXECUTED:" + s.appDir
	if _, err := s.wsClient.ReadUntil(wantMarker, 10*time.Second); err != nil {
		return fmt.Errorf("Web Terminal did not produce %q: %w", wantMarker, err)
	}

	// Verify active PTY session is reported with strict no-store headers.
	st, hdr, body, err := s.h.doJSON(http.MethodGet, s.accessBase()+"/sessions", &s.ownerSess, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET access/sessions during active PTY: status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET access/sessions"); err != nil {
		return err
	}
	var sessions []access.ActiveSession
	if err := json.Unmarshal(body, &sessions); err != nil {
		return err
	}
	if len(sessions) == 0 || sessions[0].PID <= 1 {
		return fmt.Errorf("expected active PTY session with PID > 1, got %+v", sessions)
	}

	_ = s.wsClient.SendJSON(map[string]any{"type": "close"})
	err = s.wsClient.Close()
	s.wsClient = nil
	return err
}

func (s *filesAccessSteps) whenOutOfScopeRequestsAccessAndTerminal(appName string) error {
	if s.app.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.app.Name)
	}
	s.idorAccProbes = nil

	var firstAcctID string
	for _, a := range s.accountsByUser {
		firstAcctID = a.ID
		break
	}
	if firstAcctID == "" {
		return errors.New("expected an SFTP account to exist before out-of-scope probes")
	}

	endpoints := []struct {
		name          string
		method        string
		path          string
		payload       any
		expectNoStore bool
	}{
		{"GET access/accounts", http.MethodGet, s.accessBase() + "/accounts", nil, false},
		{"POST access/accounts", http.MethodPost, s.accessBase() + "/accounts", access.CreateAccountRequest{
			Username: "sftp_attacker",
			Protocol: access.ProtocolSFTP,
			Password: bddInitialSFTPPassword,
		}, true},
		{"GET access/ssh-keys", http.MethodGet, s.accessBase() + "/ssh-keys", nil, true},
		{"GET filezilla", http.MethodGet, s.accessBase() + "/accounts/" + firstAcctID + "/filezilla", nil, true},
		{"GET access/sessions", http.MethodGet, s.accessBase() + "/sessions", nil, true},
	}
	for _, ep := range endpoints {
		st, hdr, body, err := s.h.doJSON(ep.method, ep.path, &s.otherSess, "", ep.payload)
		if err != nil {
			return err
		}
		s.idorAccProbes = append(s.idorAccProbes, httpProbeResult{
			name:          ep.name,
			status:        st,
			hdr:           hdr,
			body:          body,
			expectNoStore: ep.expectNoStore,
		})
	}

	ws, wsStatus, wsHdr, err := s.h.dialTerminalWS(&s.otherSess, s.app.ID, s.h.panelURL)
	if err != nil {
		return err
	}
	if ws != nil {
		_ = ws.Close()
	}
	s.idorAccProbes = append(s.idorAccProbes, httpProbeResult{
		name:          "GET terminal/ws",
		status:        wsStatus,
		hdr:           wsHdr,
		expectNoStore: true,
	})
	return nil
}

func (s *filesAccessSteps) thenOutOfScopeAccessFailsClosed(wantStatus int) error {
	if len(s.idorAccProbes) == 0 {
		return errors.New("no out-of-scope access/terminal probes recorded")
	}
	for _, p := range s.idorAccProbes {
		if p.status != wantStatus {
			return fmt.Errorf("out-of-scope %s: status=%d, want %d (body=%s)", p.name, p.status, wantStatus, string(p.body))
		}
		if p.expectNoStore {
			if err := s.h.assertNoStore(p.hdr, "out-of-scope "+p.name); err != nil {
				return err
			}
		}
	}
	return nil
}
