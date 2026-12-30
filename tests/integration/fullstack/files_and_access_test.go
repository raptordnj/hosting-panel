package fullstack_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"golang.org/x/crypto/ssh"
)

func mustCreateZone(t *testing.T, h *fullStackHarness, slug, name string, allowedDomains []string) tenancy.Zone {
	t.Helper()
	status, _, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/zones", tenancy.CreateZoneRequest{
		Slug:           slug,
		Name:           name,
		AllowedDomains: allowedDomains,
		Quota: tenancy.Quota{
			MaxApps:       20,
			CPUMillicores: 16000,
			MemoryMB:      32768,
			DiskGB:        200,
		},
		AssignedNodeIDs: []string{h.nodeID},
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/zones (%s) failed: status=%d body=%s", slug, status, string(body))
	}
	var z tenancy.Zone
	if err := json.Unmarshal(body, &z); err != nil {
		t.Fatalf("decode zone (%s): %v body=%s", slug, err, string(body))
	}
	return z
}

func mustCreateSubzone(t *testing.T, h *fullStackHarness, zoneID, slug, name string, allowedDomains []string) tenancy.Subzone {
	t.Helper()
	status, _, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/zones/"+zoneID+"/subzones", tenancy.CreateSubzoneRequest{
		Slug:           slug,
		Name:           name,
		AllowedDomains: allowedDomains,
		Quota: tenancy.Quota{
			MaxApps:       5,
			CPUMillicores: 4000,
			MemoryMB:      8192,
			DiskGB:        50,
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/zones/%s/subzones (%s) failed: status=%d body=%s", zoneID, slug, status, string(body))
	}
	var sz tenancy.Subzone
	if err := json.Unmarshal(body, &sz); err != nil {
		t.Fatalf("decode subzone (%s): %v body=%s", slug, err, string(body))
	}
	return sz
}

func mustCreateApp(t *testing.T, h *fullStackHarness, zoneID, subzoneID, slug, name, domain string) applications.AppSpec {
	t.Helper()
	port := int(allocateManagedPort(t))
	status, _, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/apps", applications.CreateAppRequest{
		Name:          name,
		Slug:          slug,
		ZoneID:        zoneID,
		SubzoneID:     strPtr(subzoneID),
		BuildNodeID:   h.nodeID,
		TargetNodeID:  h.nodeID,
		ProviderID:    "static",
		Port:          port,
		PrimaryDomain: domain,
		Resources: applications.ResourceLimits{
			CPUMillicores: 500,
			MemoryMB:      512,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/v1/apps (%s) failed: status=%d body=%s", slug, status, string(body))
	}
	var app applications.AppSpec
	if err := json.Unmarshal(body, &app); err != nil {
		t.Fatalf("decode app (%s): %v body=%s", slug, err, string(body))
	}
	return app
}

func TestIntegration_FileManager_FullLifecycleAndContainment(t *testing.T) {
	h := startFullStackHarness(t)

	// 1. Provision zone-a, sub-a1, sibling sub-a2, app-fm (in sub-a1), and out-of-scope other-user (subzone_only on sub-a2).
	zoneA := mustCreateZone(t, h, "zone-a", "Zone A", []string{"*.zone-a.test"})
	subA1 := mustCreateSubzone(t, h, zoneA.ID, "sub-a1", "Subzone A1", []string{"*.a1.zone-a.test"})
	subA2 := mustCreateSubzone(t, h, zoneA.ID, "sub-a2", "Subzone A2", []string{"*.a2.zone-a.test"})
	app := mustCreateApp(t, h, zoneA.ID, subA1.ID, "app-fm", "File Manager App", "fm.a1.zone-a.test")

	otherSess := h.createScopedUser(t, "other-user@zone-a.test", "OtherUserPass!2026", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zoneA.ID),
		SubzoneID: strPtr(subA2.ID),
		Role:      tenancy.RoleOwner,
	})

	// Materialize the application jail root directory on disk (the app has not been deployed yet).
	appDir := filepath.Join(h.appsRoot, app.ID)
	if err := os.MkdirAll(appDir, 0o750); err != nil {
		t.Fatalf("mkdir app root %s: %v", appDir, err)
	}

	basePath := "/api/v1/apps/" + app.ID + "/files"

	// 2. GET .../files/list (200, strict no-store)
	status, hdr, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/list", nil)
	if status != http.StatusOK {
		t.Fatalf("GET files/list status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET files/list")
	var listResp files.ListDirectoryResponse
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("decode files/list: %v body=%s", err, string(body))
	}

	// 3. Traversal (../../etc/passwd) and absolute /etc/platform/secrets rejected with 400 + no-store.
	for _, tc := range []struct {
		name string
		path string
	}{
		{"list traversal", basePath + "/list?path=" + url.QueryEscape("../../etc/passwd")},
		{"content traversal", basePath + "/content?path=" + url.QueryEscape("../../etc/passwd")},
		{"list platform secrets", basePath + "/list?path=" + url.QueryEscape("/etc/platform/secrets")},
		{"content platform secrets", basePath + "/content?path=" + url.QueryEscape("/etc/platform/secrets")},
	} {
		st, h2, b := doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, tc.path, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d body=%s", tc.name, st, string(b))
		}
		assertNoStore(t, h2, tc.name)
	}

	// 4. POST .../files/create (dir "shared" and file "shared/hello.txt")
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/create", map[string]any{
		"path":   "shared",
		"is_dir": true,
		"mode":   "0750",
	})
	if status != http.StatusCreated {
		t.Fatalf("POST files/create (dir shared) status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST files/create dir")
	var createdDir files.FileEntry
	if err := json.Unmarshal(body, &createdDir); err != nil {
		t.Fatalf("decode created dir: %v body=%s", err, string(body))
	}
	if !createdDir.IsDir || createdDir.RelPath != "shared" {
		t.Fatalf("unexpected created dir entry: %+v", createdDir)
	}

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/create", map[string]any{
		"path":   "shared/hello.txt",
		"is_dir": false,
		"mode":   "0644",
	})
	if status != http.StatusCreated {
		t.Fatalf("POST files/create (file shared/hello.txt) status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST files/create file")

	// 5. Real symlink inside app root pointing to /etc/passwd rejected by kernel openat2 jail (400/403, zero /etc/passwd leak).
	escapeLinkPath := filepath.Join(appDir, "shared", "escape-link")
	if err := os.Symlink("/etc/passwd", escapeLinkPath); err != nil {
		t.Fatalf("create escape symlink %s -> /etc/passwd: %v", escapeLinkPath, err)
	}
	for _, ep := range []struct {
		name string
		url  string
	}{
		{"read escape symlink", basePath + "/content?path=" + url.QueryEscape("shared/escape-link")},
		{"stat escape symlink", basePath + "/stat?path=" + url.QueryEscape("shared/escape-link")},
		{"download escape symlink", basePath + "/download?path=" + url.QueryEscape("shared/escape-link")},
	} {
		st, h2, b := doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, ep.url, nil)
		if st != http.StatusForbidden {
			t.Fatalf("%s: expected 403 Forbidden from kernel openat2 jail escape check, got %d body=%s", ep.name, st, string(b))
		}
		assertNoStore(t, h2, ep.name)
		if strings.Contains(string(b), "root:") {
			t.Fatalf("%s: symlink escape leaked /etc/passwd contents!", ep.name)
		}
	}
	if err := os.Remove(escapeLinkPath); err != nil {
		t.Fatalf("cleanup escape symlink: %v", err)
	}

	// 6. PUT .../files/content v1 then v2 with create_backup: true -> asserts backup_rel_path & GET content matches v2.
	const v1Content = "hello-file-manager-v1\n"
	const v2Content = "hello-file-manager-v2\nneedle-token-98765\n"

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPut, basePath+"/content", map[string]any{
		"path":    "shared/hello.txt",
		"content": v1Content,
	})
	if status != http.StatusOK {
		t.Fatalf("PUT files/content v1 status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "PUT files/content v1")

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPut, basePath+"/content", map[string]any{
		"path":          "shared/hello.txt",
		"content":       v2Content,
		"create_backup": true,
	})
	if status != http.StatusOK {
		t.Fatalf("PUT files/content v2 status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "PUT files/content v2")
	var writeV2 files.WriteFileResponse
	if err := json.Unmarshal(body, &writeV2); err != nil {
		t.Fatalf("decode writeV2: %v body=%s", err, string(body))
	}
	if writeV2.BackupRelPath == "" {
		t.Fatalf("expected non-empty backup_rel_path when create_backup=true, got %+v", writeV2)
	}

	// Verify GET content matches v2 and backup file preserves v1.
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/content?path="+url.QueryEscape("shared/hello.txt"), nil)
	if status != http.StatusOK {
		t.Fatalf("GET files/content v2 status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET files/content v2")
	var readV2 files.FileContentResponse
	if err := json.Unmarshal(body, &readV2); err != nil {
		t.Fatalf("decode readV2: %v body=%s", err, string(body))
	}
	if readV2.Content != v2Content {
		t.Fatalf("GET files/content = %q, want %q", readV2.Content, v2Content)
	}

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/content?path="+url.QueryEscape(writeV2.BackupRelPath), nil)
	if status != http.StatusOK {
		t.Fatalf("GET backup content (%s) status=%d body=%s", writeV2.BackupRelPath, status, string(body))
	}
	assertNoStore(t, hdr, "GET backup content")
	var readBak files.FileContentResponse
	if err := json.Unmarshal(body, &readBak); err != nil {
		t.Fatalf("decode backup content: %v body=%s", err, string(body))
	}
	if readBak.Content != v1Content {
		t.Fatalf("backup content = %q, want %q", readBak.Content, v1Content)
	}

	// 7. POST .../files/chmod: 0640 succeeds; 4755 setuid rejected with 400.
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/chmod", map[string]any{
		"paths": []string{"shared/hello.txt"},
		"mode":  "0640",
	})
	if status != http.StatusOK {
		t.Fatalf("POST files/chmod 0640 status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST files/chmod 0640")
	var chmodResp files.ChmodEntriesResponse
	if err := json.Unmarshal(body, &chmodResp); err != nil {
		t.Fatalf("decode chmodResp: %v body=%s", err, string(body))
	}
	if chmodResp.UpdatedCount != 1 || chmodResp.ModeOctal != "0640" {
		t.Fatalf("unexpected chmod response: %+v", chmodResp)
	}

	// Verify stat reflects 0640 on disk.
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/stat?path="+url.QueryEscape("shared/hello.txt"), nil)
	if status != http.StatusOK {
		t.Fatalf("GET files/stat status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET files/stat")
	var statEntry files.FileEntry
	if err := json.Unmarshal(body, &statEntry); err != nil {
		t.Fatalf("decode statEntry: %v body=%s", err, string(body))
	}
	if statEntry.ModeOctal != "0640" {
		t.Fatalf("stat mode_octal = %q, want 0640", statEntry.ModeOctal)
	}

	// Setuid 4755 must be rejected with 400.
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/chmod", map[string]any{
		"paths": []string{"shared/hello.txt"},
		"mode":  "4755",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("POST files/chmod 4755 expected 400, got %d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST files/chmod 4755")

	// 8. GET .../files/search?path=shared&q=... finds file (both filename & content).
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/search?path=shared&q=hello", nil)
	if status != http.StatusOK {
		t.Fatalf("GET files/search (name) status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET files/search name")
	var searchNameResp files.SearchFilesResponse
	if err := json.Unmarshal(body, &searchNameResp); err != nil {
		t.Fatalf("decode search name resp: %v body=%s", err, string(body))
	}
	foundName := false
	for _, m := range searchNameResp.Matches {
		if m.Entry.RelPath == "shared/hello.txt" {
			foundName = true
			break
		}
	}
	if !foundName {
		t.Fatalf("expected shared/hello.txt in filename search matches, got %+v", searchNameResp.Matches)
	}

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/search?path=shared&q=needle-token-98765&content=true", nil)
	if status != http.StatusOK {
		t.Fatalf("GET files/search (content) status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET files/search content")
	var searchContentResp files.SearchFilesResponse
	if err := json.Unmarshal(body, &searchContentResp); err != nil {
		t.Fatalf("decode search content resp: %v body=%s", err, string(body))
	}
	foundContent := false
	for _, m := range searchContentResp.Matches {
		if m.Entry.RelPath == "shared/hello.txt" && strings.Contains(m.LineSnippet, "needle-token-98765") {
			foundContent = true
			break
		}
	}
	if !foundContent {
		t.Fatalf("expected shared/hello.txt with needle snippet in content search, got %+v", searchContentResp.Matches)
	}

	// 9. POST .../files/compress (.zip & .tar.gz) and POST .../files/extract.
	for _, arch := range []struct {
		format      string
		archivePath string
		extractDir  string
	}{
		{"zip", "shared/archive.zip", "shared/out-zip"},
		{"tar.gz", "shared/archive.tar.gz", "shared/out-targz"},
	} {
		status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/compress", map[string]any{
			"paths":       []string{"shared/hello.txt"},
			"destination": arch.archivePath,
			"format":      arch.format,
		})
		if status != http.StatusOK {
			t.Fatalf("POST files/compress (%s) status=%d body=%s", arch.format, status, string(body))
		}
		assertNoStore(t, hdr, "POST files/compress "+arch.format)
		var compResp files.CompressEntriesResponse
		if err := json.Unmarshal(body, &compResp); err != nil {
			t.Fatalf("decode compress (%s): %v body=%s", arch.format, err, string(body))
		}
		if compResp.SizeBytes <= 0 || compResp.EntryCount < 1 {
			t.Fatalf("unexpected compress (%s) response: %+v", arch.format, compResp)
		}

		status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/extract", map[string]any{
			"archive_path": arch.archivePath,
			"destination":  arch.extractDir,
		})
		if status != http.StatusOK {
			t.Fatalf("POST files/extract (%s) status=%d body=%s", arch.format, status, string(body))
		}
		assertNoStore(t, hdr, "POST files/extract "+arch.format)
		var extResp files.ExtractArchiveResponse
		if err := json.Unmarshal(body, &extResp); err != nil {
			t.Fatalf("decode extract (%s): %v body=%s", arch.format, err, string(body))
		}
		if extResp.ExtractedCount < 1 {
			t.Fatalf("expected extracted_count >= 1 for %s, got %+v", arch.format, extResp)
		}

		// Verify extracted file content matches v2Content (archive preserves jail-relative path "shared/hello.txt").
		extractedPath := arch.extractDir + "/shared/hello.txt"
		st2, h2, b2 := doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/content?path="+url.QueryEscape(extractedPath), nil)
		if st2 != http.StatusOK {
			t.Fatalf("GET extracted (%s) %s status=%d body=%s", arch.format, extractedPath, st2, string(b2))
		}
		assertNoStore(t, h2, "GET extracted "+arch.format)
		var extContent files.FileContentResponse
		if err := json.Unmarshal(b2, &extContent); err != nil {
			t.Fatalf("decode extracted (%s) content: %v", arch.format, err)
		}
		if extContent.Content != v2Content {
			t.Fatalf("extracted (%s) content = %q, want %q", arch.format, extContent.Content, v2Content)
		}
	}

	// 10. POST .../files/upload (multipart) & GET .../files/download (exact byte equality).
	uploadPayload := append([]byte{0x00, 0x01, 0x02, 0xfe, 0xff}, []byte("binary-multipart-payload-2026\r\n\x00end")...)
	status, hdr, body = doMultipart(
		t,
		h.replicaAURL,
		h.adminSess,
		http.MethodPost,
		basePath+"/upload",
		map[string]string{"path": "shared", "mode": "0640"},
		"file",
		"uploaded.bin",
		uploadPayload,
	)
	if status != http.StatusCreated {
		t.Fatalf("POST files/upload status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST files/upload")
	var uploadResp files.WriteFileResponse
	if err := json.Unmarshal(body, &uploadResp); err != nil {
		t.Fatalf("decode uploadResp: %v body=%s", err, string(body))
	}
	if uploadResp.SizeBytes != int64(len(uploadPayload)) {
		t.Fatalf("upload size_bytes = %d, want %d", uploadResp.SizeBytes, len(uploadPayload))
	}

	status, hdr, downloaded := doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/download?path="+url.QueryEscape("shared/uploaded.bin"), nil)
	if status != http.StatusOK {
		t.Fatalf("GET files/download status=%d body=%s", status, string(downloaded))
	}
	assertNoStore(t, hdr, "GET files/download")
	if !bytes.Equal(downloaded, uploadPayload) {
		t.Fatalf("downloaded bytes mismatch: got %d bytes, want %d bytes", len(downloaded), len(uploadPayload))
	}

	// 11. POST .../files/delete (soft delete to .trash + verify .trash entry + restore & permanent delete).
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/delete", map[string]any{
		"paths":     []string{"shared/hello.txt"},
		"permanent": false,
	})
	if status != http.StatusOK {
		t.Fatalf("POST files/delete (soft) status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST files/delete soft")
	var delResp files.DeleteEntriesResponse
	if err := json.Unmarshal(body, &delResp); err != nil {
		t.Fatalf("decode soft delete resp: %v body=%s", err, string(body))
	}
	if delResp.DeletedCount != 1 || len(delResp.TrashedIDs) != 1 || delResp.TrashedIDs[0] == "" {
		t.Fatalf("expected 1 trashed entry, got %+v", delResp)
	}
	trashID := delResp.TrashedIDs[0]

	// Original path must now be absent (404).
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/stat?path="+url.QueryEscape("shared/hello.txt"), nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET files/stat after soft delete expected 404, got %d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET files/stat after soft delete")

	// Verify .trash contains the trashed entry.
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/list?path=.trash&hidden=true", nil)
	if status != http.StatusOK {
		t.Fatalf("GET files/list .trash status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET files/list .trash")
	var trashList files.ListDirectoryResponse
	if err := json.Unmarshal(body, &trashList); err != nil {
		t.Fatalf("decode .trash list: %v body=%s", err, string(body))
	}
	foundTrash := false
	for _, e := range trashList.Entries {
		if e.Name == trashID {
			foundTrash = true
			break
		}
	}
	if !foundTrash {
		t.Fatalf("expected trash entry %q in .trash listing, got %+v", trashID, trashList.Entries)
	}

	// Restore from .trash via POST .../files/move, verify content, then permanently delete.
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/move", map[string]any{
		"src": ".trash/" + trashID,
		"dst": "shared/hello.txt",
	})
	if status != http.StatusOK {
		t.Fatalf("POST files/move restore from .trash status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST files/move restore")

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/content?path="+url.QueryEscape("shared/hello.txt"), nil)
	if status != http.StatusOK {
		t.Fatalf("GET restored content status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET restored content")
	var restored files.FileContentResponse
	if err := json.Unmarshal(body, &restored); err != nil {
		t.Fatalf("decode restored content: %v", err)
	}
	if restored.Content != v2Content {
		t.Fatalf("restored content = %q, want %q", restored.Content, v2Content)
	}

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, basePath+"/delete", map[string]any{
		"paths":     []string{"shared/hello.txt"},
		"permanent": true,
	})
	if status != http.StatusOK {
		t.Fatalf("POST files/delete (permanent) status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST files/delete permanent")

	status, hdr, _ = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, basePath+"/stat?path="+url.QueryEscape("shared/hello.txt"), nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET files/stat after permanent delete expected 404, got %d", status)
	}
	assertNoStore(t, hdr, "GET files/stat after permanent delete")

	// 12. Out-of-scope other-user receives fail-closed 404; unauthenticated receives 401.
	for _, ep := range []struct {
		name string
		path string
	}{
		{"files/list", basePath + "/list"},
		{"files/content", basePath + "/content?path=" + url.QueryEscape("shared/uploaded.bin")},
	} {
		stOther, hdrOther, bodyOther := doJSON(t, h.replicaAURL, otherSess, http.MethodGet, ep.path, nil)
		if stOther != http.StatusNotFound {
			t.Fatalf("other-user %s: expected fail-closed 404, got %d body=%s", ep.name, stOther, string(bodyOther))
		}
		assertNoStore(t, hdrOther, "other-user "+ep.name)

		stUnauth, hdrUnauth, bodyUnauth := doJSON(t, h.replicaAURL, nil, http.MethodGet, ep.path, nil)
		if stUnauth != http.StatusUnauthorized {
			t.Fatalf("unauth %s: expected 401, got %d body=%s", ep.name, stUnauth, string(bodyUnauth))
		}
		assertNoStore(t, hdrUnauth, "unauth "+ep.name)
	}
}

func TestIntegration_Access_SFTP_FileZilla_SSHKeys_And_LiveWebSocketPTY(t *testing.T) {
	h := startFullStackHarness(t)

	// 1. Provision zone, subzones, app, and out-of-scope subzone_only user.
	zone := mustCreateZone(t, h, "zone-access", "Zone Access", []string{"*.zone-access.test"})
	sub1 := mustCreateSubzone(t, h, zone.ID, "sub-acc1", "Subzone Access 1", []string{"*.acc1.zone-access.test"})
	sub2 := mustCreateSubzone(t, h, zone.ID, "sub-acc2", "Subzone Access 2", []string{"*.acc2.zone-access.test"})
	app := mustCreateApp(t, h, zone.ID, sub1.ID, "app-access", "Access Test App", "acc.acc1.zone-access.test")

	otherSess := h.createScopedUser(t, "other-access@zone-access.test", "OtherAccessPass!2026", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(sub2.ID),
		Role:      tenancy.RoleOwner,
	})

	// Materialize app jail root and "shared" subdir on disk for SSH keys, SFTP home subpath, and PTY WorkDir.
	appDir := filepath.Join(h.appsRoot, app.ID)
	if err := os.MkdirAll(filepath.Join(appDir, "shared"), 0o750); err != nil {
		t.Fatalf("mkdir app dir %s: %v", appDir, err)
	}

	accessBase := "/api/v1/apps/" + app.ID + "/access"

	// 2. SFTP/FTPS account CRUD: POST -> GET -> PATCH -> rotate-password -> filezilla -> DELETE.
	status, hdr, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, accessBase+"/accounts", access.CreateAccountRequest{
		Username:    "sftp_deploy1",
		Protocol:    access.ProtocolSFTPFTPS,
		HomeSubpath: "shared",
		ReadOnly:    false,
		Password:    "InitialSftpSecret!2026",
		IPAllowlist: []string{"192.0.2.10"},
		QuotaMB:     512,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST access/accounts status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST access/accounts")
	if strings.Contains(string(body), "password_hash") {
		t.Fatalf("POST access/accounts leaked password_hash in JSON: %s", string(body))
	}
	var acct access.AccessAccount
	if err := json.Unmarshal(body, &acct); err != nil {
		t.Fatalf("decode created account: %v body=%s", err, string(body))
	}
	if acct.ID == "" || acct.Username != "sftp_deploy1" || !acct.HasPassword {
		t.Fatalf("unexpected created account: %+v", acct)
	}

	// GET accounts on Replica A & Replica B — zero password_hash in JSON.
	for _, r := range []struct {
		name string
		url  string
	}{
		{"replicaA", h.replicaAURL},
		{"replicaB", h.replicaBURL},
	} {
		st, _, b := doJSON(t, r.url, h.adminSess, http.MethodGet, accessBase+"/accounts", nil)
		if st != http.StatusOK {
			t.Fatalf("%s GET access/accounts status=%d body=%s", r.name, st, string(b))
		}
		if strings.Contains(string(b), "password_hash") {
			t.Fatalf("%s GET access/accounts leaked password_hash: %s", r.name, string(b))
		}
		var list []access.AccessAccount
		if err := json.Unmarshal(b, &list); err != nil {
			t.Fatalf("%s decode accounts list: %v body=%s", r.name, err, string(b))
		}
		if len(list) != 1 || list[0].ID != acct.ID {
			t.Fatalf("%s expected account %s in list, got %+v", r.name, acct.ID, list)
		}
	}

	// PATCH account (read_only=true, updated IP allowlist).
	readOnlyTrue := true
	updatedCIDRs := []string{"10.10.0.0/16"}
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPatch, accessBase+"/accounts/"+acct.ID, access.UpdateAccountRequest{
		ReadOnly:    &readOnlyTrue,
		IPAllowlist: &updatedCIDRs,
	})
	if status != http.StatusOK {
		t.Fatalf("PATCH access/accounts/%s status=%d body=%s", acct.ID, status, string(body))
	}
	assertNoStore(t, hdr, "PATCH access/accounts")
	if strings.Contains(string(body), "password_hash") {
		t.Fatalf("PATCH access/accounts leaked password_hash: %s", string(body))
	}
	var patched access.AccessAccount
	if err := json.Unmarshal(body, &patched); err != nil {
		t.Fatalf("decode patched account: %v body=%s", err, string(body))
	}
	if !patched.ReadOnly || len(patched.IPAllowlist) != 1 || patched.IPAllowlist[0] != "10.10.0.0/16" {
		t.Fatalf("unexpected patched account: %+v", patched)
	}

	// Verify post-commit cross-replica invalidation on Replica B reflects ReadOnly=true.
	waitUntil(t, 5*time.Second, "replicaB access/accounts cache invalidation after PATCH", func() bool {
		st, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, accessBase+"/accounts", nil)
		if st != http.StatusOK {
			return false
		}
		var list []access.AccessAccount
		if json.Unmarshal(b, &list) != nil || len(list) != 1 {
			return false
		}
		return list[0].ReadOnly && len(list[0].IPAllowlist) == 1 && list[0].IPAllowlist[0] == "10.10.0.0/16"
	})

	// 3. POST .../rotate-password (200, no-store, non-empty password, zero password_hash).
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, accessBase+"/accounts/"+acct.ID+"/rotate-password", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("POST rotate-password status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST rotate-password")
	if strings.Contains(string(body), "password_hash") {
		t.Fatalf("POST rotate-password leaked password_hash: %s", string(body))
	}
	var rotResp access.RotatePasswordResponse
	if err := json.Unmarshal(body, &rotResp); err != nil {
		t.Fatalf("decode rotate-password: %v body=%s", err, string(body))
	}
	if rotResp.AccountID != acct.ID || rotResp.Username != acct.Username || len(rotResp.Password) < access.MinPasswordLen {
		t.Fatalf("unexpected rotate-password response: %+v", rotResp)
	}

	// 4. GET .../filezilla (200, no-store, contains <FileZilla3, zero <Pass>).
	status, hdr, fzXML := doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, accessBase+"/accounts/"+acct.ID+"/filezilla", nil)
	if status != http.StatusOK {
		t.Fatalf("GET filezilla status=%d body=%s", status, string(fzXML))
	}
	assertNoStore(t, hdr, "GET filezilla")
	fzStr := string(fzXML)
	if !strings.Contains(fzStr, "<FileZilla3") {
		t.Fatalf("FileZilla XML missing <FileZilla3 root element: %s", fzStr)
	}
	if !strings.Contains(fzStr, "<User>"+acct.Username+"</User>") {
		t.Fatalf("FileZilla XML missing <User>%s</User>: %s", acct.Username, fzStr)
	}
	if !strings.Contains(fzStr, "<Logontype>2</Logontype>") {
		t.Fatalf("FileZilla XML missing <Logontype>2</Logontype> (Ask for password): %s", fzStr)
	}
	if strings.Contains(strings.ToLower(fzStr), "<pass") || strings.Contains(fzStr, rotResp.Password) {
		t.Fatalf("FileZilla XML must NEVER contain <Pass> or password secret: %s", fzStr)
	}

	// 5. Ed25519 SSH key CRUD (POST / GET / DELETE .../access/ssh-keys, SHA256: fingerprint, no-store).
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(edPub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	authorizedKeyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " integ-test@hosting-panel"
	expectedFP := ssh.FingerprintSHA256(sshPub)

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, accessBase+"/ssh-keys", access.AddSSHKeyRequest{
		AccountID: acct.ID,
		Label:     "ci-ed25519",
		PublicKey: authorizedKeyLine,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST access/ssh-keys status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "POST access/ssh-keys")
	var addedKey access.SSHKey
	if err := json.Unmarshal(body, &addedKey); err != nil {
		t.Fatalf("decode added SSH key: %v body=%s", err, string(body))
	}
	if addedKey.ID == "" || !strings.HasPrefix(addedKey.FingerprintSHA256, "SHA256:") || addedKey.FingerprintSHA256 != expectedFP {
		t.Fatalf("unexpected SSH key fingerprint: got %q want %q (key=%+v)", addedKey.FingerprintSHA256, expectedFP, addedKey)
	}
	if addedKey.KeyType != "ssh-ed25519" {
		t.Fatalf("expected key_type ssh-ed25519, got %q", addedKey.KeyType)
	}

	// Verify node-agent materialized authorized_keys on disk inside app root.
	authKeysBytes, err := os.ReadFile(filepath.Join(appDir, ".ssh", "authorized_keys"))
	if err != nil {
		t.Fatalf("read synced authorized_keys on disk: %v", err)
	}
	if !strings.Contains(string(authKeysBytes), strings.Fields(authorizedKeyLine)[1]) {
		t.Fatalf("authorized_keys missing synced ed25519 key material: %s", string(authKeysBytes))
	}

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, accessBase+"/ssh-keys", nil)
	if status != http.StatusOK {
		t.Fatalf("GET access/ssh-keys status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET access/ssh-keys")
	var keysList []access.SSHKey
	if err := json.Unmarshal(body, &keysList); err != nil {
		t.Fatalf("decode ssh-keys list: %v body=%s", err, string(body))
	}
	if len(keysList) != 1 || keysList[0].ID != addedKey.ID || keysList[0].FingerprintSHA256 != expectedFP {
		t.Fatalf("unexpected ssh-keys list: %+v", keysList)
	}

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, accessBase+"/ssh-keys/"+addedKey.ID, nil)
	if status != http.StatusNoContent {
		t.Fatalf("DELETE access/ssh-keys/%s status=%d body=%s", addedKey.ID, status, string(body))
	}
	assertNoStore(t, hdr, "DELETE access/ssh-keys")

	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, accessBase+"/ssh-keys", nil)
	if status != http.StatusOK {
		t.Fatalf("GET access/ssh-keys after delete status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET access/ssh-keys after delete")
	if err := json.Unmarshal(body, &keysList); err != nil {
		t.Fatalf("decode ssh-keys after delete: %v body=%s", err, string(body))
	}
	if len(keysList) != 0 {
		t.Fatalf("expected 0 ssh keys after delete, got %+v", keysList)
	}

	// 6. GET .../access/sessions (200, no-store).
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, accessBase+"/sessions", nil)
	if status != http.StatusOK {
		t.Fatalf("GET access/sessions status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET access/sessions")

	// 7. Live RFC 6455 WebSocket GET /api/v1/apps/{id}/terminal/ws:
	//    HTTP 101 + no-store, send "echo INTEG_PTY_OK\n", verify real shell output, verify live session visible, close cleanly.
	ws := dialTerminalWS(t, h.replicaAURL, h.adminSess, app.ID)

	if err := ws.SendJSON(map[string]any{
		"type": "resize",
		"cols": 100,
		"rows": 30,
	}); err != nil {
		t.Fatalf("ws send resize: %v", err)
	}

	if err := ws.SendJSON(map[string]any{
		"type": "input",
		"data": "echo INTEG_PTY_OK\n",
	}); err != nil {
		t.Fatalf("ws send echo command: %v", err)
	}
	if _, err := ws.ReadUntil("INTEG_PTY_OK", 10*time.Second); err != nil {
		t.Fatalf("ws ReadUntil(INTEG_PTY_OK): %v", err)
	}

	// Prove genuine shell execution (output string never appears verbatim in the input command).
	if err := ws.SendJSON(map[string]any{
		"type": "input",
		"data": "printf '%s%s\\n' PTY_SHELL _EXECUTED\n",
	}); err != nil {
		t.Fatalf("ws send printf command: %v", err)
	}
	if _, err := ws.ReadUntil("PTY_SHELL_EXECUTED", 10*time.Second); err != nil {
		t.Fatalf("ws ReadUntil(PTY_SHELL_EXECUTED): %v", err)
	}

	// Live active sessions endpoint should observe the active PTY session while open.
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, accessBase+"/sessions", nil)
	if status != http.StatusOK {
		t.Fatalf("GET access/sessions during live PTY status=%d body=%s", status, string(body))
	}
	assertNoStore(t, hdr, "GET access/sessions during live PTY")
	var liveSessions []access.ActiveSession
	if err := json.Unmarshal(body, &liveSessions); err != nil {
		t.Fatalf("decode active sessions: %v body=%s", err, string(body))
	}
	if len(liveSessions) == 0 || liveSessions[0].PID <= 1 {
		t.Fatalf("expected active PTY session with PID > 1, got %+v", liveSessions)
	}

	// Clean close.
	_ = ws.SendJSON(map[string]any{"type": "close"})
	if err := ws.Close(); err != nil {
		t.Fatalf("ws.Close(): %v", err)
	}

	// 8. WebSocket auth & RBAC & CSWSH checks: unauth 401, cross-scope other-user 404, cross-origin 403.
	if _, wsUnauthStatus, wsUnauthHdr := dialTerminalWSRaw(t, h.replicaAURL, nil, app.ID, h.replicaAURL); wsUnauthStatus != http.StatusUnauthorized {
		t.Fatalf("unauth terminal/ws expected 401, got %d", wsUnauthStatus)
	} else {
		assertNoStore(t, wsUnauthHdr, "unauth terminal/ws")
	}

	if _, wsOtherStatus, wsOtherHdr := dialTerminalWSRaw(t, h.replicaAURL, otherSess, app.ID, h.replicaAURL); wsOtherStatus != http.StatusNotFound {
		t.Fatalf("cross-scope other-user terminal/ws expected 404, got %d", wsOtherStatus)
	} else {
		assertNoStore(t, wsOtherHdr, "other-user terminal/ws")
	}

	if _, wsOriginStatus, wsOriginHdr := dialTerminalWSRaw(t, h.replicaAURL, h.adminSess, app.ID, "http://evil.attacker.test"); wsOriginStatus != http.StatusForbidden {
		t.Fatalf("cross-origin terminal/ws expected 403, got %d", wsOriginStatus)
	} else {
		assertNoStore(t, wsOriginHdr, "cross-origin terminal/ws")
	}

	// 9. Out-of-scope other-user receives fail-closed 404 and unauth receives 401 across access endpoints.
	for _, ep := range []struct {
		name    string
		method  string
		path    string
		noStore bool
	}{
		{"GET access/accounts", http.MethodGet, accessBase + "/accounts", false},
		{"GET access/ssh-keys", http.MethodGet, accessBase + "/ssh-keys", true},
		{"GET access/sessions", http.MethodGet, accessBase + "/sessions", true},
		{"GET filezilla", http.MethodGet, accessBase + "/accounts/" + acct.ID + "/filezilla", true},
	} {
		stOther, hdrOther, bodyOther := doJSON(t, h.replicaAURL, otherSess, ep.method, ep.path, nil)
		if stOther != http.StatusNotFound {
			t.Fatalf("other-user %s: expected 404, got %d body=%s", ep.name, stOther, string(bodyOther))
		}
		if ep.noStore {
			assertNoStore(t, hdrOther, "other-user "+ep.name)
		}

		stUnauth, hdrUnauth, bodyUnauth := doJSON(t, h.replicaAURL, nil, ep.method, ep.path, nil)
		if stUnauth != http.StatusUnauthorized {
			t.Fatalf("unauth %s: expected 401, got %d body=%s", ep.name, stUnauth, string(bodyUnauth))
		}
		if ep.noStore {
			assertNoStore(t, hdrUnauth, "unauth "+ep.name)
		}
	}

	// 10. DELETE .../access/accounts/{accountId} (204, no-store) and verify removal on both replicas.
	status, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, accessBase+"/accounts/"+acct.ID, nil)
	if status != http.StatusNoContent {
		t.Fatalf("DELETE access/accounts/%s status=%d body=%s", acct.ID, status, string(body))
	}
	assertNoStore(t, hdr, "DELETE access/accounts")

	waitUntil(t, 5*time.Second, "replicaB access/accounts empty after DELETE", func() bool {
		st, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, accessBase+"/accounts", nil)
		if st != http.StatusOK {
			return false
		}
		var list []access.AccessAccount
		return json.Unmarshal(b, &list) == nil && len(list) == 0
	})
}
