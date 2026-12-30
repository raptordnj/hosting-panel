package nodeshttp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	nodeshttp "github.com/hosting-panel/hosting-panel/internal/modules/nodes/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type failingRepo struct {
	nodes.Repository
	listErr error
}

func (r *failingRepo) ListNodes(ctx context.Context) ([]nodes.NodeInfo, error) {
	if r.listErr != nil {
		return nil, r.listErr
	}
	return r.Repository.ListNodes(ctx)
}

func setupNodesHTTP(t *testing.T) (*http.ServeMux, *nodes.Service, *nodes.MemoryRepository) {
	t.Helper()
	ca, err := nodes.GenerateCA(nodes.CAConfig{
		CommonName:   "Test Root CA",
		Organization: "Hosting Panel Test",
	})
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	repo := nodes.NewMemoryRepository()
	authz := nodes.AuthorizerFunc(func(_ context.Context, userID, perm string) (bool, error) {
		return userID == "admin" && perm == nodes.PermissionNodesManage, nil
	})
	svc, err := nodes.NewService(repo, authz, ca)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mux := http.NewServeMux()
	nodeshttp.RegisterRoutes(mux, svc)
	return mux, svc, repo
}

func doJSONReq(mux *http.ServeMux, method, path, userID string, body any) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		switch v := body.(type) {
		case string:
			raw = []byte(v)
		case []byte:
			raw = v
		default:
			raw, _ = json.Marshal(v)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{
			UserID: userID,
			Email:  userID + "@test.local",
		}))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func doMTLSReq(mux *http.ServeMux, method, path, peerCN string, body any) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	peerCert := &x509.Certificate{
		Subject: pkix.Name{CommonName: peerCN},
	}
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{peerCert},
		VerifiedChains:   [][]*x509.Certificate{{peerCert}},
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func assertProblem(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, label string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("%s: status = %d, want %d (body: %s)", label, rec.Code, wantStatus, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("%s: Content-Type = %q, want application/problem+json", label, ct)
	}
	var pd httpkit.ProblemDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
		t.Errorf("%s: invalid RFC 9457 JSON: %v (body: %s)", label, err, rec.Body.String())
		return
	}
	if pd.Status != wantStatus {
		t.Errorf("%s: problem.status = %d, want %d", label, pd.Status, wantStatus)
	}
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder, label string) {
	t.Helper()
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Errorf("%s: Cache-Control = %q, want %q", label, cc, "no-store, max-age=0")
	}
	if pr := rec.Header().Get("Pragma"); pr != "no-cache" {
		t.Errorf("%s: Pragma = %q, want %q", label, pr, "no-cache")
	}
}

func TestNodesHTTPUnauthenticated401(t *testing.T) {
	mux, _, _ := setupNodesHTTP(t)

	routes := []struct {
		method  string
		path    string
		noStore bool
		body    any
	}{
		{http.MethodGet, "/api/v1/nodes", false, nil},
		{http.MethodPost, "/api/v1/nodes", true, nodes.EnrollNodeRequest{Name: "node-a", Address: "10.0.0.1:9443"}},
		{http.MethodGet, "/api/v1/nodes/node_1", false, nil},
		{http.MethodDelete, "/api/v1/nodes/node_1", false, nil},
		{http.MethodPost, "/api/v1/nodes/node_1/heartbeat", true, nodes.HeartbeatRequest{Status: nodes.StatusOnline}},
		{http.MethodPost, "/api/v1/nodes/node_1/drift", true, nodes.RecordDriftRequest{Drifted: false}},
		{http.MethodGet, "/api/v1/nodes/node_1/drift", true, nil},
	}

	for _, tc := range routes {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := doJSONReq(mux, tc.method, tc.path, "", tc.body)
			assertProblem(t, rec, http.StatusUnauthorized, tc.method+" "+tc.path)
			if tc.noStore {
				assertNoStore(t, rec, tc.method+" "+tc.path+" 401")
			}
		})
	}
}

func TestNodesHTTPAuthorizationAndCRUDLifecycle(t *testing.T) {
	mux, _, _ := setupNodesHTTP(t)

	// 1. Non-admin POST /api/v1/nodes -> 403 Forbidden + no-store
	rec := doJSONReq(mux, http.MethodPost, "/api/v1/nodes", "viewer", nodes.EnrollNodeRequest{
		Name:    "worker-01",
		Address: "10.0.0.10:9443",
		Role:    nodes.RoleBoth,
	})
	assertProblem(t, rec, http.StatusForbidden, "non-admin POST /api/v1/nodes")
	assertNoStore(t, rec, "non-admin POST /api/v1/nodes")

	// 2. Admin POST /api/v1/nodes -> 201 Created + no-store + mTLS bundle
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/nodes", "admin", nodes.EnrollNodeRequest{
		Name:    "worker-01",
		Address: "10.0.0.10:9443",
		Role:    nodes.RoleBoth,
		OSInfo: nodes.OSInfo{
			Hostname: "worker-01.local",
			OSID:     "ubuntu",
			Arch:     "amd64",
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin POST /api/v1/nodes = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "admin POST /api/v1/nodes")

	var bundle nodes.EnrollmentBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("unmarshal EnrollmentBundle: %v", err)
	}
	if bundle.Node.ID == "" || bundle.Node.Name != "worker-01" || bundle.Node.Status != nodes.StatusPending {
		t.Fatalf("unexpected enrolled node: %+v", bundle.Node)
	}
	if !strings.Contains(bundle.CertPEM, "BEGIN CERTIFICATE") ||
		!strings.Contains(bundle.KeyPEM, "BEGIN PRIVATE KEY") ||
		!strings.Contains(bundle.CACertPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("expected PEM cert, key, and CA cert in enrollment bundle")
	}
	nodeID := bundle.Node.ID

	// 3. Duplicate enrollment -> 409 Conflict + no-store
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/nodes", "admin", nodes.EnrollNodeRequest{
		Name:    "worker-01",
		Address: "10.0.0.11:9443",
		Role:    nodes.RoleRuntime,
	})
	assertProblem(t, rec, http.StatusConflict, "duplicate POST /api/v1/nodes")
	assertNoStore(t, rec, "duplicate POST /api/v1/nodes")

	// 4. GET /api/v1/nodes (non-admin authenticated user allowed) -> 200 OK
	rec = doJSONReq(mux, http.MethodGet, "/api/v1/nodes", "viewer", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Nodes []nodes.NodeInfo `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list nodes: %v", err)
	}
	if len(listResp.Nodes) != 1 || listResp.Nodes[0].ID != nodeID {
		t.Fatalf("unexpected list nodes response: %+v", listResp.Nodes)
	}

	// 5. GET /api/v1/nodes/{id} -> 200 OK
	rec = doJSONReq(mux, http.MethodGet, "/api/v1/nodes/"+nodeID, "viewer", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes/{id} = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var gotNode nodes.NodeInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &gotNode); err != nil {
		t.Fatalf("unmarshal node: %v", err)
	}
	if gotNode.ID != nodeID || gotNode.Name != "worker-01" {
		t.Fatalf("unexpected node: %+v", gotNode)
	}

	// 6. Non-admin DELETE /api/v1/nodes/{id} -> 403 Forbidden
	rec = doJSONReq(mux, http.MethodDelete, "/api/v1/nodes/"+nodeID, "viewer", nil)
	assertProblem(t, rec, http.StatusForbidden, "non-admin DELETE /api/v1/nodes/{id}")

	// 7. Admin DELETE /api/v1/nodes/{id} -> 204 No Content
	rec = doJSONReq(mux, http.MethodDelete, "/api/v1/nodes/"+nodeID, "admin", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("admin DELETE /api/v1/nodes/{id} = %d, want 204: %s", rec.Code, rec.Body.String())
	}

	// 8. Subsequent GET -> 404 Not Found
	rec = doJSONReq(mux, http.MethodGet, "/api/v1/nodes/"+nodeID, "admin", nil)
	assertProblem(t, rec, http.StatusNotFound, "GET deleted node")
}

func TestNodesHTTPHeartbeatAndDriftRoutes(t *testing.T) {
	mux, svc, _ := setupNodesHTTP(t)
	ctx := context.Background()

	bundle, err := svc.EnrollNode(ctx, "admin", nodes.EnrollNodeRequest{
		Name:    "edge-01",
		Address: "10.0.1.5:9443",
		Role:    nodes.RoleRuntime,
	})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	nodeID := bundle.Node.ID

	// Non-admin heartbeat -> 403 + no-store
	rec := doJSONReq(mux, http.MethodPost, "/api/v1/nodes/"+nodeID+"/heartbeat", "viewer", nodes.HeartbeatRequest{
		Status: nodes.StatusOnline,
	})
	assertProblem(t, rec, http.StatusForbidden, "non-admin heartbeat")
	assertNoStore(t, rec, "non-admin heartbeat")

	// Mismatched mTLS CN heartbeat -> 403 + no-store
	rec = doMTLSReq(mux, http.MethodPost, "/api/v1/nodes/"+nodeID+"/heartbeat", "node_other", nodes.HeartbeatRequest{
		Status: nodes.StatusOnline,
	})
	assertProblem(t, rec, http.StatusForbidden, "mTLS mismatch heartbeat")
	assertNoStore(t, rec, "mTLS mismatch heartbeat")

	// Matching mTLS CN heartbeat -> 200 OK + no-store
	hbTime := time.Now().UTC().Truncate(time.Second)
	rec = doMTLSReq(mux, http.MethodPost, "/api/v1/nodes/"+nodeID+"/heartbeat", nodeID, nodes.HeartbeatRequest{
		Status:    nodes.StatusOnline,
		Timestamp: hbTime,
		OSInfo: nodes.OSInfo{
			Hostname:      "edge-01.internal",
			OSID:          "debian",
			OSVersionID:   "12",
			Arch:          "amd64",
			KernelVersion: "6.8.0",
			CPUCores:      8,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("mTLS heartbeat = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "mTLS heartbeat")
	var updated nodes.NodeInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("unmarshal heartbeat response: %v", err)
	}
	if updated.Status != nodes.StatusOnline || updated.OSInfo.CPUCores != 8 || !updated.LastHeartbeatAt.Equal(hbTime) {
		t.Fatalf("unexpected updated node: %+v", updated)
	}

	// Admin heartbeat -> 200 OK + no-store
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/nodes/"+nodeID+"/heartbeat", "admin", nodes.HeartbeatRequest{
		Status: nodes.StatusDegraded,
		OSInfo: updated.OSInfo,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin heartbeat = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "admin heartbeat")

	// Non-admin POST drift -> 403 + no-store
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/nodes/"+nodeID+"/drift", "viewer", nodes.RecordDriftRequest{
		Drifted: true,
	})
	assertProblem(t, rec, http.StatusForbidden, "non-admin POST drift")
	assertNoStore(t, rec, "non-admin POST drift")

	// Mismatched mTLS POST drift -> 403 + no-store
	rec = doMTLSReq(mux, http.MethodPost, "/api/v1/nodes/"+nodeID+"/drift", "node_wrong", nodes.RecordDriftRequest{
		Drifted: true,
	})
	assertProblem(t, rec, http.StatusForbidden, "mTLS mismatch POST drift")
	assertNoStore(t, rec, "mTLS mismatch POST drift")

	// Matching mTLS POST drift -> 201 Created + no-store
	rec = doMTLSReq(mux, http.MethodPost, "/api/v1/nodes/"+nodeID+"/drift", nodeID, nodes.RecordDriftRequest{
		AppID:   "app-123",
		Drifted: true,
		Items: []nodes.DriftItem{
			{
				AssetType:     "nginx_vhost",
				Path:          "/etc/nginx/sites-enabled/app-123.conf",
				DriftKind:     nodes.DriftKindChecksumMismatch,
				ExpectedValue: "sha256:aaa",
				ActualValue:   "sha256:bbb",
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("mTLS POST drift = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "mTLS POST drift")
	var report nodes.DriftReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal drift report: %v", err)
	}
	if report.ID == "" || report.NodeID != nodeID || !report.Drifted || len(report.Items) != 1 {
		t.Fatalf("unexpected drift report: %+v", report)
	}

	// Non-admin GET drift -> 403 + no-store
	rec = doJSONReq(mux, http.MethodGet, "/api/v1/nodes/"+nodeID+"/drift", "viewer", nil)
	assertProblem(t, rec, http.StatusForbidden, "non-admin GET drift")
	assertNoStore(t, rec, "non-admin GET drift")

	// Admin GET drift -> 200 OK + no-store
	rec = doJSONReq(mux, http.MethodGet, "/api/v1/nodes/"+nodeID+"/drift", "admin", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET drift = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "admin GET drift")
	var driftList struct {
		Reports []nodes.DriftReport `json:"reports"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &driftList); err != nil {
		t.Fatalf("unmarshal drift list: %v", err)
	}
	if len(driftList.Reports) != 1 || driftList.Reports[0].ID != report.ID {
		t.Fatalf("unexpected drift reports: %+v", driftList.Reports)
	}
}

func TestNodesHTTPUnknownNode404AndBadRequests400(t *testing.T) {
	mux, svc, _ := setupNodesHTTP(t)
	ctx := context.Background()

	bundle, err := svc.EnrollNode(ctx, "admin", nodes.EnrollNodeRequest{
		Name:    "valid-node",
		Address: "10.0.2.1:9443",
		Role:    nodes.RoleBuild,
	})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	nodeID := bundle.Node.ID

	// Unknown node -> 404 Not Found across all node-scoped endpoints
	notFoundCases := []struct {
		method  string
		path    string
		noStore bool
		body    any
	}{
		{http.MethodGet, "/api/v1/nodes/node_missing", false, nil},
		{http.MethodDelete, "/api/v1/nodes/node_missing", false, nil},
		{http.MethodPost, "/api/v1/nodes/node_missing/heartbeat", true, nodes.HeartbeatRequest{Status: nodes.StatusOnline}},
		{http.MethodPost, "/api/v1/nodes/node_missing/drift", true, nodes.RecordDriftRequest{Drifted: false}},
		{http.MethodGet, "/api/v1/nodes/node_missing/drift", true, nil},
	}
	for _, tc := range notFoundCases {
		t.Run("404 "+tc.method+" "+tc.path, func(t *testing.T) {
			rec := doJSONReq(mux, tc.method, tc.path, "admin", tc.body)
			assertProblem(t, rec, http.StatusNotFound, tc.method+" "+tc.path)
			if tc.noStore {
				assertNoStore(t, rec, "404 "+tc.method+" "+tc.path)
			}
		})
	}

	// Malformed JSON, unknown fields, trailing JSON, and domain validation errors -> 400 Bad Request
	badRequestCases := []struct {
		name    string
		method  string
		path    string
		body    any
		noStore bool
	}{
		{"malformed JSON enroll", http.MethodPost, "/api/v1/nodes", "{not-json", true},
		{"unknown field enroll", http.MethodPost, "/api/v1/nodes", `{"name":"n2","address":"10.0.0.2:9443","unknown_field":true}`, true},
		{"trailing JSON enroll", http.MethodPost, "/api/v1/nodes", `{"name":"n2","address":"10.0.0.2:9443"}{"extra":1}`, true},
		{"invalid node name", http.MethodPost, "/api/v1/nodes", nodes.EnrollNodeRequest{Name: "bad name!", Address: "10.0.0.2:9443"}, true},
		{"invalid node role", http.MethodPost, "/api/v1/nodes", nodes.EnrollNodeRequest{Name: "node-role", Address: "10.0.0.2:9443", Role: nodes.NodeRole("invalid")}, true},
		{"invalid node address", http.MethodPost, "/api/v1/nodes", nodes.EnrollNodeRequest{Name: "node-addr", Address: "not-an-address"}, true},
		{"malformed JSON heartbeat", http.MethodPost, "/api/v1/nodes/" + nodeID + "/heartbeat", "{bad", true},
		{"invalid heartbeat status", http.MethodPost, "/api/v1/nodes/" + nodeID + "/heartbeat", nodes.HeartbeatRequest{Status: nodes.NodeStatus("exploding")}, true},
		{"malformed JSON drift", http.MethodPost, "/api/v1/nodes/" + nodeID + "/drift", "{bad", true},
		{"invalid drift item", http.MethodPost, "/api/v1/nodes/" + nodeID + "/drift", nodes.RecordDriftRequest{
			Drifted: true,
			Items:   []nodes.DriftItem{{AssetType: "unit", Path: "/etc/systemd/system/x.service", DriftKind: nodes.DriftKind("UNKNOWN")}},
		}, true},
	}

	for _, tc := range badRequestCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSONReq(mux, tc.method, tc.path, "admin", tc.body)
			assertProblem(t, rec, http.StatusBadRequest, tc.name)
			if tc.noStore {
				assertNoStore(t, rec, tc.name)
			}
		})
	}
}

func TestNodesHTTPInternalError500(t *testing.T) {
	ca, err := nodes.GenerateCA(nodes.CAConfig{})
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	repo := &failingRepo{
		Repository: nodes.NewMemoryRepository(),
		listErr:    errors.New("db connection dropped"),
	}
	authz := nodes.AuthorizerFunc(func(_ context.Context, userID, perm string) (bool, error) {
		return userID == "admin" && perm == nodes.PermissionNodesManage, nil
	})
	svc, err := nodes.NewService(repo, authz, ca)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mux := http.NewServeMux()
	nodeshttp.RegisterRoutes(mux, svc)

	rec := doJSONReq(mux, http.MethodGet, "/api/v1/nodes", "admin", nil)
	assertProblem(t, rec, http.StatusInternalServerError, "GET /api/v1/nodes repo failure")
}
