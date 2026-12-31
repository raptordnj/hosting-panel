package nodes_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	nodeshttp "github.com/hosting-panel/hosting-panel/internal/modules/nodes/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type stubAgentServer struct {
	agentv1.UnimplementedNodeAgentServiceServer
	hostname string
}

func (s *stubAgentServer) GetHostInfo(ctx context.Context, req *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	return &agentv1.GetHostInfoResponse{
		Hostname:     s.hostname,
		OsId:         "ubuntu",
		OsVersionId:  "24.04",
		Arch:         "amd64",
		AgentVersion: "0.1.0-test",
	}, nil
}

func newTestAuthorizer(admins ...string) nodes.Authorizer {
	adminSet := make(map[string]struct{}, len(admins))
	for _, id := range admins {
		adminSet[id] = struct{}{}
	}
	return nodes.AuthorizerFunc(func(ctx context.Context, userID string, permission string) (bool, error) {
		if permission != nodes.PermissionNodesManage {
			return false, nil
		}
		_, ok := adminSet[userID]
		return ok, nil
	})
}

func newTestService(t *testing.T, admins ...string) (*nodes.Service, *nodes.InternalCA, *nodes.MemoryRepository) {
	t.Helper()
	ca, err := nodes.GenerateCA(nodes.CAConfig{
		CommonName:          "Test Platform Root CA",
		Organization:        "Hoist Panel Test",
		Validity:            24 * time.Hour,
		DefaultLeafValidity: 12 * time.Hour,
	})
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	repo := nodes.NewMemoryRepository()
	svc, err := nodes.NewService(repo, newTestAuthorizer(admins...), ca)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, ca, repo
}

func TestEnrollNodeMintsValidMTLSCertAndEnforcesGlobalAdmin(t *testing.T) {
	ctx := context.Background()
	svc, ca, _ := newTestService(t, "admin-1")

	// Non-admin (e.g. zone_cascade user) and empty user must be rejected fail-closed.
	for _, actor := range []string{"", "zone-cascade-user"} {
		_, err := svc.EnrollNode(ctx, actor, nodes.EnrollNodeRequest{
			Name:    "node-unauth",
			Address: "node-unauth.internal:9443",
			Role:    nodes.RoleBoth,
		})
		if !errors.Is(err, nodes.ErrForbidden) {
			t.Fatalf("actor=%q: expected ErrForbidden, got %v", actor, err)
		}
	}

	// Ensure nothing was persisted on forbidden attempts.
	existing, err := svc.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(existing) != 0 {
		t.Fatalf("expected 0 nodes after forbidden attempts, got %d", len(existing))
	}

	// Global admin enrollment must succeed and mint a valid CA-signed mTLS leaf certificate.
	bundle, err := svc.EnrollNode(ctx, "admin-1", nodes.EnrollNodeRequest{
		Name:        "edge-node-01",
		Address:     "10.20.30.40:9443",
		Role:        nodes.RoleRuntime,
		DNSNames:    []string{"edge-node-01.internal"},
		IPAddresses: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("EnrollNode(admin): %v", err)
	}
	if bundle.Node.ID == "" {
		t.Fatal("expected generated node ID")
	}
	if bundle.Node.Role != nodes.RoleRuntime {
		t.Fatalf("expected role %q, got %q", nodes.RoleRuntime, bundle.Node.Role)
	}
	if bundle.CertPEM == "" || bundle.KeyPEM == "" || bundle.CACertPEM == "" {
		t.Fatal("expected non-empty cert, key, and CA PEM in EnrollmentBundle")
	}
	if bundle.SerialNumber == "" || bundle.Fingerprint == "" {
		t.Fatal("expected non-empty SerialNumber and Fingerprint")
	}

	// Verify keypair matches and parses cleanly.
	if _, err := tls.X509KeyPair([]byte(bundle.CertPEM), []byte(bundle.KeyPEM)); err != nil {
		t.Fatalf("tls.X509KeyPair failed: %v", err)
	}

	// Parse leaf cert and validate against CA pool for both ServerAuth and ClientAuth + SANs.
	block, _ := pem.Decode([]byte(bundle.CertPEM))
	if block == nil {
		t.Fatal("failed to decode leaf CertPEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if leaf.IsCA {
		t.Fatal("leaf certificate must not have IsCA=true")
	}

	caPool := ca.CertPool()
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     caPool,
		DNSName:   "edge-node-01.internal",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf.Verify(ServerAuth, DNS SAN) failed: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     caPool,
		DNSName:   "10.20.30.40",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("leaf.Verify(ClientAuth, IP SAN) failed: %v", err)
	}

	// Non-admin must also be blocked from deleting the node.
	if err := svc.DeleteNode(ctx, "zone-cascade-user", bundle.Node.ID); !errors.Is(err, nodes.ErrForbidden) {
		t.Fatalf("DeleteNode(non-admin): expected ErrForbidden, got %v", err)
	}
	if err := svc.DeleteNode(ctx, "admin-1", bundle.Node.ID); err != nil {
		t.Fatalf("DeleteNode(admin): %v", err)
	}
	if _, err := svc.GetNode(ctx, bundle.Node.ID); !errors.Is(err, nodes.ErrNotFound) {
		t.Fatalf("GetNode after delete: expected ErrNotFound, got %v", err)
	}
}

func TestRecordAndListDriftReports(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t, "admin-1")

	bundle, err := svc.EnrollNode(ctx, "admin-1", nodes.EnrollNodeRequest{
		Name:    "drift-node-01",
		Address: "unix:///run/hosting-panel/agent.sock",
		Role:    nodes.RoleBoth,
	})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}

	t1 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(5 * time.Minute)

	first, err := svc.RecordDrift(ctx, bundle.Node.ID, nodes.RecordDriftRequest{
		AppID:   "app-123",
		Drifted: true,
		Items: []nodes.DriftItem{
			{
				AssetType:     "nginx_site",
				Path:          "/etc/nginx/conf.d/platform-managed/app-123.conf",
				DriftKind:     nodes.DriftKindChecksumMismatch,
				ExpectedValue: "sha256:aaa",
				ActualValue:   "sha256:bbb",
				Detail:        "file manually modified",
			},
			{
				AssetType:     "secrets_env",
				Path:          "/etc/platform/secrets/app-123.env",
				DriftKind:     nodes.DriftKindPermissionDrift,
				ExpectedValue: "0640",
				ActualValue:   "0644",
				Detail:        "world-readable mode detected",
			},
		},
		CheckedAt: t1,
	})
	if err != nil {
		t.Fatalf("RecordDrift(first): %v", err)
	}
	if !first.Drifted || len(first.Items) != 2 || first.ID == "" {
		t.Fatalf("unexpected first drift report: %+v", first)
	}

	second, err := svc.RecordDrift(ctx, bundle.Node.ID, nodes.RecordDriftRequest{
		AppID:     "app-123",
		Drifted:   false,
		CheckedAt: t2,
	})
	if err != nil {
		t.Fatalf("RecordDrift(second): %v", err)
	}
	if second.Drifted || len(second.Items) != 0 {
		t.Fatalf("unexpected second drift report: %+v", second)
	}

	// Non-admin must not be able to list drift reports.
	if _, err := svc.ListDriftReports(ctx, "zone-user", bundle.Node.ID); !errors.Is(err, nodes.ErrForbidden) {
		t.Fatalf("ListDriftReports(non-admin): expected ErrForbidden, got %v", err)
	}

	reports, err := svc.ListDriftReports(ctx, "admin-1", bundle.Node.ID)
	if err != nil {
		t.Fatalf("ListDriftReports(admin): %v", err)
	}
	if len(reports) != 2 {
		t.Fatalf("expected 2 drift reports, got %d", len(reports))
	}
	// Newest report first.
	if reports[0].ID != second.ID || reports[1].ID != first.ID {
		t.Fatalf("expected newest report first: got [%s, %s], want [%s, %s]", reports[0].ID, reports[1].ID, second.ID, first.ID)
	}

	// Verify defensive immutability of returned Items slice.
	reports[1].Items[0].Path = "MUTATED"
	reportsAgain, err := svc.ListDriftReports(ctx, "admin-1", bundle.Node.ID)
	if err != nil {
		t.Fatalf("ListDriftReports(again): %v", err)
	}
	if reportsAgain[1].Items[0].Path == "MUTATED" {
		t.Fatal("mutating returned DriftReport.Items leaked into stored state")
	}

	// Reject unknown node or invalid DriftKind.
	if _, err := svc.RecordDrift(ctx, "missing-node", nodes.RecordDriftRequest{}); !errors.Is(err, nodes.ErrNotFound) {
		t.Fatalf("RecordDrift(missing): expected ErrNotFound, got %v", err)
	}
	if _, err := svc.RecordDrift(ctx, bundle.Node.ID, nodes.RecordDriftRequest{
		Drifted: true,
		Items: []nodes.DriftItem{{
			AssetType: "nginx_site",
			Path:      "/etc/nginx/site.conf",
			DriftKind: nodes.DriftKind("BOGUS"),
		}},
	}); !errors.Is(err, nodes.ErrInvalidInput) {
		t.Fatalf("RecordDrift(invalid kind): expected ErrInvalidInput, got %v", err)
	}
}

func TestNodeRoleValidation(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t, "admin-1")

	validRoles := []nodes.NodeRole{nodes.RoleBuild, nodes.RoleRuntime, nodes.RoleBoth}
	for _, r := range validRoles {
		if !r.Valid() {
			t.Fatalf("expected role %q to be valid", r)
		}
		if err := nodes.ValidateRole(r); err != nil {
			t.Fatalf("ValidateRole(%q): unexpected error %v", r, err)
		}
		bundle, err := svc.EnrollNode(ctx, "admin-1", nodes.EnrollNodeRequest{
			Name:    "node-" + string(r),
			Address: "unix:///run/hosting-panel/" + string(r) + ".sock",
			Role:    r,
		})
		if err != nil {
			t.Fatalf("EnrollNode(role=%q): %v", r, err)
		}
		if bundle.Node.Role != r {
			t.Fatalf("expected stored role %q, got %q", r, bundle.Node.Role)
		}
	}

	// Empty role defaults to RoleBoth on EnrollNode, while ValidateRole("") fails closed.
	if nodes.NodeRole("").Valid() {
		t.Fatal("empty NodeRole must not be Valid()")
	}
	if err := nodes.ValidateRole(""); !errors.Is(err, nodes.ErrInvalidRole) {
		t.Fatalf("ValidateRole(''): expected ErrInvalidRole, got %v", err)
	}
	defaultBundle, err := svc.EnrollNode(ctx, "admin-1", nodes.EnrollNodeRequest{
		Name:    "node-default-role",
		Address: "unix:///run/hosting-panel/default.sock",
	})
	if err != nil {
		t.Fatalf("EnrollNode(default role): %v", err)
	}
	if defaultBundle.Node.Role != nodes.RoleBoth {
		t.Fatalf("expected default role %q, got %q", nodes.RoleBoth, defaultBundle.Node.Role)
	}

	invalidRoles := []nodes.NodeRole{"worker", "admin", "BOTH", "build;rm", "runtime\n"}
	for _, r := range invalidRoles {
		if r.Valid() {
			t.Fatalf("expected role %q to be invalid", r)
		}
		if err := nodes.ValidateRole(r); !errors.Is(err, nodes.ErrInvalidRole) {
			t.Fatalf("ValidateRole(%q): expected ErrInvalidRole, got %v", r, err)
		}
		_, err := svc.EnrollNode(ctx, "admin-1", nodes.EnrollNodeRequest{
			Name:    "node-bad-role",
			Address: "10.0.0.10:9443",
			Role:    r,
		})
		if !errors.Is(err, nodes.ErrInvalidRole) {
			t.Fatalf("EnrollNode(role=%q): expected ErrInvalidRole, got %v", r, err)
		}
	}
}

func TestCAGenerateLoadAndValidation(t *testing.T) {
	ca, err := nodes.GenerateCA(nodes.CAConfig{
		CommonName: "Platform CA",
		Validity:   48 * time.Hour,
	})
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	loaded, err := nodes.LoadCA([]byte(ca.CertPEM()), []byte(ca.KeyPEM()))
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}

	minted, err := loaded.MintNodeCert(nodes.MintCertRequest{
		CommonName:  "node-loaded-01",
		DNSNames:    []string{"node-loaded-01.local"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		Validity:    time.Hour,
	})
	if err != nil {
		t.Fatalf("MintNodeCert from loaded CA: %v", err)
	}

	block, _ := pem.Decode([]byte(minted.CertPEM))
	if block == nil {
		t.Fatal("failed to decode minted cert")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     ca.CertPool(),
		DNSName:   "node-loaded-01.local",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf minted by loaded CA failed verification against original CA: %v", err)
	}

	// Reject passing leaf cert as CA.
	if _, err := nodes.LoadCA([]byte(minted.CertPEM), []byte(minted.KeyPEM)); !errors.Is(err, nodes.ErrInvalidCA) {
		t.Fatalf("LoadCA with leaf cert: expected ErrInvalidCA, got %v", err)
	}
	// Reject mismatched key.
	if _, err := nodes.LoadCA([]byte(ca.CertPEM()), []byte(minted.KeyPEM)); !errors.Is(err, nodes.ErrInvalidCA) {
		t.Fatalf("LoadCA with mismatched key: expected ErrInvalidCA, got %v", err)
	}
}

func TestGRPCAgentDialerUnixSocketAndMTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("unix domain socket", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "agent.sock")
		lis, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		defer lis.Close()

		srv := grpc.NewServer()
		agentv1.RegisterNodeAgentServiceServer(srv, &stubAgentServer{hostname: "local-unix-node"})
		go func() { _ = srv.Serve(lis) }()
		defer srv.Stop()

		dialer, err := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{})
		if err != nil {
			t.Fatalf("NewGRPCAgentDialer: %v", err)
		}
		client, cleanup, err := dialer.Dial(ctx, nodes.NodeInfo{
			ID:      "node-unix",
			Address: "unix://" + sockPath,
		})
		if err != nil {
			t.Fatalf("Dial(unix): %v", err)
		}
		defer func() { _ = cleanup() }()

		resp, err := client.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
		if err != nil {
			t.Fatalf("GetHostInfo(unix): %v", err)
		}
		if resp.GetHostname() != "local-unix-node" {
			t.Fatalf("expected hostname local-unix-node, got %q", resp.GetHostname())
		}

		// Second Dial to the same unix node reuses the pooled connection cleanly; Close tears it down.
		client2, cleanup2, err := dialer.Dial(ctx, nodes.NodeInfo{
			ID:      "node-unix",
			Address: "unix://" + sockPath,
		})
		if err != nil {
			t.Fatalf("second Dial(unix): %v", err)
		}
		defer func() { _ = cleanup2() }()
		if dialer.PoolSize() != 1 {
			t.Fatalf("expected pooled connection reuse (PoolSize=1), got %d", dialer.PoolSize())
		}
		if resp2, err := client2.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{}); err != nil || resp2.GetHostname() != "local-unix-node" {
			t.Fatalf("second GetHostInfo(unix) failed: resp=%+v err=%v", resp2, err)
		}
		if err := dialer.Close(); err != nil {
			t.Fatalf("dialer.Close: %v", err)
		}
		if dialer.PoolSize() != 0 {
			t.Fatalf("expected PoolSize=0 after Close, got %d", dialer.PoolSize())
		}
	})

	t.Run("mTLS TCP verifies server cert and presents client cert", func(t *testing.T) {
		ca, err := nodes.GenerateCA(nodes.CAConfig{CommonName: "Cluster CA", Validity: 24 * time.Hour})
		if err != nil {
			t.Fatalf("GenerateCA: %v", err)
		}
		otherCA, err := nodes.GenerateCA(nodes.CAConfig{CommonName: "Untrusted CA", Validity: 24 * time.Hour})
		if err != nil {
			t.Fatalf("GenerateCA(other): %v", err)
		}

		serverMinted, err := ca.MintNodeCert(nodes.MintCertRequest{
			CommonName:  "node-remote-01",
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			Validity:    time.Hour,
		})
		if err != nil {
			t.Fatalf("MintNodeCert(server): %v", err)
		}
		serverCert, err := tls.X509KeyPair([]byte(serverMinted.CertPEM), []byte(serverMinted.KeyPEM))
		if err != nil {
			t.Fatalf("X509KeyPair(server): %v", err)
		}

		clientMinted, err := ca.MintNodeCert(nodes.MintCertRequest{
			CommonName: "panel-server-control-plane",
			Validity:   time.Hour,
		})
		if err != nil {
			t.Fatalf("MintNodeCert(client): %v", err)
		}

		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		defer lis.Close()

		srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{serverCert},
			ClientCAs:    ca.CertPool(),
			ClientAuth:   tls.RequireAndVerifyClientCert,
		})))
		agentv1.RegisterNodeAgentServiceServer(srv, &stubAgentServer{hostname: "remote-mtls-node"})
		go func() { _ = srv.Serve(lis) }()
		defer srv.Stop()

		// Valid mTLS dialer succeeds.
		validDialer, err := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{
			CACertPEM:     []byte(ca.CertPEM()),
			ClientCertPEM: []byte(clientMinted.CertPEM),
			ClientKeyPEM:  []byte(clientMinted.KeyPEM),
		})
		if err != nil {
			t.Fatalf("NewGRPCAgentDialer(valid): %v", err)
		}
		client, cleanup, err := validDialer.Dial(ctx, nodes.NodeInfo{
			ID:      "node-remote-01",
			Address: lis.Addr().String(),
		})
		if err != nil {
			t.Fatalf("Dial(mTLS): %v", err)
		}
		defer func() { _ = cleanup() }()

		resp, err := client.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
		if err != nil {
			t.Fatalf("GetHostInfo(mTLS): %v", err)
		}
		if resp.GetHostname() != "remote-mtls-node" {
			t.Fatalf("expected hostname remote-mtls-node, got %q", resp.GetHostname())
		}

		// Dialer with untrusted CA must fail TLS verification.
		untrustedClient, err := otherCA.MintNodeCert(nodes.MintCertRequest{CommonName: "rogue", Validity: time.Hour})
		if err != nil {
			t.Fatalf("MintNodeCert(rogue): %v", err)
		}
		badDialer, err := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{
			CACertPEM:     []byte(otherCA.CertPEM()),
			ClientCertPEM: []byte(untrustedClient.CertPEM),
			ClientKeyPEM:  []byte(untrustedClient.KeyPEM),
		})
		if err != nil {
			t.Fatalf("NewGRPCAgentDialer(bad): %v", err)
		}
		badClient, badCleanup, err := badDialer.Dial(ctx, nodes.NodeInfo{
			ID:      "node-remote-01",
			Address: lis.Addr().String(),
		})
		if err == nil {
			defer func() { _ = badCleanup() }()
			callCtx, callCancel := context.WithTimeout(ctx, 2*time.Second)
			defer callCancel()
			if _, rpcErr := badClient.GetHostInfo(callCtx, &agentv1.GetHostInfoRequest{}); rpcErr == nil {
				t.Fatal("expected mTLS RPC with untrusted CA/client cert to fail, but succeeded")
			}
		}

		// Dialer with valid CA but client cert signed by untrusted CA must be rejected by server mTLS check.
		rogueClientDialer, err := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{
			CACertPEM:     []byte(ca.CertPEM()),
			ClientCertPEM: []byte(untrustedClient.CertPEM),
			ClientKeyPEM:  []byte(untrustedClient.KeyPEM),
		})
		if err != nil {
			t.Fatalf("NewGRPCAgentDialer(rogue client): %v", err)
		}
		rogueClient, rogueCleanup, err := rogueClientDialer.Dial(ctx, nodes.NodeInfo{
			ID:      "node-remote-01",
			Address: lis.Addr().String(),
		})
		if err == nil {
			defer func() { _ = rogueCleanup() }()
			callCtx, callCancel := context.WithTimeout(ctx, 2*time.Second)
			defer callCancel()
			if _, rpcErr := rogueClient.GetHostInfo(callCtx, &agentv1.GetHostInfoRequest{}); rpcErr == nil {
				t.Fatal("expected server to reject client cert signed by untrusted CA, but succeeded")
			}
		}

		// Dialer with no mTLS creds must fail closed on TCP address.
		unixOnlyDialer, err := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{})
		if err != nil {
			t.Fatalf("NewGRPCAgentDialer(unix-only): %v", err)
		}
		if _, _, err := unixOnlyDialer.Dial(ctx, nodes.NodeInfo{ID: "n1", Address: lis.Addr().String()}); err == nil {
			t.Fatal("expected unix-only dialer to reject TCP mTLS address")
		}
	})

	t.Run("rejects unsafe addresses", func(t *testing.T) {
		dialer, _ := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{})
		for _, bad := range []string{"", "unix:///tmp/../etc/passwd", "unix://relative/path.sock", "host-no-port", "127.0.0.1:9443\n"} {
			if _, _, err := dialer.Dial(ctx, nodes.NodeInfo{ID: "n", Address: bad}); !errors.Is(err, nodes.ErrInvalidAddress) {
				t.Fatalf("address=%q: expected ErrInvalidAddress, got %v", bad, err)
			}
		}
	})
}

func TestHeartbeatUpdatesNodeStatusAndOSInfo(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t, "admin-1")

	bundle, err := svc.EnrollNode(ctx, "admin-1", nodes.EnrollNodeRequest{
		Name:    "hb-node-01",
		Address: "10.0.0.5:9443",
		Role:    nodes.RoleBoth,
	})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	if bundle.Node.Status != nodes.StatusPending {
		t.Fatalf("expected initial status %q, got %q", nodes.StatusPending, bundle.Node.Status)
	}

	hbTime := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	updated, err := svc.RecordHeartbeat(ctx, bundle.Node.ID, nodes.HeartbeatRequest{
		OSInfo: nodes.OSInfo{
			Hostname:         "hb-node-01.prod",
			OSID:             "ubuntu",
			OSVersionID:      "24.04",
			Arch:             "amd64",
			CPUCores:         8,
			MemoryTotalBytes: 16 << 30,
			AgentVersion:     "1.0.0",
		},
		Timestamp: hbTime,
	})
	if err != nil {
		t.Fatalf("RecordHeartbeat: %v", err)
	}
	if updated.Status != nodes.StatusOnline {
		t.Fatalf("expected status %q, got %q", nodes.StatusOnline, updated.Status)
	}
	if updated.OSInfo.Hostname != "hb-node-01.prod" || updated.OSInfo.CPUCores != 8 {
		t.Fatalf("unexpected OSInfo: %+v", updated.OSInfo)
	}
	if !updated.LastHeartbeatAt.Equal(hbTime) {
		t.Fatalf("expected LastHeartbeatAt=%v, got %v", hbTime, updated.LastHeartbeatAt)
	}
}

func TestHTTPHandlersRoutesAuthAndNoStore(t *testing.T) {
	svc, _, _ := newTestService(t, "admin-1")
	mux := http.NewServeMux()
	nodeshttp.RegisterRoutes(mux, svc)

	doReq := func(method, path string, body any, principal *httpkit.Principal) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if principal != nil {
			req = req.WithContext(httpkit.WithPrincipal(req.Context(), *principal))
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}

	admin := &httpkit.Principal{UserID: "admin-1", Email: "admin@example.com"}
	tenant := &httpkit.Principal{UserID: "tenant-1", Email: "tenant@example.com"}

	// Unauthenticated requests fail with 401.
	rr := doReq(http.MethodGet, "/api/v1/nodes", nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/nodes unauth: expected 401, got %d", rr.Code)
	}

	// Non-admin POST /api/v1/nodes returns 403 Problem Details.
	rr = doReq(http.MethodPost, "/api/v1/nodes", map[string]any{
		"name":    "node-http-1",
		"address": "10.0.1.10:9443",
		"role":    "both",
	}, tenant)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("POST /api/v1/nodes non-admin: expected 403, got %d (%s)", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("expected application/problem+json, got %q", ct)
	}

	// Admin POST /api/v1/nodes succeeds with 201 and strict Cache-Control: no-store.
	rr = doReq(http.MethodPost, "/api/v1/nodes", map[string]any{
		"name":    "node-http-1",
		"address": "10.0.1.10:9443",
		"role":    "runtime",
	}, admin)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/nodes admin: expected 201, got %d (%s)", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("expected no-store header on enrollment bundle, got %q", cc)
	}
	var enrolled nodes.EnrollmentBundle
	if err := json.Unmarshal(rr.Body.Bytes(), &enrolled); err != nil {
		t.Fatalf("unmarshal enrollment bundle: %v", err)
	}
	nodeID := enrolled.Node.ID

	// GET /api/v1/nodes lists the enrolled node.
	rr = doReq(http.MethodGet, "/api/v1/nodes", nil, admin)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes: expected 200, got %d", rr.Code)
	}

	// GET /api/v1/nodes/{id} returns node; unknown ID returns 404.
	rr = doReq(http.MethodGet, "/api/v1/nodes/"+nodeID, nil, admin)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes/{id}: expected 200, got %d", rr.Code)
	}
	rr = doReq(http.MethodGet, "/api/v1/nodes/node_doesnotexist", nil, admin)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET /api/v1/nodes/missing: expected 404, got %d", rr.Code)
	}

	// Non-admin POST /heartbeat and POST /drift fail closed with 403.
	rr = doReq(http.MethodPost, "/api/v1/nodes/"+nodeID+"/heartbeat", map[string]any{}, tenant)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("POST /heartbeat non-admin: expected 403, got %d", rr.Code)
	}
	rr = doReq(http.MethodPost, "/api/v1/nodes/"+nodeID+"/drift", map[string]any{}, tenant)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("POST /drift non-admin: expected 403, got %d", rr.Code)
	}

	// POST /api/v1/nodes/{id}/heartbeat updates node.
	rr = doReq(http.MethodPost, "/api/v1/nodes/"+nodeID+"/heartbeat", map[string]any{
		"os_info": map[string]any{"hostname": "node-http-1.prod", "os_id": "ubuntu"},
	}, admin)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /heartbeat: expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}

	// POST /api/v1/nodes/{id}/drift records drift.
	rr = doReq(http.MethodPost, "/api/v1/nodes/"+nodeID+"/drift", map[string]any{
		"app_id":  "app-1",
		"drifted": true,
		"items": []map[string]any{{
			"asset_type":     "nginx_site",
			"path":           "/etc/nginx/conf.d/platform-managed/app-1.conf",
			"drift_kind":     "CHECKSUM_MISMATCH",
			"expected_value": "aaa",
			"actual_value":   "bbb",
		}},
	}, admin)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /drift: expected 201, got %d (%s)", rr.Code, rr.Body.String())
	}

	// GET /api/v1/nodes/{id}/drift: forbidden for non-admin, 200 for admin.
	rr = doReq(http.MethodGet, "/api/v1/nodes/"+nodeID+"/drift", nil, tenant)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("GET /drift non-admin: expected 403, got %d", rr.Code)
	}
	rr = doReq(http.MethodGet, "/api/v1/nodes/"+nodeID+"/drift", nil, admin)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /drift admin: expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}

	// DELETE /api/v1/nodes/{id}: forbidden for non-admin, 204 for admin.
	rr = doReq(http.MethodDelete, "/api/v1/nodes/"+nodeID, nil, tenant)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("DELETE /nodes/{id} non-admin: expected 403, got %d", rr.Code)
	}
	rr = doReq(http.MethodDelete, "/api/v1/nodes/"+nodeID, nil, admin)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("DELETE /nodes/{id} admin: expected 204, got %d", rr.Code)
	}
}
