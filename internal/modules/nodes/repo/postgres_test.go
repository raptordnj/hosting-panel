package repo_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	nodesrepo "github.com/hosting-panel/hosting-panel/internal/modules/nodes/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for real PostgreSQL tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	startCmd := exec.Command("pg_ctl", "-D", dataDir, "-l", logFile, "-o", opts, "start")
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop")
		_ = stopCmd.Run()
	})

	dsn := "postgres://postgres@127.0.0.1:" + strconv.Itoa(port) + "/postgres?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	return pool
}

func TestNodesPostgresRepository(t *testing.T) {
	pool := startEphemeralPostgres(t)
	repo := nodesrepo.NewPostgresRepository(pool)
	ctx := context.Background()

	t.Run("NodeCRUDAndTransportMapping", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		mtlsNode := nodes.NodeInfo{
			ID:      "node-1",
			Name:    "edge-eu-1.example.com",
			Address: "10.0.1.10:9443",
			Role:    nodes.RoleRuntime,
			Status:  nodes.StatusPending,
			OSInfo: nodes.OSInfo{
				Hostname:         "edge-eu-1",
				OSID:             "ubuntu",
				OSVersionID:      "24.04",
				OSPrettyName:     "Ubuntu 24.04 LTS",
				Arch:             "amd64",
				KernelVersion:    "6.8.0-45-generic",
				SELinuxMode:      "disabled",
				CgroupVersion:    2,
				CPUCores:         16,
				MemoryTotalBytes: 34359738368,
				DiskTotalBytes:   500107862016,
				DiskFreeBytes:    320000000000,
				AgentVersion:     "0.1.0",
			},
			CertSerial:      "1001",
			CertFingerprint: "sha256:abcdef0123456789",
			CertExpiresAt:   now.Add(365 * 24 * time.Hour),
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		unixNode := nodes.NodeInfo{
			ID:        "node-local",
			Name:      "local-host",
			Address:   "unix:///run/hosting-panel/agent.sock",
			Role:      nodes.RoleBoth,
			Status:    nodes.StatusOnline,
			CreatedAt: now.Add(time.Second),
			UpdatedAt: now.Add(time.Second),
		}

		if err := repo.CreateNode(ctx, mtlsNode); err != nil {
			t.Fatalf("CreateNode(mtlsNode): %v", err)
		}
		if err := repo.CreateNode(ctx, unixNode); err != nil {
			t.Fatalf("CreateNode(unixNode): %v", err)
		}

		// Duplicate ID or Name -> ErrAlreadyExists.
		if err := repo.CreateNode(ctx, mtlsNode); !errors.Is(err, nodes.ErrAlreadyExists) {
			t.Fatalf("expected ErrAlreadyExists on duplicate node, got %v", err)
		}
		dupName := mtlsNode
		dupName.ID = "node-dup-name"
		if err := repo.CreateNode(ctx, dupName); !errors.Is(err, nodes.ErrAlreadyExists) {
			t.Fatalf("expected ErrAlreadyExists on duplicate name, got %v", err)
		}

		// Verify transport column values stored cleanly in PostgreSQL.
		var mtlsTransport, unixTransport string
		if err := pool.QueryRow(ctx, `SELECT transport FROM nodes_hosts WHERE id = $1`, mtlsNode.ID).Scan(&mtlsTransport); err != nil {
			t.Fatalf("query mtls transport: %v", err)
		}
		if err := pool.QueryRow(ctx, `SELECT transport FROM nodes_hosts WHERE id = $1`, unixNode.ID).Scan(&unixTransport); err != nil {
			t.Fatalf("query unix transport: %v", err)
		}
		if mtlsTransport != "mtls" || unixTransport != "unix" {
			t.Fatalf("unexpected transports: mtls=%q unix=%q", mtlsTransport, unixTransport)
		}

		// Round-trip GetNode & GetNodeByName (including all OSInfo & CertSerial fields).
		got, err := repo.GetNode(ctx, mtlsNode.ID)
		if err != nil {
			t.Fatalf("GetNode: %v", err)
		}
		if got != mtlsNode {
			t.Fatalf("GetNode mismatch:\ngot:  %+v\nwant: %+v", got, mtlsNode)
		}
		gotByName, err := repo.GetNodeByName(ctx, mtlsNode.Name)
		if err != nil || gotByName != mtlsNode {
			t.Fatalf("GetNodeByName mismatch: got=%+v err=%v", gotByName, err)
		}

		// ListNodes deterministic created_at ASC ordering.
		listed, err := repo.ListNodes(ctx)
		if err != nil {
			t.Fatalf("ListNodes: %v", err)
		}
		if len(listed) != 2 || listed[0].ID != mtlsNode.ID || listed[1].ID != unixNode.ID {
			t.Fatalf("unexpected ListNodes order: %+v", listed)
		}

		// UpdateNode round-trip.
		hb := now.Add(5 * time.Minute)
		mtlsNode.Status = nodes.StatusOnline
		mtlsNode.LastHeartbeatAt = hb
		mtlsNode.UpdatedAt = hb
		mtlsNode.OSInfo.DiskFreeBytes = 310000000000
		if err := repo.UpdateNode(ctx, mtlsNode); err != nil {
			t.Fatalf("UpdateNode: %v", err)
		}
		reloaded, err := repo.GetNode(ctx, mtlsNode.ID)
		if err != nil || reloaded != mtlsNode {
			t.Fatalf("UpdateNode reload mismatch:\ngot:  %+v\nwant: %+v\nerr:  %v", reloaded, mtlsNode, err)
		}

		// Missing node returns ErrNotFound.
		if _, err := repo.GetNode(ctx, "missing"); !errors.Is(err, nodes.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for missing node, got %v", err)
		}
		missingUpdate := mtlsNode
		missingUpdate.ID = "missing"
		if err := repo.UpdateNode(ctx, missingUpdate); !errors.Is(err, nodes.ErrNotFound) {
			t.Fatalf("expected ErrNotFound updating missing node, got %v", err)
		}
	})

	t.Run("DriftReportsRoundTripServiceAndCascadeDelete", func(t *testing.T) {
		ca, err := nodes.GenerateCA(nodes.CAConfig{
			CommonName: "Hosting Panel Test CA",
			Validity:   24 * time.Hour,
		})
		if err != nil {
			t.Fatalf("GenerateCA: %v", err)
		}
		authz := nodes.AuthorizerFunc(func(_ context.Context, userID, perm string) (bool, error) {
			return userID == "admin-1" && perm == nodes.PermissionNodesManage, nil
		})
		svc, err := nodes.NewService(repo, authz, ca)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}

		bundle, err := svc.EnrollNode(ctx, "admin-1", nodes.EnrollNodeRequest{
			Name:    "runtime-us-1.example.com",
			Address: "10.0.2.15:9443",
			Role:    nodes.RoleRuntime,
			OSInfo: nodes.OSInfo{
				OSID:        "rocky",
				OSVersionID: "9.4",
				Arch:        "amd64",
				SELinuxMode: "enforcing",
			},
		})
		if err != nil {
			t.Fatalf("EnrollNode: %v", err)
		}
		nodeID := bundle.Node.ID

		hbNode, err := svc.RecordHeartbeat(ctx, nodeID, nodes.HeartbeatRequest{
			Status: nodes.StatusOnline,
			OSInfo: nodes.OSInfo{
				Hostname:         "runtime-us-1",
				OSID:             "rocky",
				OSVersionID:      "9.4",
				Arch:             "amd64",
				SELinuxMode:      "enforcing",
				CgroupVersion:    2,
				CPUCores:         8,
				MemoryTotalBytes: 17179869184,
				AgentVersion:     "0.2.0",
			},
		})
		if err != nil {
			t.Fatalf("RecordHeartbeat: %v", err)
		}
		if hbNode.Status != nodes.StatusOnline || hbNode.OSInfo.CPUCores != 8 || hbNode.CertSerial != bundle.SerialNumber {
			t.Fatalf("unexpected node after heartbeat: %+v", hbNode)
		}

		// Record a drifted report with multiple items and a clean report after it.
		t1 := time.Now().UTC().Truncate(time.Microsecond)
		rep1, err := svc.RecordDrift(ctx, nodeID, nodes.RecordDriftRequest{
			AppID:   "app-123",
			Drifted: true,
			Items: []nodes.DriftItem{
				{
					AssetType:     "nginx_vhost",
					Path:          "/etc/nginx/conf.d/app-123.conf",
					DriftKind:     nodes.DriftKindChecksumMismatch,
					ExpectedValue: "sha256:aaa",
					ActualValue:   "sha256:bbb",
					Detail:        "manual edit detected",
				},
				{
					AssetType:     "systemd_unit",
					Path:          "/etc/systemd/system/hp-app-123.service",
					DriftKind:     nodes.DriftKindUnitStateDrift,
					ExpectedValue: "active",
					ActualValue:   "inactive",
				},
			},
			CheckedAt: t1,
		})
		if err != nil {
			t.Fatalf("RecordDrift(drifted): %v", err)
		}

		t2 := t1.Add(time.Minute)
		rep2, err := svc.RecordDrift(ctx, nodeID, nodes.RecordDriftRequest{
			AppID:     "app-123",
			Drifted:   false,
			CheckedAt: t2,
		})
		if err != nil {
			t.Fatalf("RecordDrift(clean): %v", err)
		}

		reports, err := svc.ListDriftReports(ctx, "admin-1", nodeID)
		if err != nil {
			t.Fatalf("ListDriftReports: %v", err)
		}
		if len(reports) != 2 {
			t.Fatalf("expected 2 drift reports, got %d", len(reports))
		}
		// Newest first (t2 before t1).
		if reports[0].ID != rep2.ID || reports[0].Drifted || len(reports[0].Items) != 0 {
			t.Fatalf("unexpected newest drift report: %+v", reports[0])
		}
		if reports[1].ID != rep1.ID || !reports[1].Drifted || reports[1].AppID != "app-123" || len(reports[1].Items) != 2 {
			t.Fatalf("unexpected drifted report: %+v", reports[1])
		}
		if reports[1].Items[0].Detail != "manual edit detected" || reports[1].Items[1].DriftKind != nodes.DriftKindUnitStateDrift {
			t.Fatalf("unexpected drift items round-trip: %+v", reports[1].Items)
		}

		// Saving or listing drift for a non-existent node -> ErrNotFound.
		if err := repo.SaveDriftReport(ctx, nodes.DriftReport{ID: "d-orphan", NodeID: "missing-node"}); !errors.Is(err, nodes.ErrNotFound) {
			t.Fatalf("expected ErrNotFound saving drift for missing node, got %v", err)
		}
		if _, err := repo.ListDriftReports(ctx, "missing-node"); !errors.Is(err, nodes.ErrNotFound) {
			t.Fatalf("expected ErrNotFound listing drift for missing node, got %v", err)
		}

		// DeleteNode cascades drift reports in PostgreSQL.
		if err := svc.DeleteNode(ctx, "admin-1", nodeID); err != nil {
			t.Fatalf("DeleteNode: %v", err)
		}
		var remaining int
		if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM nodes_drift_reports WHERE node_id = $1`, nodeID).Scan(&remaining); err != nil {
			t.Fatalf("count drift reports after delete: %v", err)
		}
		if remaining != 0 {
			t.Fatalf("expected 0 drift reports after node delete cascade, got %d", remaining)
		}
	})

	t.Run("NoCrossModuleSQLReferences", func(t *testing.T) {
		src, err := os.ReadFile("postgres.go")
		if err != nil {
			t.Fatalf("read postgres.go: %v", err)
		}
		text := string(src)
		forbidden := []string{
			"identity_", "tenancy_", "runtimes_", "apps_",
			"deployments_", "orchestrator_", "telemetry_", " JOIN ",
		}
		for _, tok := range forbidden {
			if strings.Contains(text, tok) {
				t.Fatalf("nodes/repo/postgres.go contains forbidden cross-module SQL reference %q", tok)
			}
		}
	})
}
