package nodes

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

var (
	nodeNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$`)
	dnsSANPattern   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
)

// Authorizer is the narrow consumer-defined authorization port for node management.
// In composition root wiring, it enforces global_admin / nodes:manage.
type Authorizer interface {
	HasPermission(ctx context.Context, userID string, permission string) (bool, error)
}

// AuthorizerFunc adapts a plain function to the Authorizer interface.
type AuthorizerFunc func(ctx context.Context, userID string, permission string) (bool, error)

func (f AuthorizerFunc) HasPermission(ctx context.Context, userID string, permission string) (bool, error) {
	return f(ctx, userID, permission)
}

// NodeLookup is the narrow read port exposed to sibling modules (e.g. applications, workflows).
type NodeLookup interface {
	GetNode(ctx context.Context, nodeID string) (NodeInfo, error)
}

// Service coordinates node enrollment, mTLS certificate minting, heartbeats, and drift reports.
type Service struct {
	repo  Repository
	authz Authorizer
	ca    *InternalCA
	now   func() time.Time
}

// NewService constructs a nodes Service with required dependencies.
func NewService(repo Repository, authz Authorizer, ca *InternalCA) (*Service, error) {
	if repo == nil {
		return nil, fmt.Errorf("%w: repository is required", ErrInvalidInput)
	}
	if authz == nil {
		return nil, fmt.Errorf("%w: authorizer is required", ErrInvalidInput)
	}
	if ca == nil {
		return nil, fmt.Errorf("%w: internal CA is required", ErrInvalidCA)
	}
	return &Service{
		repo:  repo,
		authz: authz,
		ca:    ca,
		now:   time.Now,
	}, nil
}

// AuthorizeManage verifies that actorUserID holds global_admin / nodes:manage permission.
func (s *Service) AuthorizeManage(ctx context.Context, actorUserID string) error {
	if strings.TrimSpace(actorUserID) == "" || s.authz == nil {
		return ErrForbidden
	}
	allowed, err := s.authz.HasPermission(ctx, actorUserID, PermissionNodesManage)
	if err != nil {
		return fmt.Errorf("nodes: authorize %s: %w", PermissionNodesManage, err)
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}

// EnrollNode validates node metadata, enforces global_admin / nodes:manage, mints an mTLS leaf
// certificate signed by the internal CA, and persists the node inventory record.
func (s *Service) EnrollNode(ctx context.Context, actorUserID string, req EnrollNodeRequest) (EnrollmentBundle, error) {
	if err := s.AuthorizeManage(ctx, actorUserID); err != nil {
		return EnrollmentBundle{}, err
	}

	name := strings.TrimSpace(req.Name)
	if !nodeNamePattern.MatchString(name) {
		return EnrollmentBundle{}, fmt.Errorf("%w: invalid node name %q", ErrInvalidInput, req.Name)
	}
	if err := ValidateNodeAddress(req.Address); err != nil {
		return EnrollmentBundle{}, err
	}

	role := req.Role
	if role == "" {
		role = RoleBoth
	}
	if err := ValidateRole(role); err != nil {
		return EnrollmentBundle{}, err
	}

	// Fail fast before minting if a node with this name already exists.
	if _, err := s.repo.GetNodeByName(ctx, name); err == nil {
		return EnrollmentBundle{}, ErrAlreadyExists
	} else if !errors.Is(err, ErrNotFound) {
		return EnrollmentBundle{}, err
	}

	dnsNames, ips, err := collectNodeSANs(name, req.Address, req.DNSNames, req.IPAddresses)
	if err != nil {
		return EnrollmentBundle{}, err
	}

	nodeID, err := generatePrefixedID("node")
	if err != nil {
		return EnrollmentBundle{}, fmt.Errorf("nodes: generate node ID: %w", err)
	}

	minted, err := s.ca.MintNodeCert(MintCertRequest{
		CommonName:  nodeID,
		DNSNames:    dnsNames,
		IPAddresses: ips,
		Validity:    req.CertValidity,
	})
	if err != nil {
		return EnrollmentBundle{}, err
	}

	now := s.now().UTC()
	node := NodeInfo{
		ID:              nodeID,
		Name:            name,
		Address:         req.Address,
		Role:            role,
		Status:          StatusPending,
		OSInfo:          req.OSInfo,
		CertSerial:      minted.SerialNumber,
		CertFingerprint: minted.Fingerprint,
		CertExpiresAt:   minted.NotAfter,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	if err := s.repo.CreateNode(ctx, node); err != nil {
		return EnrollmentBundle{}, err
	}

	return EnrollmentBundle{
		Node:         node,
		CertPEM:      minted.CertPEM,
		KeyPEM:       minted.KeyPEM,
		CACertPEM:    minted.CACertPEM,
		SerialNumber: minted.SerialNumber,
		Fingerprint:  minted.Fingerprint,
		NotBefore:    minted.NotBefore,
		NotAfter:     minted.NotAfter,
	}, nil
}

// GetNode retrieves an immutable NodeInfo snapshot by ID.
func (s *Service) GetNode(ctx context.Context, nodeID string) (NodeInfo, error) {
	if strings.TrimSpace(nodeID) == "" {
		return NodeInfo{}, fmt.Errorf("%w: node ID is required", ErrInvalidInput)
	}
	return s.repo.GetNode(ctx, nodeID)
}

// ListNodes returns all enrolled nodes ordered deterministically.
func (s *Service) ListNodes(ctx context.Context) ([]NodeInfo, error) {
	return s.repo.ListNodes(ctx)
}

// DeleteNode removes an enrolled node after enforcing global_admin / nodes:manage.
func (s *Service) DeleteNode(ctx context.Context, actorUserID string, nodeID string) error {
	if err := s.AuthorizeManage(ctx, actorUserID); err != nil {
		return err
	}
	if strings.TrimSpace(nodeID) == "" {
		return fmt.Errorf("%w: node ID is required", ErrInvalidInput)
	}
	return s.repo.DeleteNode(ctx, nodeID)
}

// RecordHeartbeat updates a node's OS telemetry, status, and last-heartbeat timestamp.
func (s *Service) RecordHeartbeat(ctx context.Context, nodeID string, req HeartbeatRequest) (NodeInfo, error) {
	if strings.TrimSpace(nodeID) == "" {
		return NodeInfo{}, fmt.Errorf("%w: node ID is required", ErrInvalidInput)
	}

	status := req.Status
	if status == "" {
		status = StatusOnline
	}
	if !status.Valid() {
		return NodeInfo{}, fmt.Errorf("%w: invalid node status %q", ErrInvalidInput, status)
	}

	node, err := s.repo.GetNode(ctx, nodeID)
	if err != nil {
		return NodeInfo{}, err
	}

	now := s.now().UTC()
	hbAt := req.Timestamp.UTC()
	if req.Timestamp.IsZero() {
		hbAt = now
	}

	node.OSInfo = req.OSInfo
	node.Status = status
	node.LastHeartbeatAt = hbAt
	node.UpdatedAt = now

	if err := s.repo.UpdateNode(ctx, node); err != nil {
		return NodeInfo{}, err
	}
	return node, nil
}

// RecordDrift validates and persists a configuration/filesystem drift report for a node.
func (s *Service) RecordDrift(ctx context.Context, nodeID string, req RecordDriftRequest) (DriftReport, error) {
	if strings.TrimSpace(nodeID) == "" {
		return DriftReport{}, fmt.Errorf("%w: node ID is required", ErrInvalidInput)
	}
	if _, err := s.repo.GetNode(ctx, nodeID); err != nil {
		return DriftReport{}, err
	}

	items := make([]DriftItem, 0, len(req.Items))
	for _, item := range req.Items {
		if strings.TrimSpace(item.AssetType) == "" || strings.TrimSpace(item.Path) == "" || !item.DriftKind.Valid() {
			return DriftReport{}, fmt.Errorf("%w: drift item requires valid asset_type, path, and drift_kind", ErrInvalidInput)
		}
		if containsUnsafeControl(item.AssetType) || containsUnsafeControl(item.Path) {
			return DriftReport{}, fmt.Errorf("%w: drift item contains control characters", ErrInvalidInput)
		}
		items = append(items, item)
	}

	reportID, err := generatePrefixedID("drift")
	if err != nil {
		return DriftReport{}, fmt.Errorf("nodes: generate drift report ID: %w", err)
	}

	now := s.now().UTC()
	checkedAt := req.CheckedAt.UTC()
	if req.CheckedAt.IsZero() {
		checkedAt = now
	}

	report := DriftReport{
		ID:         reportID,
		NodeID:     nodeID,
		AppID:      strings.TrimSpace(req.AppID),
		Drifted:    req.Drifted || len(items) > 0,
		Items:      items,
		CheckedAt:  checkedAt,
		RecordedAt: now,
	}

	if err := s.repo.SaveDriftReport(ctx, report); err != nil {
		return DriftReport{}, err
	}
	return report.Clone(), nil
}

// ListDriftReports returns persisted drift reports for a node, enforcing global_admin / nodes:manage.
func (s *Service) ListDriftReports(ctx context.Context, actorUserID string, nodeID string) ([]DriftReport, error) {
	if err := s.AuthorizeManage(ctx, actorUserID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(nodeID) == "" {
		return nil, fmt.Errorf("%w: node ID is required", ErrInvalidInput)
	}
	return s.repo.ListDriftReports(ctx, nodeID)
}

func collectNodeSANs(name, address string, extraDNS, extraIPs []string) ([]string, []net.IP, error) {
	var dnsNames []string
	var ips []net.IP

	if ip := net.ParseIP(name); ip != nil {
		ips = append(ips, ip)
	} else if dnsSANPattern.MatchString(name) {
		dnsNames = append(dnsNames, name)
	}

	if !strings.HasPrefix(address, "unix://") {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidAddress, err)
		}
		if ip := net.ParseIP(host); ip != nil {
			ips = append(ips, ip)
		} else if dnsSANPattern.MatchString(host) {
			dnsNames = append(dnsNames, host)
		} else {
			return nil, nil, fmt.Errorf("%w: invalid address host %q", ErrInvalidAddress, host)
		}
	}

	for _, raw := range extraDNS {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		if !dnsSANPattern.MatchString(d) {
			return nil, nil, fmt.Errorf("%w: invalid DNS SAN %q", ErrInvalidInput, raw)
		}
		dnsNames = append(dnsNames, d)
	}

	for _, raw := range extraIPs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, nil, fmt.Errorf("%w: invalid IP SAN %q", ErrInvalidInput, raw)
		}
		ips = append(ips, ip)
	}

	return dnsNames, ips, nil
}

func generatePrefixedID(prefix string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(buf[:]), nil
}
