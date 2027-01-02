package hosting

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

const (
	// NftIsolationTableName is the canonical nftables family + table identifier.
	NftIsolationTableName = "inet hoist_user_isolation"

	loopbackAppPortMin int32 = 10000
	loopbackAppPortMax int32 = 60000

	controlPlaneValkeyCachePort int32 = 16379
	controlPlaneValkeyQueuePort int32 = 16380
)

var (
	mandatoryBlockedControlPlanePorts = []int32{
		8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090,
		controlPlaneValkeyCachePort,
		controlPlaneValkeyQueuePort,
	}
	defaultAllowedSharedServicePorts = []int32{3306, 5432, 6379}
)

// RenderLoopbackFirewallRules deterministically renders the atomic nftables ruleset
// for `table inet hoist_user_isolation` enforcing per-UID loopback and cloud metadata isolation.
func (m *Manager) RenderLoopbackFirewallRules(req *agentv1.SyncLoopbackFirewallRequest) (string, int32, error) {
	if req == nil {
		return "", 0, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}

	uidMin := req.GetUidRangeMin()
	if uidMin == 0 {
		uidMin = MinHostingUID
	}
	uidMax := req.GetUidRangeMax()
	if uidMax == 0 {
		uidMax = MaxHostingUID
	}
	if err := ValidateUID(uidMin); err != nil {
		return "", 0, fmt.Errorf("uid_range_min: %w", err)
	}
	if err := ValidateUID(uidMax); err != nil {
		return "", 0, fmt.Errorf("uid_range_max: %w", err)
	}
	if uidMin > uidMax {
		return "", 0, fmt.Errorf("%w: uid_range_min (%d) > uid_range_max (%d)", ErrInvalidInput, uidMin, uidMax)
	}

	nginxUID := m.resolveNginxUID(req.GetNginxUid())
	if nginxUID < 0 {
		return "", 0, fmt.Errorf("%w: invalid nginx_uid %d", ErrInvalidInput, nginxUID)
	}

	// Merge mandatory control-plane ports with any additional requested blocked ports.
	blockedSet := make(map[int32]struct{}, len(mandatoryBlockedControlPlanePorts)+len(req.GetBlockedControlPlanePorts()))
	for _, p := range mandatoryBlockedControlPlanePorts {
		blockedSet[p] = struct{}{}
	}
	for _, p := range req.GetBlockedControlPlanePorts() {
		if p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("%w: invalid blocked_control_plane_port %d", ErrInvalidInput, p)
		}
		blockedSet[p] = struct{}{}
	}
	blockedPorts := sortedPortKeys(blockedSet)

	// Shared service ports (PostgreSQL, MySQL/MariaDB, tenant Valkey 6379).
	sharedInput := req.GetAllowedSharedServicePorts()
	if len(sharedInput) == 0 {
		sharedInput = defaultAllowedSharedServicePorts
	}
	sharedSet := make(map[int32]struct{}, len(sharedInput))
	for _, p := range sharedInput {
		if p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("%w: invalid allowed_shared_service_port %d", ErrInvalidInput, p)
		}
		if p == controlPlaneValkeyCachePort || p == controlPlaneValkeyQueuePort {
			return "", 0, fmt.Errorf("%w: control-plane Valkey port %d cannot be allowed", ErrInvalidInput, p)
		}
		if _, isBlocked := blockedSet[p]; isBlocked {
			return "", 0, fmt.Errorf("%w: allowed_shared_service_port %d overlaps blocked control-plane ports", ErrInvalidInput, p)
		}
		sharedSet[p] = struct{}{}
	}
	sharedPorts := sortedPortKeys(sharedSet)

	// Validate and deterministically sort per-UID loopback app port bindings.
	bindings := make([]*agentv1.LoopbackPortBinding, 0, len(req.GetPortBindings()))
	portOwner := make(map[int32]int32, len(req.GetPortBindings()))
	for _, b := range req.GetPortBindings() {
		if b == nil {
			return "", 0, fmt.Errorf("%w: nil port_binding entry", ErrInvalidInput)
		}
		if err := ValidateUID(b.GetUid()); err != nil {
			return "", 0, fmt.Errorf("port_binding uid: %w", err)
		}
		if b.GetUid() < uidMin || b.GetUid() > uidMax {
			return "", 0, fmt.Errorf("%w: port_binding uid %d outside [%d, %d]", ErrInvalidInput, b.GetUid(), uidMin, uidMax)
		}
		if err := ValidateUsername(b.GetUsername()); err != nil {
			return "", 0, fmt.Errorf("port_binding username: %w", err)
		}
		port := b.GetPort()
		if port < loopbackAppPortMin || port > loopbackAppPortMax {
			return "", 0, fmt.Errorf("%w: port_binding port %d outside [%d, %d]", ErrInvalidInput, port, loopbackAppPortMin, loopbackAppPortMax)
		}
		if _, isBlocked := blockedSet[port]; isBlocked {
			return "", 0, fmt.Errorf("%w: port_binding port %d overlaps blocked control-plane ports", ErrInvalidInput, port)
		}
		if prevUID, exists := portOwner[port]; exists && prevUID != b.GetUid() {
			return "", 0, fmt.Errorf("%w: port %d conflict between uid %d and uid %d", ErrInvalidInput, port, prevUID, b.GetUid())
		}
		portOwner[port] = b.GetUid()
		bindings = append(bindings, b)
	}
	sort.Slice(bindings, func(i, j int) bool {
		if bindings[i].GetPort() != bindings[j].GetPort() {
			return bindings[i].GetPort() < bindings[j].GetPort()
		}
		if bindings[i].GetUid() != bindings[j].GetUid() {
			return bindings[i].GetUid() < bindings[j].GetUid()
		}
		return bindings[i].GetDomainId() < bindings[j].GetDomainId()
	})

	uidRange := fmt.Sprintf("%d-%d", uidMin, uidMax)
	var rulesCount int32
	var b strings.Builder

	b.WriteString("# Managed by Hoist Panel node-agent. Do not edit manually.\n")
	b.WriteString("add table " + NftIsolationTableName + "\n")
	b.WriteString("flush table " + NftIsolationTableName + "\n\n")
	b.WriteString("table " + NftIsolationTableName + " {\n")
	b.WriteString("    chain output {\n")
	b.WriteString("        type filter hook output priority 0; policy accept;\n\n")

	if req.GetBlockCloudMetadata() {
		b.WriteString("        # Block cloud metadata endpoints for all isolated hosting UIDs\n")
		b.WriteString("        meta skuid " + uidRange + " ip daddr 169.254.169.254 drop\n")
		b.WriteString("        meta skuid " + uidRange + " ip6 daddr fd00:ec2::254 drop\n\n")
		rulesCount += 2
	}

	blockedExpr := formatNftPortSet(blockedPorts)
	b.WriteString("        # Reject control-plane HTTP/gRPC and Valkey cache/queue ports on loopback\n")
	b.WriteString("        meta skuid " + uidRange + " ip daddr 127.0.0.0/8 tcp dport " + blockedExpr + " reject with tcp reset\n")
	b.WriteString("        meta skuid " + uidRange + " ip6 daddr ::1 tcp dport " + blockedExpr + " reject with tcp reset\n\n")
	rulesCount += 2

	if len(sharedPorts) > 0 {
		sharedExpr := formatNftPortSet(sharedPorts)
		b.WriteString("        # Permit shared host database and tenant Valkey ports (enforced by Layer 6 auth/ACLs)\n")
		b.WriteString("        meta skuid " + uidRange + " ip daddr 127.0.0.0/8 tcp dport " + sharedExpr + " accept\n")
		b.WriteString("        meta skuid " + uidRange + " ip6 daddr ::1 tcp dport " + sharedExpr + " accept\n\n")
		rulesCount += 2
	}

	if len(bindings) > 0 {
		b.WriteString("        # Permit only owner UID + Nginx (www-data) to registered per-user loopback app ports\n")
		seenPort := make(map[int32]struct{}, len(bindings))
		for _, bind := range bindings {
			if _, dup := seenPort[bind.GetPort()]; dup {
				continue
			}
			seenPort[bind.GetPort()] = struct{}{}

			skuidSet := formatNftUIDSet(nginxUID, bind.GetUid())
			portStr := strconv.Itoa(int(bind.GetPort()))
			comment := fmt.Sprintf("allow www-data and %s (uid %d)", bind.GetUsername(), bind.GetUid())
			b.WriteString("        meta skuid " + skuidSet + " ip daddr 127.0.0.0/8 tcp dport " + portStr + " accept comment \"" + comment + "\"\n")
			b.WriteString("        meta skuid " + skuidSet + " ip6 daddr ::1 tcp dport " + portStr + " accept comment \"" + comment + "\"\n")
			rulesCount += 2
		}
		b.WriteString("\n")
	}

	appRange := fmt.Sprintf("%d-%d", loopbackAppPortMin, loopbackAppPortMax)
	b.WriteString("        # Reject all unregistered or cross-UID loopback connections in app port range\n")
	b.WriteString("        meta skuid " + uidRange + " ip daddr 127.0.0.0/8 tcp dport " + appRange + " reject with tcp reset\n")
	b.WriteString("        meta skuid " + uidRange + " ip6 daddr ::1 tcp dport " + appRange + " reject with tcp reset\n")
	rulesCount += 2

	b.WriteString("    }\n")
	b.WriteString("}\n")

	return b.String(), rulesCount, nil
}

// SyncLoopbackFirewall renders the nftables ruleset, atomically persists it on disk,
// and applies it atomically via `nft -f -` over stdin without shell invocation.
func (m *Manager) SyncLoopbackFirewall(ctx context.Context, req *agentv1.SyncLoopbackFirewallRequest) (*agentv1.SyncLoopbackFirewallResponse, error) {
	ruleset, rulesCount, err := m.RenderLoopbackFirewallRules(req)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256([]byte(ruleset))
	digest := hex.EncodeToString(sum[:])

	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: m.binaryOrDefault(m.NftBinary, "nft"),
		Args:   []string{"-f", "-"},
		Stdin:  strings.NewReader(ruleset),
	}); err != nil {
		return nil, fmt.Errorf("apply nft ruleset: %w", err)
	}

	// Persist only after nft -f - validates and applies the ruleset so a rejected ruleset
	// never overwrites the last known-good file on disk.
	if strings.TrimSpace(m.FirewallRulesPath) != "" {
		if err := writeFileAtomic(m.FirewallRulesPath, []byte(ruleset), 0o640, m.chown, 0, 0); err != nil {
			return nil, fmt.Errorf("persist nft ruleset %s: %w", m.FirewallRulesPath, err)
		}
	}

	return &agentv1.SyncLoopbackFirewallResponse{
		TableName:     NftIsolationTableName,
		RulesCount:    rulesCount,
		RulesetSha256: digest,
		Applied:       true,
	}, nil
}

func sortedPortKeys(set map[int32]struct{}) []int32 {
	out := make([]int32, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// formatNftPortSet formats sorted ports as an nftables set, compacting contiguous
// runs of 3 or more ports into start-end ranges while keeping isolated/pair ports
// explicit (e.g. [8080..8090, 16379, 16380] -> "{ 8080-8090, 16379, 16380 }").
func formatNftPortSet(ports []int32) string {
	if len(ports) == 1 {
		return strconv.Itoa(int(ports[0]))
	}
	var segments []string
	start := ports[0]
	prev := ports[0]
	appendRun := func(s, e int32) {
		if e-s >= 2 {
			segments = append(segments, fmt.Sprintf("%d-%d", s, e))
		} else if e > s {
			segments = append(segments, strconv.Itoa(int(s)), strconv.Itoa(int(e)))
		} else {
			segments = append(segments, strconv.Itoa(int(s)))
		}
	}
	for i := 1; i < len(ports); i++ {
		if ports[i] == prev+1 {
			prev = ports[i]
			continue
		}
		appendRun(start, prev)
		start = ports[i]
		prev = ports[i]
	}
	appendRun(start, prev)
	return "{ " + strings.Join(segments, ", ") + " }"
}

func formatNftUIDSet(nginxUID, ownerUID int32) string {
	if nginxUID == ownerUID {
		return strconv.Itoa(int(ownerUID))
	}
	if nginxUID < ownerUID {
		return fmt.Sprintf("{ %d, %d }", nginxUID, ownerUID)
	}
	return fmt.Sprintf("{ %d, %d }", ownerUID, nginxUID)
}
