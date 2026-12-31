package addonrpc

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"strings"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

// RouteMeta describes an addon HTTP route without its in-process handler closure.
type RouteMeta struct {
	Method             string
	Path               string
	RequiredPermission string
	CachePolicy        sdk.CachePolicy
}

// SyncHookMeta describes a synchronous lifecycle hook without its handler closure.
type SyncHookMeta struct {
	Name          string
	Priority      int
	Timeout       time.Duration
	FailurePolicy sdk.HookFailurePolicy
}

// AsyncEventMeta describes an async domain event subscription without its handler closure.
type AsyncEventMeta struct {
	EventName string
	Group     string
}

// WorkflowMeta describes a workflow step handler without its execution closures.
type WorkflowMeta struct {
	Name          string
	StepType      string
	Timeout       time.Duration
	HasCompensate bool
}

// ManifestPayload holds the decoded manifest and all capability descriptors returned by GetManifest.
type ManifestPayload struct {
	Manifest         sdk.AddonManifest
	Routes           []RouteMeta
	SyncHooks        []SyncHookMeta
	AsyncEvents      []AsyncEventMeta
	WorkflowHandlers []WorkflowMeta
	Migrations       []sdk.MigrationSpec
}

// ManifestToProto serializes an sdk.Addon's manifest, routes, hooks, events, workflows,
// and optional migrations into an addonv1.GetManifestResponse.
func ManifestToProto(addon sdk.Addon) (*addonv1.GetManifestResponse, error) {
	if addon == nil {
		return nil, fmt.Errorf("addonrpc: addon must not be nil")
	}
	manifestBytes, err := json.Marshal(addon.Manifest())
	if err != nil {
		return nil, fmt.Errorf("addonrpc: marshal manifest: %w", err)
	}

	routes := addon.Routes()
	routeDescs := make([]*addonv1.RouteDescriptor, 0, len(routes))
	for _, r := range routes {
		cpBytes, cpErr := json.Marshal(r.CachePolicy)
		if cpErr != nil {
			return nil, fmt.Errorf("addonrpc: marshal cache policy for %s %s: %w", r.Method, r.Path, cpErr)
		}
		routeDescs = append(routeDescs, &addonv1.RouteDescriptor{
			Method:             r.Method,
			Path:               r.Path,
			RequiredPermission: r.RequiredPermission,
			CachePolicyJson:    cpBytes,
		})
	}

	hooks := addon.SyncHooks()
	hookDescs := make([]*addonv1.SyncHookDescriptor, 0, len(hooks))
	for _, h := range hooks {
		hookDescs = append(hookDescs, &addonv1.SyncHookDescriptor{
			Name:          h.Name,
			Priority:      int32(h.Priority),
			TimeoutMs:     h.Timeout.Milliseconds(),
			FailurePolicy: string(h.FailurePolicy),
		})
	}

	events := addon.AsyncEvents()
	eventDescs := make([]*addonv1.AsyncEventDescriptor, 0, len(events))
	for _, e := range events {
		eventDescs = append(eventDescs, &addonv1.AsyncEventDescriptor{
			EventName: e.EventName,
			Group:     e.Group,
		})
	}

	wfs := addon.WorkflowHandlers()
	wfDescs := make([]*addonv1.WorkflowHandlerDescriptor, 0, len(wfs))
	for _, w := range wfs {
		wfDescs = append(wfDescs, &addonv1.WorkflowHandlerDescriptor{
			Name:          w.Name,
			StepType:      w.StepType,
			TimeoutMs:     w.Timeout.Milliseconds(),
			HasCompensate: w.Compensate != nil,
		})
	}

	var migDescs []*addonv1.MigrationDescriptor
	if mp, ok := addon.(sdk.MigrationProvider); ok {
		migs := mp.Migrations()
		migDescs = make([]*addonv1.MigrationDescriptor, 0, len(migs))
		for _, m := range migs {
			migDescs = append(migDescs, &addonv1.MigrationDescriptor{
				Version: m.Version,
				Sql:     m.SQL,
			})
		}
	}

	return &addonv1.GetManifestResponse{
		ManifestJson:     manifestBytes,
		Routes:           routeDescs,
		SyncHooks:        hookDescs,
		AsyncEvents:      eventDescs,
		WorkflowHandlers: wfDescs,
		Migrations:       migDescs,
	}, nil
}

// ManifestFromProto decodes an addonv1.GetManifestResponse into a typed ManifestPayload.
func ManifestFromProto(resp *addonv1.GetManifestResponse) (ManifestPayload, error) {
	if resp == nil {
		return ManifestPayload{}, fmt.Errorf("addonrpc: manifest response is nil")
	}
	var m sdk.AddonManifest
	if err := json.Unmarshal(resp.GetManifestJson(), &m); err != nil {
		return ManifestPayload{}, fmt.Errorf("addonrpc: unmarshal manifest: %w", err)
	}

	routes := make([]RouteMeta, 0, len(resp.GetRoutes()))
	for _, rd := range resp.GetRoutes() {
		var cp sdk.CachePolicy
		if len(rd.GetCachePolicyJson()) > 0 {
			if err := json.Unmarshal(rd.GetCachePolicyJson(), &cp); err != nil {
				return ManifestPayload{}, fmt.Errorf("addonrpc: unmarshal cache policy for %s %s: %w", rd.GetMethod(), rd.GetPath(), err)
			}
		}
		routes = append(routes, RouteMeta{
			Method:             rd.GetMethod(),
			Path:               rd.GetPath(),
			RequiredPermission: rd.GetRequiredPermission(),
			CachePolicy:        cp,
		})
	}

	hooks := make([]SyncHookMeta, 0, len(resp.GetSyncHooks()))
	for _, hd := range resp.GetSyncHooks() {
		hooks = append(hooks, SyncHookMeta{
			Name:          hd.GetName(),
			Priority:      int(hd.GetPriority()),
			Timeout:       time.Duration(hd.GetTimeoutMs()) * time.Millisecond,
			FailurePolicy: sdk.HookFailurePolicy(hd.GetFailurePolicy()),
		})
	}

	events := make([]AsyncEventMeta, 0, len(resp.GetAsyncEvents()))
	for _, ed := range resp.GetAsyncEvents() {
		events = append(events, AsyncEventMeta{
			EventName: ed.GetEventName(),
			Group:     ed.GetGroup(),
		})
	}

	wfs := make([]WorkflowMeta, 0, len(resp.GetWorkflowHandlers()))
	for _, wd := range resp.GetWorkflowHandlers() {
		wfs = append(wfs, WorkflowMeta{
			Name:          wd.GetName(),
			StepType:      wd.GetStepType(),
			Timeout:       time.Duration(wd.GetTimeoutMs()) * time.Millisecond,
			HasCompensate: wd.GetHasCompensate(),
		})
	}

	migs := make([]sdk.MigrationSpec, 0, len(resp.GetMigrations()))
	for _, md := range resp.GetMigrations() {
		migs = append(migs, sdk.MigrationSpec{
			Version: md.GetVersion(),
			SQL:     md.GetSql(),
		})
	}

	return ManifestPayload{
		Manifest:         m,
		Routes:           routes,
		SyncHooks:        hooks,
		AsyncEvents:      events,
		WorkflowHandlers: wfs,
		Migrations:       migs,
	}, nil
}

// HealthToProto converts sdk.HealthStatus to addonv1.HealthResponse.
func HealthToProto(h sdk.HealthStatus) *addonv1.HealthResponse {
	state := h.State
	if !state.IsValid() {
		state = sdk.HealthUnknown
	}
	var details map[string]string
	if len(h.Details) > 0 {
		details = make(map[string]string, len(h.Details))
		maps.Copy(details, h.Details)
	}
	checkedNano := int64(0)
	if !h.CheckedAt.IsZero() {
		checkedNano = h.CheckedAt.UTC().UnixNano()
	}
	return &addonv1.HealthResponse{
		State:             string(state),
		Message:           h.Message,
		Details:           details,
		CheckedAtUnixNano: checkedNano,
	}
}

// HealthFromProto converts addonv1.HealthResponse to sdk.HealthStatus.
func HealthFromProto(resp *addonv1.HealthResponse) sdk.HealthStatus {
	if resp == nil {
		return sdk.HealthStatus{
			State:     sdk.HealthUnknown,
			CheckedAt: time.Now().UTC(),
		}
	}
	state := sdk.HealthState(resp.GetState())
	if !state.IsValid() {
		state = sdk.HealthUnknown
	}
	var details map[string]string
	if len(resp.GetDetails()) > 0 {
		details = make(map[string]string, len(resp.GetDetails()))
		maps.Copy(details, resp.GetDetails())
	}
	checkedAt := time.Now().UTC()
	if resp.GetCheckedAtUnixNano() > 0 {
		checkedAt = time.Unix(0, resp.GetCheckedAtUnixNano()).UTC()
	}
	return sdk.HealthStatus{
		State:     state,
		Message:   resp.GetMessage(),
		Details:   details,
		CheckedAt: checkedAt,
	}
}

// UISlotsToProto serializes UI slot contributions into an addonv1.GetUISlotsResponse.
func UISlotsToProto(slots []sdk.UISlotContribution) (*addonv1.GetUISlotsResponse, error) {
	if len(slots) == 0 {
		return &addonv1.GetUISlotsResponse{SlotsJson: []byte("[]")}, nil
	}
	b, err := json.Marshal(slots)
	if err != nil {
		return nil, fmt.Errorf("addonrpc: marshal ui slots: %w", err)
	}
	return &addonv1.GetUISlotsResponse{SlotsJson: b}, nil
}

// UISlotsFromProto decodes an addonv1.GetUISlotsResponse into UI slot contributions.
func UISlotsFromProto(resp *addonv1.GetUISlotsResponse) ([]sdk.UISlotContribution, error) {
	if resp == nil || len(resp.GetSlotsJson()) == 0 {
		return nil, nil
	}
	var slots []sdk.UISlotContribution
	if err := json.Unmarshal(resp.GetSlotsJson(), &slots); err != nil {
		return nil, fmt.Errorf("addonrpc: unmarshal ui slots: %w", err)
	}
	return slots, nil
}

// HTTPHeadersToProto converts http.Header into deterministic repeated HeaderValues.
func HTTPHeadersToProto(h http.Header) []*addonv1.HeaderValues {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*addonv1.HeaderValues, 0, len(keys))
	for _, k := range keys {
		vals := append([]string(nil), h[k]...)
		out = append(out, &addonv1.HeaderValues{
			Key:    k,
			Values: vals,
		})
	}
	return out
}

// HTTPHeadersFromProto converts repeated HeaderValues back to http.Header.
func HTTPHeadersFromProto(in []*addonv1.HeaderValues) http.Header {
	out := make(http.Header, len(in))
	for _, hv := range in {
		if hv == nil || strings.TrimSpace(hv.GetKey()) == "" {
			continue
		}
		for _, v := range hv.GetValues() {
			out.Add(hv.GetKey(), v)
		}
	}
	return out
}

// HookEventToProto converts sdk.HookEvent into addonv1.SyncHookRequest.
func HookEventToProto(evt sdk.HookEvent) (*addonv1.SyncHookRequest, error) {
	var payloadBytes []byte
	if evt.Payload != nil {
		b, err := json.Marshal(evt.Payload)
		if err != nil {
			return nil, fmt.Errorf("addonrpc: marshal hook payload: %w", err)
		}
		payloadBytes = b
	}
	ts := int64(0)
	if !evt.Timestamp.IsZero() {
		ts = evt.Timestamp.UTC().UnixNano()
	}
	return &addonv1.SyncHookRequest{
		Name:              evt.Name,
		AddonId:           evt.AddonID,
		PayloadJson:       payloadBytes,
		TimestampUnixNano: ts,
	}, nil
}

// HookEventFromProto converts addonv1.SyncHookRequest into sdk.HookEvent.
func HookEventFromProto(req *addonv1.SyncHookRequest) (sdk.HookEvent, error) {
	if req == nil {
		return sdk.HookEvent{}, fmt.Errorf("addonrpc: sync hook request is nil")
	}
	payload := map[string]any{}
	if len(req.GetPayloadJson()) > 0 {
		if err := json.Unmarshal(req.GetPayloadJson(), &payload); err != nil {
			return sdk.HookEvent{}, fmt.Errorf("addonrpc: unmarshal hook payload: %w", err)
		}
	}
	ts := time.Now().UTC()
	if req.GetTimestampUnixNano() > 0 {
		ts = time.Unix(0, req.GetTimestampUnixNano()).UTC()
	}
	return sdk.HookEvent{
		Name:      req.GetName(),
		AddonID:   req.GetAddonId(),
		Payload:   payload,
		Timestamp: ts,
	}, nil
}

// HookResultToProto converts sdk.HookResult into addonv1.SyncHookResponse.
func HookResultToProto(res sdk.HookResult) (*addonv1.SyncHookResponse, error) {
	var modBytes []byte
	if res.ModifiedPayload != nil {
		b, err := json.Marshal(res.ModifiedPayload)
		if err != nil {
			return nil, fmt.Errorf("addonrpc: marshal modified hook payload: %w", err)
		}
		modBytes = b
	}
	var meta map[string]string
	if len(res.Metadata) > 0 {
		meta = make(map[string]string, len(res.Metadata))
		maps.Copy(meta, res.Metadata)
	}
	return &addonv1.SyncHookResponse{
		ModifiedPayloadJson: modBytes,
		Metadata:            meta,
		Abort:               res.Abort,
		AbortReason:         res.AbortReason,
	}, nil
}

// HookResultFromProto converts addonv1.SyncHookResponse into sdk.HookResult.
func HookResultFromProto(resp *addonv1.SyncHookResponse) (sdk.HookResult, error) {
	if resp == nil {
		return sdk.HookResult{}, nil
	}
	var modPayload map[string]any
	if len(resp.GetModifiedPayloadJson()) > 0 {
		if err := json.Unmarshal(resp.GetModifiedPayloadJson(), &modPayload); err != nil {
			return sdk.HookResult{}, fmt.Errorf("addonrpc: unmarshal modified hook payload: %w", err)
		}
	}
	var meta map[string]string
	if len(resp.GetMetadata()) > 0 {
		meta = make(map[string]string, len(resp.GetMetadata()))
		maps.Copy(meta, resp.GetMetadata())
	}
	return sdk.HookResult{
		ModifiedPayload: modPayload,
		Metadata:        meta,
		Abort:           resp.GetAbort(),
		AbortReason:     resp.GetAbortReason(),
	}, nil
}

// EventToProto converts sdk.OutboxEvent into addonv1.EventRequest.
func EventToProto(evt sdk.OutboxEvent) *addonv1.EventRequest {
	return &addonv1.EventRequest{
		EventName:      evt.EventName,
		AggregateId:    evt.AggregateID,
		PayloadJson:    append([]byte(nil), evt.PayloadJSON...),
		IdempotencyKey: evt.IdempotencyKey,
	}
}

// EventFromProto converts addonv1.EventRequest into sdk.OutboxEvent.
func EventFromProto(req *addonv1.EventRequest) sdk.OutboxEvent {
	if req == nil {
		return sdk.OutboxEvent{}
	}
	return sdk.OutboxEvent{
		EventName:      req.GetEventName(),
		AggregateID:    req.GetAggregateId(),
		PayloadJSON:    json.RawMessage(append([]byte(nil), req.GetPayloadJson()...)),
		IdempotencyKey: req.GetIdempotencyKey(),
	}
}

// WorkflowInputToProto converts sdk.WorkflowStepInput into addonv1.WorkflowRequest.
func WorkflowInputToProto(stepType string, in sdk.WorkflowStepInput, compensate bool) *addonv1.WorkflowRequest {
	return &addonv1.WorkflowRequest{
		WorkflowId:  in.WorkflowID,
		StepName:    in.StepName,
		StepType:    stepType,
		PayloadJson: append([]byte(nil), in.Payload...),
		Compensate:  compensate,
	}
}

// WorkflowInputFromProto converts addonv1.WorkflowRequest into sdk.WorkflowStepInput.
func WorkflowInputFromProto(req *addonv1.WorkflowRequest) sdk.WorkflowStepInput {
	if req == nil {
		return sdk.WorkflowStepInput{}
	}
	return sdk.WorkflowStepInput{
		WorkflowID: req.GetWorkflowId(),
		StepName:   req.GetStepName(),
		Payload:    json.RawMessage(append([]byte(nil), req.GetPayloadJson()...)),
	}
}
