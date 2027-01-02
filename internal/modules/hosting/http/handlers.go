package hostinghttp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const (
	maxJSONBodyBytes = 1 << 20 // 1 MiB
	maxFileBodyBytes = 8 << 20 // 8 MiB
)

// Deps supplies the narrow dependencies required by the hosting HTTP router.
type Deps struct {
	Hosting         *hosting.Service
	Identity        identity.Service
	IsGlobalAdmin   GlobalAdminChecker
	CallerExtractor CallerContextExtractor
	SecureCookie    bool
}

type handler struct {
	deps Deps
}

// RegisterRoutes mounts all WHM Root (/api/v1/whm/*), WHM Reseller (/api/v1/reseller/*),
// End-User cPanel (/api/v1/cpanel/*), and SSO Exit (/api/v1/auth/sso/exit) endpoints onto mux.
func RegisterRoutes(mux *http.ServeMux, deps Deps) {
	if deps.Hosting == nil {
		panic("hostinghttp: nil Hosting service")
	}
	h := &handler{deps: deps}
	noStore := httpkit.NoStoreMiddleware

	// --- WHM Root (/api/v1/whm/*) ---
	mux.Handle("GET /api/v1/whm/acl-lists", h.requireWHMRoot(h.handleWHMListACLLists))
	mux.Handle("POST /api/v1/whm/acl-lists", h.requireWHMRoot(h.handleWHMCreateACLList))
	mux.Handle("PUT /api/v1/whm/acl-lists/{id}", h.requireWHMRoot(h.handleWHMUpdateACLList))
	mux.Handle("DELETE /api/v1/whm/acl-lists/{id}", h.requireWHMRoot(h.handleWHMDeleteACLList))

	mux.Handle("GET /api/v1/whm/resellers", h.requireWHMRoot(h.handleWHMListResellers))
	mux.Handle("POST /api/v1/whm/resellers", h.requireWHMRoot(h.handleWHMCreateReseller))
	mux.Handle("GET /api/v1/whm/resellers/{id}", h.requireWHMRoot(h.handleWHMGetReseller))
	mux.Handle("PUT /api/v1/whm/resellers/{id}", h.requireWHMRoot(h.handleWHMUpdateReseller))
	mux.Handle("DELETE /api/v1/whm/resellers/{id}", h.requireWHMRoot(h.handleWHMDeleteReseller))
	mux.Handle("POST /api/v1/whm/resellers/{id}/suspend", h.requireWHMRoot(h.handleWHMSuspendReseller))
	mux.Handle("POST /api/v1/whm/resellers/{id}/unsuspend", h.requireWHMRoot(h.handleWHMUnsuspendReseller))
	mux.Handle("POST /api/v1/whm/resellers/{id}/sso", noStore(h.requireWHMRoot(h.handleWHMResellerSSO)))

	mux.Handle("GET /api/v1/whm/accounts", h.requireWHMRoot(h.handleWHMListAccounts))
	mux.Handle("POST /api/v1/whm/accounts", h.requireWHMRoot(h.handleWHMCreateAccount))
	mux.Handle("GET /api/v1/whm/accounts/{id}", h.requireWHMRoot(h.handleWHMGetAccount))
	mux.Handle("POST /api/v1/whm/accounts/{id}/suspend", h.requireWHMRoot(h.handleWHMSuspendAccount))
	mux.Handle("POST /api/v1/whm/accounts/{id}/unsuspend", h.requireWHMRoot(h.handleWHMUnsuspendAccount))
	mux.Handle("POST /api/v1/whm/accounts/{id}/transfer-owner", h.requireWHMRoot(h.handleWHMTransferAccountOwner))
	mux.Handle("POST /api/v1/whm/accounts/{id}/terminate", h.requireWHMRoot(h.handleWHMTerminateAccount))
	mux.Handle("POST /api/v1/whm/accounts/{id}/sso", noStore(h.requireWHMRoot(h.handleWHMAccountSSO)))

	mux.Handle("GET /api/v1/whm/packages", h.requireWHMRoot(h.handleListPackages))
	mux.Handle("POST /api/v1/whm/packages", h.requireWHMRoot(h.handleCreatePackage))
	mux.Handle("PUT /api/v1/whm/packages/{id}", h.requireWHMRoot(h.handleUpdatePackage))
	mux.Handle("DELETE /api/v1/whm/packages/{id}", h.requireWHMRoot(h.handleDeletePackage))

	mux.Handle("GET /api/v1/whm/features", h.requireWHMRoot(h.handleListFeatureLists))
	mux.Handle("POST /api/v1/whm/features", h.requireWHMRoot(h.handleCreateFeatureList))
	mux.Handle("GET /api/v1/whm/features/{id}", h.requireWHMRoot(h.handleGetFeatureList))
	mux.Handle("PUT /api/v1/whm/features/{id}", h.requireWHMRoot(h.handleUpdateFeatureList))
	mux.Handle("DELETE /api/v1/whm/features/{id}", h.requireWHMRoot(h.handleDeleteFeatureList))

	// --- WHM Reseller (/api/v1/reseller/*) ---
	mux.Handle("GET /api/v1/reseller/overview", noStore(h.requireReseller(h.handleResellerOverview)))
	mux.Handle("GET /api/v1/reseller/branding", h.requireReseller(h.handleResellerGetBranding))
	mux.Handle("PUT /api/v1/reseller/branding", h.requireReseller(h.handleResellerUpdateBranding))

	mux.Handle("GET /api/v1/reseller/packages", h.requireReseller(h.handleListPackages))
	mux.Handle("POST /api/v1/reseller/packages", h.requireReseller(h.handleCreatePackage))
	mux.Handle("PUT /api/v1/reseller/packages/{id}", h.requireReseller(h.handleUpdatePackage))
	mux.Handle("DELETE /api/v1/reseller/packages/{id}", h.requireReseller(h.handleDeletePackage))

	mux.Handle("GET /api/v1/reseller/features", h.requireReseller(h.handleListFeatureLists))
	mux.Handle("POST /api/v1/reseller/features", h.requireReseller(h.handleCreateFeatureList))
	mux.Handle("GET /api/v1/reseller/features/{id}", h.requireReseller(h.handleGetFeatureList))
	mux.Handle("PUT /api/v1/reseller/features/{id}", h.requireReseller(h.handleUpdateFeatureList))
	mux.Handle("DELETE /api/v1/reseller/features/{id}", h.requireReseller(h.handleDeleteFeatureList))

	mux.Handle("GET /api/v1/reseller/accounts", h.requireReseller(h.handleResellerListAccounts))
	mux.Handle("POST /api/v1/reseller/accounts", h.requireReseller(h.handleResellerCreateAccount))
	mux.Handle("GET /api/v1/reseller/accounts/{id}", h.requireReseller(h.handleResellerGetAccount))
	mux.Handle("PUT /api/v1/reseller/accounts/{id}", h.requireReseller(h.handleResellerModifyAccount))
	mux.Handle("POST /api/v1/reseller/accounts/{id}/upgrade", h.requireReseller(h.handleResellerUpgradeAccount))
	mux.Handle("POST /api/v1/reseller/accounts/{id}/suspend", h.requireReseller(h.handleResellerSuspendAccount))
	mux.Handle("POST /api/v1/reseller/accounts/{id}/unsuspend", h.requireReseller(h.handleResellerUnsuspendAccount))
	mux.Handle("POST /api/v1/reseller/accounts/{id}/password", noStore(h.requireReseller(h.handleResellerResetPassword)))
	mux.Handle("POST /api/v1/reseller/accounts/{id}/terminate", h.requireReseller(h.handleResellerTerminateAccount))
	mux.Handle("POST /api/v1/reseller/accounts/{id}/sso", noStore(h.requireReseller(h.handleResellerAccountSSO)))

	// --- End-User cPanel (/api/v1/cpanel/*) ---
	mux.Handle("GET /api/v1/cpanel/account", h.requireCPanel(true, "", h.handleCPanelGetAccount))
	mux.Handle("GET /api/v1/cpanel/usage", noStore(h.requireCPanel(true, "", h.handleCPanelGetUsage)))

	mux.Handle("GET /api/v1/cpanel/domains", h.requireCPanel(false, "", h.handleCPanelListDomains))
	mux.Handle("POST /api/v1/cpanel/domains", h.requireCPanel(false, "", h.handleCPanelCreateDomain))
	mux.Handle("PUT /api/v1/cpanel/domains/{id}", h.requireCPanel(false, "", h.handleCPanelUpdateDomain))
	mux.Handle("DELETE /api/v1/cpanel/domains/{id}", h.requireCPanel(false, "", h.handleCPanelDeleteDomain))
	mux.Handle("GET /api/v1/cpanel/domains/{id}/env", noStore(h.requireCPanel(false, "", h.handleCPanelGetDomainEnv)))
	mux.Handle("PUT /api/v1/cpanel/domains/{id}/env", noStore(h.requireCPanel(false, "", h.handleCPanelPutDomainEnv)))
	mux.Handle("GET /api/v1/cpanel/domains/{id}/redirects", h.requireCPanel(false, hosting.FeatureRedirects, h.handleCPanelListRedirects))
	mux.Handle("POST /api/v1/cpanel/domains/{id}/redirects", h.requireCPanel(false, hosting.FeatureRedirects, h.handleCPanelCreateRedirect))
	mux.Handle("DELETE /api/v1/cpanel/domains/{id}/redirects", h.requireCPanel(false, hosting.FeatureRedirects, h.handleCPanelDeleteRedirect))
	mux.Handle("DELETE /api/v1/cpanel/domains/{id}/redirects/{ruleId}", h.requireCPanel(false, hosting.FeatureRedirects, h.handleCPanelDeleteRedirect))
	mux.Handle("GET /api/v1/cpanel/domains/{id}/security", h.requireCPanel(false, "", h.handleCPanelListSecurityRules))
	mux.Handle("POST /api/v1/cpanel/domains/{id}/security", h.requireCPanel(false, "", h.handleCPanelCreateSecurityRule))
	mux.Handle("DELETE /api/v1/cpanel/domains/{id}/security", h.requireCPanel(false, "", h.handleCPanelDeleteSecurityRule))
	mux.Handle("DELETE /api/v1/cpanel/domains/{id}/security/{ruleId}", h.requireCPanel(false, "", h.handleCPanelDeleteSecurityRule))

	mux.Handle("GET /api/v1/cpanel/databases", h.requireCPanel(false, "", h.handleCPanelListDatabases))
	mux.Handle("POST /api/v1/cpanel/databases", h.requireCPanel(false, "", h.handleCPanelCreateDatabase))
	mux.Handle("DELETE /api/v1/cpanel/databases/{id}", h.requireCPanel(false, "", h.handleCPanelDeleteDatabase))
	mux.Handle("GET /api/v1/cpanel/db-users", h.requireCPanel(false, "", h.handleCPanelListDBUsers))
	mux.Handle("POST /api/v1/cpanel/db-users", h.requireCPanel(false, "", h.handleCPanelCreateDBUser))
	mux.Handle("DELETE /api/v1/cpanel/db-users/{id}", h.requireCPanel(false, "", h.handleCPanelDeleteDBUser))
	mux.Handle("GET /api/v1/cpanel/db-privileges", h.requireCPanel(false, "", h.handleCPanelListDBPrivileges))
	mux.Handle("POST /api/v1/cpanel/db-privileges", h.requireCPanel(false, "", h.handleCPanelGrantDBPrivileges))
	mux.Handle("DELETE /api/v1/cpanel/db-privileges", h.requireCPanel(false, "", h.handleCPanelRevokeDBPrivileges))
	mux.Handle("POST /api/v1/cpanel/valkey/rotate", noStore(h.requireCPanel(false, hosting.FeatureValkeyCache, h.handleCPanelRotateValkey)))

	mux.Handle("GET /api/v1/cpanel/ftp", h.requireCPanel(false, hosting.FeatureFTPAccounts, h.handleCPanelListFTP))
	mux.Handle("POST /api/v1/cpanel/ftp", h.requireCPanel(false, hosting.FeatureFTPAccounts, h.handleCPanelCreateFTP))
	mux.Handle("DELETE /api/v1/cpanel/ftp/{id}", h.requireCPanel(false, hosting.FeatureFTPAccounts, h.handleCPanelDeleteFTP))

	mux.Handle("GET /api/v1/cpanel/cron", h.requireCPanel(false, hosting.FeatureCronJobs, h.handleCPanelListCron))
	mux.Handle("POST /api/v1/cpanel/cron", h.requireCPanel(false, hosting.FeatureCronJobs, h.handleCPanelCreateCron))
	mux.Handle("DELETE /api/v1/cpanel/cron/{id}", h.requireCPanel(false, hosting.FeatureCronJobs, h.handleCPanelDeleteCron))

	mux.Handle("GET /api/v1/cpanel/backups", h.requireCPanel(false, hosting.FeatureBackups, h.handleCPanelListBackups))
	mux.Handle("POST /api/v1/cpanel/backups", h.requireCPanel(false, hosting.FeatureBackups, h.handleCPanelCreateBackup))
	mux.Handle("DELETE /api/v1/cpanel/backups/{id}", h.requireCPanel(false, hosting.FeatureBackups, h.handleCPanelDeleteBackup))
	mux.Handle("POST /api/v1/cpanel/backups/{id}/restore", h.requireCPanel(false, hosting.FeatureBackups, h.handleCPanelRestoreBackup))
	mux.Handle("GET /api/v1/cpanel/backups/{id}/download", noStore(h.requireCPanel(false, hosting.FeatureBackups, h.handleCPanelDownloadBackup)))

	mux.Handle("GET /api/v1/cpanel/files", noStore(h.requireCPanel(false, hosting.FeatureFileManager, h.handleCPanelFilesGet)))
	mux.Handle("GET /api/v1/cpanel/files/content", noStore(h.requireCPanel(false, hosting.FeatureFileManager, h.handleCPanelReadFile)))
	mux.Handle("POST /api/v1/cpanel/files", noStore(h.requireCPanel(false, hosting.FeatureFileManager, h.handleCPanelWriteFile)))
	mux.Handle("PUT /api/v1/cpanel/files", noStore(h.requireCPanel(false, hosting.FeatureFileManager, h.handleCPanelWriteFile)))
	mux.Handle("PUT /api/v1/cpanel/files/content", noStore(h.requireCPanel(false, hosting.FeatureFileManager, h.handleCPanelWriteFile)))
	mux.Handle("DELETE /api/v1/cpanel/files", noStore(h.requireCPanel(false, hosting.FeatureFileManager, h.handleCPanelDeleteFile)))

	// --- SSO Exit ---
	mux.Handle("POST /api/v1/auth/sso/exit", noStore(http.HandlerFunc(h.handleSSOExit)))
}

// --- Shared JSON, Error & Client IP Helpers ---

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeJSONWithLimit(w, r, dst, maxJSONBodyBytes)
}

func decodeJSONWithLimit(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON request body")
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "unexpected trailing data in JSON request body")
		return false
	}
	return true
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.ContentLength == 0 {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON request body")
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "unexpected trailing data in JSON request body")
		return false
	}
	return true
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, hosting.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "requested resource was not found")
	case errors.Is(err, hosting.ErrAccountSuspended):
		httpkit.WriteProblem(w, http.StatusForbidden, "Account Suspended", err.Error())
	case errors.Is(err, hosting.ErrFeatureDisabled):
		httpkit.WriteProblem(w, http.StatusForbidden, "Feature Disabled", err.Error())
	case errors.Is(err, hosting.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", err.Error())
	case errors.Is(err, hosting.ErrDomainConflict), errors.Is(err, hosting.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, hosting.ErrQuotaExceeded):
		httpkit.WriteProblem(w, http.StatusUnprocessableEntity, "Quota Exceeded", err.Error())
	case errors.Is(err, hosting.ErrInvalidInput), errors.Is(err, hosting.ErrInvalidStateTransition):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, hosting.ErrBackupAuthFailed):
		httpkit.WriteProblem(w, http.StatusUnprocessableEntity, "Backup Verification Failed", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// --- WHM Root ACL Lists ---

func (h *handler) handleWHMListACLLists(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListACLLists(r.Context(), actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.ACLList{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleWHMCreateACLList(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateACLListRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateACLList(r.Context(), actor, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.acl_list.create", "acl_list", created.ID, "", "", map[string]string{"name": created.Name})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleWHMUpdateACLList(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.UpdateACLListRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.UpdateACLList(r.Context(), actor, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.acl_list.update", "acl_list", updated.ID, "", "", map[string]string{"name": updated.Name})
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleWHMDeleteACLList(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeleteACLList(r.Context(), actor, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.acl_list.delete", "acl_list", id, "", "", nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- WHM Root Resellers ---

func (h *handler) handleWHMListResellers(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListResellers(r.Context(), actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.Reseller{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleWHMCreateReseller(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateResellerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateReseller(r.Context(), actor, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.reseller.create", "reseller", created.ID, created.ID, "", map[string]string{"username": created.Username})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleWHMGetReseller(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	detail, err := h.deps.Hosting.GetResellerDetail(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, detail)
}

func (h *handler) handleWHMUpdateReseller(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.UpdateResellerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.UpdateReseller(r.Context(), actor, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.reseller.update", "reseller", updated.ID, updated.ID, "", nil)
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleWHMDeleteReseller(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeleteReseller(r.Context(), actor, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.reseller.delete", "reseller", id, id, "", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleWHMSuspendReseller(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.SuspendResellerRequest
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.SuspendReseller(r.Context(), actor, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.reseller.suspend", "reseller", updated.ID, updated.ID, "", map[string]string{
		"reason": updated.SuspendReason,
	})
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleWHMUnsuspendReseller(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	updated, err := h.deps.Hosting.UnsuspendReseller(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.reseller.unsuspend", "reseller", updated.ID, updated.ID, "", nil)
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

// --- WHM Root Accounts ---

type suspendAccountBody struct {
	Reason string `json:"reason"`
}

type transferOwnerBody struct {
	TargetResellerID *string `json:"target_reseller_id"`
	TargetPackageID  string  `json:"target_package_id,omitempty"`
}

type upgradeAccountBody struct {
	PackageID string `json:"package_id"`
}

type resetPasswordBody struct {
	Password string `json:"password"`
}

func (h *handler) handleWHMListAccounts(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	q := r.URL.Query()
	filter := hosting.AccountFilter{
		Status: hosting.AccountStatus(strings.TrimSpace(q.Get("status"))),
		NodeID: strings.TrimSpace(q.Get("node_id")),
	}
	if rid := strings.TrimSpace(q.Get("owner_reseller_id")); rid != "" {
		if rid == "root" || rid == "__root__" {
			filter.OnlyRootOwned = true
		} else {
			filter.OwnerResellerID = &rid
		}
	}
	items, err := h.deps.Hosting.ListAccounts(r.Context(), actor, filter)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.Account{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleWHMCreateAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateAccountRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateAccount(r.Context(), actor, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	resID := ""
	if created.OwnerResellerID != nil {
		resID = *created.OwnerResellerID
	}
	h.recordHostingAudit(r, "hosting.account.create", "account", created.ID, resID, created.ID, map[string]string{"username": created.Username})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleWHMGetAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	detail, err := h.deps.Hosting.GetAccountDetail(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, detail)
}

func (h *handler) handleWHMSuspendAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req suspendAccountBody
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.SuspendAccount(r.Context(), actor, r.PathValue("id"), req.Reason)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	resID := ""
	if updated.OwnerResellerID != nil {
		resID = *updated.OwnerResellerID
	}
	h.recordHostingAudit(r, "hosting.account.suspend", "account", updated.ID, resID, updated.ID, map[string]string{"reason": updated.SuspendReason})
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleWHMUnsuspendAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	updated, err := h.deps.Hosting.UnsuspendAccount(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	resID := ""
	if updated.OwnerResellerID != nil {
		resID = *updated.OwnerResellerID
	}
	h.recordHostingAudit(r, "hosting.account.unsuspend", "account", updated.ID, resID, updated.ID, nil)
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleWHMTransferAccountOwner(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req transferOwnerBody
	if !decodeJSON(w, r, &req) {
		return
	}
	var updated hosting.Account
	var err error
	if strings.TrimSpace(req.TargetPackageID) != "" {
		updated, err = h.deps.Hosting.TransferAccountOwner(r.Context(), actor, r.PathValue("id"), req.TargetResellerID, req.TargetPackageID)
	} else {
		updated, err = h.deps.Hosting.TransferAccountOwner(r.Context(), actor, r.PathValue("id"), req.TargetResellerID)
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}
	resID := ""
	if updated.OwnerResellerID != nil {
		resID = *updated.OwnerResellerID
	}
	h.recordHostingAudit(r, "hosting.account.transfer_owner", "account", updated.ID, resID, updated.ID, nil)
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleWHMTerminateAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.TerminateAccount(r.Context(), actor, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.account.terminate", "account", id, "", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- Shared Packages & Feature Lists (WHM Root & Reseller) ---

func (h *handler) handleListPackages(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListPackages(r.Context(), actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.Package{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCreatePackage(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreatePackageRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreatePackage(r.Context(), actor, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.package.create", "package", created.ID, actor.ResellerID, "", map[string]string{"name": created.Name})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleUpdatePackage(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.UpdatePackageRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.UpdatePackage(r.Context(), actor, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.package.update", "package", updated.ID, actor.ResellerID, "", map[string]string{"name": updated.Name})
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleDeletePackage(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeletePackage(r.Context(), actor, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.package.delete", "package", id, actor.ResellerID, "", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleListFeatureLists(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListFeatureLists(r.Context(), actor)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.FeatureList{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleGetFeatureList(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	item, err := h.deps.Hosting.GetFeatureList(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, item)
}

func (h *handler) handleCreateFeatureList(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateFeatureListRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateFeatureList(r.Context(), actor, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.feature_list.create", "feature_list", created.ID, actor.ResellerID, "", map[string]string{"name": created.Name})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleUpdateFeatureList(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.UpdateFeatureListRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.UpdateFeatureList(r.Context(), actor, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.feature_list.update", "feature_list", updated.ID, actor.ResellerID, "", map[string]string{"name": updated.Name})
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleDeleteFeatureList(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeleteFeatureList(r.Context(), actor, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.feature_list.delete", "feature_list", id, actor.ResellerID, "", nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- WHM Reseller Portal ---

func (h *handler) handleResellerOverview(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	ov, err := h.deps.Hosting.GetResellerOverview(r.Context(), actor, actor.ResellerID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, ov)
}

func (h *handler) handleResellerGetBranding(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	res, err := h.deps.Hosting.GetReseller(r.Context(), actor, actor.ResellerID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"company_name": res.CompanyName,
		"nameservers":  res.Nameservers,
		"branding":     res.Branding,
	})
}

func (h *handler) handleResellerUpdateBranding(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.UpdateResellerBrandingRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.UpdateResellerBranding(r.Context(), actor, actor.ResellerID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.reseller.branding_update", "reseller", updated.ID, updated.ID, "", nil)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"company_name": updated.CompanyName,
		"nameservers":  updated.Nameservers,
		"branding":     updated.Branding,
	})
}

func (h *handler) handleResellerListAccounts(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	q := r.URL.Query()
	filter := hosting.AccountFilter{
		Status: hosting.AccountStatus(strings.TrimSpace(q.Get("status"))),
		NodeID: strings.TrimSpace(q.Get("node_id")),
	}
	items, err := h.deps.Hosting.ListAccounts(r.Context(), actor, filter)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.Account{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleResellerCreateAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateAccountRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateAccount(r.Context(), actor, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.account.create", "account", created.ID, actor.ResellerID, created.ID, map[string]string{"username": created.Username})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleResellerGetAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	detail, err := h.deps.Hosting.GetAccountDetail(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, detail)
}

func (h *handler) handleResellerModifyAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.ModifyAccountRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.ModifyAccount(r.Context(), actor, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.account.modify", "account", updated.ID, actor.ResellerID, updated.ID, nil)
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleResellerUpgradeAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req upgradeAccountBody
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.UpgradeAccountPackage(r.Context(), actor, r.PathValue("id"), req.PackageID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.account.upgrade", "account", updated.ID, actor.ResellerID, updated.ID, map[string]string{"package_id": updated.PackageID})
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleResellerSuspendAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req suspendAccountBody
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.SuspendAccount(r.Context(), actor, r.PathValue("id"), req.Reason)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.account.suspend", "account", updated.ID, actor.ResellerID, updated.ID, map[string]string{"reason": updated.SuspendReason})
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleResellerUnsuspendAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	updated, err := h.deps.Hosting.UnsuspendAccount(r.Context(), actor, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.account.unsuspend", "account", updated.ID, actor.ResellerID, updated.ID, nil)
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleResellerResetPassword(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req resetPasswordBody
	if !decodeJSON(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if err := h.deps.Hosting.ResetAccountPassword(r.Context(), actor, id, req.Password); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.account.password_reset", "account", id, actor.ResellerID, id, nil)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"reset": true, "account_id": id})
}

func (h *handler) handleResellerTerminateAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.TerminateAccount(r.Context(), actor, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.account.terminate", "account", id, actor.ResellerID, id, nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- End-User cPanel Workspace ---

func (h *handler) handleCPanelGetAccount(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	detail, err := h.deps.Hosting.GetAccountDetail(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, detail)
}

func (h *handler) handleCPanelGetUsage(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	summary, err := h.deps.Hosting.GetAccountUsage(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, summary)
}

func (h *handler) handleCPanelListDomains(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListDomains(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelCreateDomain(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateDomainRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateDomain(r.Context(), actor, actor.AccountID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.domain.create", "domain", created.ID, actor.ResellerID, actor.AccountID, map[string]string{"domain": created.Domain})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleCPanelUpdateDomain(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.UpdateDomainRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, err := h.deps.Hosting.UpdateDomain(r.Context(), actor, actor.AccountID, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.domain.update", "domain", updated.ID, actor.ResellerID, actor.AccountID, map[string]string{"domain": updated.Domain})
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *handler) handleCPanelDeleteDomain(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	domID := r.PathValue("id")
	if err := h.deps.Hosting.DeleteDomain(r.Context(), actor, actor.AccountID, domID); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.domain.delete", "domain", domID, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}

type domainEnvBody struct {
	Env map[string]string `json:"env"`
}

func (h *handler) handleCPanelGetDomainEnv(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	env, err := h.deps.Hosting.ListDomainEnvVars(r.Context(), actor, actor.AccountID, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"env": env})
}

func (h *handler) handleCPanelPutDomainEnv(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req domainEnvBody
	if !decodeJSON(w, r, &req) {
		return
	}
	domID := r.PathValue("id")
	updated, err := h.deps.Hosting.PutDomainEnvVars(r.Context(), actor, actor.AccountID, domID, req.Env)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.domain.env_update", "domain", domID, actor.ResellerID, actor.AccountID, nil)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"env": updated})
}

func (h *handler) handleCPanelListRedirects(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListDomainRedirects(r.Context(), actor, actor.AccountID, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelCreateRedirect(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateDomainRedirectRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateDomainRedirect(r.Context(), actor, actor.AccountID, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.domain.redirect_create", "redirect", created.ID, actor.ResellerID, actor.AccountID, nil)
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleCPanelDeleteRedirect(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	ruleID := strings.TrimSpace(r.PathValue("ruleId"))
	if ruleID == "" {
		ruleID = strings.TrimSpace(r.URL.Query().Get("rule_id"))
	}
	if ruleID == "" {
		ruleID = strings.TrimSpace(r.URL.Query().Get("id"))
	}
	if ruleID == "" {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "redirect rule id is required")
		return
	}
	if err := h.deps.Hosting.DeleteDomainRedirect(r.Context(), actor, actor.AccountID, r.PathValue("id"), ruleID); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.domain.redirect_delete", "redirect", ruleID, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleCPanelListSecurityRules(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListDomainSecurityRules(r.Context(), actor, actor.AccountID, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelCreateSecurityRule(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateDomainSecurityRuleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateDomainSecurityRule(r.Context(), actor, actor.AccountID, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.domain.security_create", "security_rule", created.ID, actor.ResellerID, actor.AccountID, map[string]string{"kind": created.Kind})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleCPanelDeleteSecurityRule(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	ruleID := strings.TrimSpace(r.PathValue("ruleId"))
	if ruleID == "" {
		ruleID = strings.TrimSpace(r.URL.Query().Get("rule_id"))
	}
	if ruleID == "" {
		ruleID = strings.TrimSpace(r.URL.Query().Get("id"))
	}
	if ruleID == "" {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "security rule id is required")
		return
	}
	if err := h.deps.Hosting.DeleteDomainSecurityRule(r.Context(), actor, actor.AccountID, r.PathValue("id"), ruleID); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.domain.security_delete", "security_rule", ruleID, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- cPanel Databases, DB Users, Privileges & Valkey ---

func (h *handler) handleCPanelListDatabases(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListUserDatabases(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.UserDatabase{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelCreateDatabase(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateUserDatabaseRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateUserDatabase(r.Context(), actor, actor.AccountID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.database.create", "database", created.ID, actor.ResellerID, actor.AccountID, map[string]string{"db_name": created.DBName})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleCPanelDeleteDatabase(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeleteUserDatabase(r.Context(), actor, actor.AccountID, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.database.delete", "database", id, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleCPanelListDBUsers(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListUserDBUsers(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.UserDBUser{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelCreateDBUser(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateUserDBUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateUserDBUser(r.Context(), actor, actor.AccountID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.db_user.create", "db_user", created.ID, actor.ResellerID, actor.AccountID, map[string]string{"db_username": created.DBUsername})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleCPanelDeleteDBUser(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeleteUserDBUser(r.Context(), actor, actor.AccountID, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.db_user.delete", "db_user", id, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleCPanelListDBPrivileges(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	dbID := strings.TrimSpace(r.URL.Query().Get("database_id"))
	if dbID == "" {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "database_id query parameter is required")
		return
	}
	items, err := h.deps.Hosting.ListUserDBPrivileges(r.Context(), actor, actor.AccountID, dbID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.UserDBPrivilege{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelGrantDBPrivileges(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.GrantUserDBPrivilegesRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	grant, err := h.deps.Hosting.GrantUserDBPrivileges(r.Context(), actor, actor.AccountID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.db_privileges.grant", "database", grant.DatabaseID, actor.ResellerID, actor.AccountID, map[string]string{"db_user_id": grant.DBUserID})
	httpkit.WriteJSON(w, http.StatusOK, grant)
}

func (h *handler) handleCPanelRevokeDBPrivileges(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	dbID := strings.TrimSpace(r.URL.Query().Get("database_id"))
	dbUserID := strings.TrimSpace(r.URL.Query().Get("db_user_id"))
	if dbID == "" || dbUserID == "" {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "database_id and db_user_id query parameters are required")
		return
	}
	if err := h.deps.Hosting.RevokeUserDBPrivileges(r.Context(), actor, actor.AccountID, dbID, dbUserID); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.db_privileges.revoke", "database", dbID, actor.ResellerID, actor.AccountID, map[string]string{"db_user_id": dbUserID})
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleCPanelRotateValkey(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	creds, err := h.deps.Hosting.RotateValkeyACL(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.valkey.rotate", "account", actor.AccountID, actor.ResellerID, actor.AccountID, nil)
	httpkit.WriteJSON(w, http.StatusOK, creds)
}

// --- cPanel FTP, Cron, Backups & File Manager ---

func (h *handler) handleCPanelListFTP(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListFTPAccounts(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.FTPAccount{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelCreateFTP(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateFTPAccountRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateFTPAccount(r.Context(), actor, actor.AccountID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.ftp.create", "ftp_account", created.ID, actor.ResellerID, actor.AccountID, map[string]string{"login": created.Login})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleCPanelDeleteFTP(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeleteFTPAccount(r.Context(), actor, actor.AccountID, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.ftp.delete", "ftp_account", id, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleCPanelListCron(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListUserCronJobs(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.UserCronJob{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelCreateCron(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.CreateUserCronJobRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.CreateUserCronJob(r.Context(), actor, actor.AccountID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.cron.create", "cron_job", created.ID, actor.ResellerID, actor.AccountID, map[string]string{"name": created.Name})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleCPanelDeleteCron(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeleteUserCronJob(r.Context(), actor, actor.AccountID, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.cron.delete", "cron_job", id, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleCPanelListBackups(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	items, err := h.deps.Hosting.ListAccountBackups(r.Context(), actor, actor.AccountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.AccountBackup{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) handleCPanelCreateBackup(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req hosting.TriggerAccountBackupRequest
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	created, err := h.deps.Hosting.TriggerAccountBackup(r.Context(), actor, actor.AccountID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.backup.create", "backup", created.ID, actor.ResellerID, actor.AccountID, map[string]string{"kind": created.Kind})
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *handler) handleCPanelDeleteBackup(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.DeleteAccountBackup(r.Context(), actor, actor.AccountID, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.backup.delete", "backup", id, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleCPanelRestoreBackup(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	id := r.PathValue("id")
	if err := h.deps.Hosting.RestoreAccountBackup(r.Context(), actor, actor.AccountID, id); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.backup.restore", "backup", id, actor.ResellerID, actor.AccountID, nil)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"restored": true, "backup_id": id})
}

func (h *handler) handleCPanelDownloadBackup(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	backupID := strings.TrimSpace(r.PathValue("id"))

	// Defer header setting via buffering first chunk or writing headers on first Write
	// so authentication/not-found/decryption errors before streaming can return clean RFC 9457 JSON.
	dw := &deferredDownloadWriter{
		w:        w,
		filename: fmt.Sprintf("backup-%s.tar.gz", sanitizeHeaderFilename(backupID)),
	}
	if _, err := h.deps.Hosting.StreamAccountBackupDownload(r.Context(), actor, actor.AccountID, backupID, dw); err != nil {
		if !dw.started {
			writeDomainError(w, err)
		}
		return
	}
	if !dw.started {
		dw.writeHeaders()
	}
	h.recordHostingAudit(r, "hosting.backup.download", "backup", backupID, actor.ResellerID, actor.AccountID, nil)
}

type deferredDownloadWriter struct {
	w        http.ResponseWriter
	filename string
	started  bool
}

func (d *deferredDownloadWriter) writeHeaders() {
	d.started = true
	d.w.Header().Set("Content-Type", "application/gzip")
	d.w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, d.filename))
	d.w.WriteHeader(http.StatusOK)
}

func (d *deferredDownloadWriter) Write(p []byte) (int, error) {
	if !d.started {
		d.writeHeaders()
	}
	return d.w.Write(p)
}

func sanitizeHeaderFilename(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "archive"
	}
	return b.String()
}

// --- cPanel Jailed File Manager ---

type writeFileBody struct {
	Path          string `json:"path"`
	Content       string `json:"content,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
}

type deleteFileBody struct {
	Path string `json:"path"`
}

func (h *handler) handleCPanelFilesGet(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("mode")), "read") {
		h.handleCPanelReadFile(w, r)
		return
	}
	actor, _ := actorFromContext(r.Context())
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	items, err := h.deps.Hosting.ListUserFiles(r.Context(), actor, actor.AccountID, relPath)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []hosting.UserFileEntry{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"path": relPath, "items": items})
}

func (h *handler) handleCPanelReadFile(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	data, err := h.deps.Hosting.ReadUserFile(r.Context(), actor, actor.AccountID, relPath)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"path":           relPath,
		"content":        string(data),
		"content_base64": base64.StdEncoding.EncodeToString(data),
		"size_bytes":     len(data),
	})
}

func (h *handler) handleCPanelWriteFile(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	var req writeFileBody
	if !decodeJSONWithLimit(w, r, &req, maxFileBodyBytes) {
		return
	}
	var payload []byte
	if req.ContentBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(req.ContentBase64)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid content_base64 encoding")
			return
		}
		payload = decoded
	} else {
		payload = []byte(req.Content)
	}
	if err := h.deps.Hosting.WriteUserFile(r.Context(), actor, actor.AccountID, req.Path, payload); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.file.write", "file", req.Path, actor.ResellerID, actor.AccountID, nil)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"path": req.Path, "size_bytes": len(payload)})
}

func (h *handler) handleCPanelDeleteFile(w http.ResponseWriter, r *http.Request) {
	actor, _ := actorFromContext(r.Context())
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if relPath == "" {
		var req deleteFileBody
		if !decodeOptionalJSON(w, r, &req) {
			return
		}
		relPath = strings.TrimSpace(req.Path)
	}
	if relPath == "" {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "file path is required")
		return
	}
	if err := h.deps.Hosting.DeleteUserFile(r.Context(), actor, actor.AccountID, relPath); err != nil {
		writeDomainError(w, err)
		return
	}
	h.recordHostingAudit(r, "hosting.file.delete", "file", relPath, actor.ResellerID, actor.AccountID, nil)
	w.WriteHeader(http.StatusNoContent)
}
