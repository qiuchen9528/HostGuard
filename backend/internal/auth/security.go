package auth

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

type securitySettings struct {
	RequireMFA bool `json:"require_mfa"`
}

func (s *Service) securitySettings(r *http.Request) securitySettings {
	var v securitySettings
	var raw []byte
	if s.DB.QueryRow(r.Context(), `SELECT value FROM system_settings WHERE key='security'`).Scan(&raw) == nil {
		_ = json.Unmarshal(raw, &v)
	}
	return v
}

func mfaSetupAllowed(p string) bool {
	if strings.HasSuffix(p, "/auth/me") || strings.HasSuffix(p, "/auth/logout") {
		return true
	}
	return strings.Contains(p, "/auth/mfa")
}

func (s *Service) mfaEnabled(r *http.Request, uid string) bool {
	var on bool
	_ = s.DB.QueryRow(r.Context(), `SELECT totp_enabled FROM users WHERE id=$1`, uid).Scan(&on)
	return on
}

func (s *Service) GetSecuritySettings(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, 200, s.securitySettings(r))
}

func (s *Service) UpdateSecuritySettings(w http.ResponseWriter, r *http.Request) {
	var req securitySettings
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	uid := UserID(r.Context())
	if req.RequireMFA && !s.mfaEnabled(r, uid) {
		httpx.Fail(w, r, httpx.NewError(409, "mfa_not_enabled", "enable MFA on your own account before enforcing it globally"))
		return
	}
	old := s.securitySettings(r)
	raw, _ := json.Marshal(req)
	if _, err := s.DB.Exec(r.Context(), `INSERT INTO system_settings(key,value) VALUES('security',$1::jsonb) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, string(raw)); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: uid, Action: "settings.security_update", ResourceType: "settings", ResourceID: "security", Before: old, After: req})
	httpx.JSON(w, 200, req)
}
