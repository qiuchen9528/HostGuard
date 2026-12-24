package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

func idleTimeout() time.Duration {
	if n, err := strconv.Atoi(os.Getenv("HG_SESSION_IDLE_MIN")); err == nil && n > 0 {
		return time.Duration(n) * time.Minute
	}
	return 30 * time.Minute
}

func passwordChangeAllowed(p string) bool {
	for _, s := range []string{"/auth/me", "/auth/password", "/auth/logout"} {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

func (s *Service) ChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Old string `json:"old_password"`
		New string `json:"new_password"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	u := FromContext(r.Context())
	var hash string
	if err := s.DB.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id=$1`, u.ID).Scan(&hash); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Old)) != nil {
		httpx.Fail(w, r, httpx.NewError(400, "invalid_old_password", "current password is incorrect"))
		return
	}
	if req.New == req.Old {
		httpx.Fail(w, r, httpx.BadRequest("new password must differ"))
		return
	}
	if err := ValidatePasswordStrength(req.New); err != nil {
		httpx.Fail(w, r, httpx.BadRequest(err.Error()))
		return
	}
	h, err := HashPassword(req.New)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET password_hash=$2, must_change_password=false, updated_at=now() WHERE id=$1`, u.ID, h); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_, _ = s.DB.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1 AND id<>$2`, u.ID, u.SessionID)
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: u.ID, Action: "auth.password_change", ResourceType: "user", ResourceID: u.ID})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

func (s *Service) ListSessions(w http.ResponseWriter, r *http.Request) {
	u := FromContext(r.Context())
	rows, err := s.DB.Query(r.Context(), `SELECT id, COALESCE(source_ip,''), created_at, last_seen_at, expires_at FROM sessions WHERE user_id=$1 AND expires_at>now() ORDER BY last_seen_at DESC`, u.ID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, ip string
		var ca, ls, ex time.Time
		if rows.Scan(&id, &ip, &ca, &ls, &ex) == nil {
			items = append(items, map[string]any{"id": sessionRef(id), "source_ip": ip, "created_at": ca, "last_seen_at": ls, "expires_at": ex, "current": id == u.SessionID})
		}
	}
	httpx.JSON(w, 200, map[string]any{"items": items})
}

// sessionRef exposes a non-secret handle (prefix of sha256) instead of the raw session id.
func sessionRef(id string) string {
	h := sha256.Sum256([]byte(id))
	return hex.EncodeToString(h[:])[:16]
}

func (s *Service) RevokeSession(w http.ResponseWriter, r *http.Request) {
	u := FromContext(r.Context())
	ref := chi.URLParam(r, "id")
	ct, err := s.DB.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1 AND left(encode(sha256(id::bytea),'hex'),16)=$2`, u.ID, ref)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: u.ID, Action: "auth.session_revoke", ResourceType: "session", ResourceID: ref})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

func (s *Service) RevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	u := FromContext(r.Context())
	ct, err := s.DB.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1 AND id<>$2`, u.ID, u.SessionID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: u.ID, Action: "auth.session_revoke_all", ResourceType: "user", ResourceID: u.ID})
	httpx.JSON(w, 200, map[string]any{"revoked": ct.RowsAffected()})
}
