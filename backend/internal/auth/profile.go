package auth

import (
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

var phoneRe = regexp.MustCompile(`^\+86 1[3-9]\d{9}$`)

func hasControl(s string) bool {
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func (s *Service) GetProfile(w http.ResponseWriter, r *http.Request) {
	u := FromContext(r.Context())
	var display, email, phone string
	var created time.Time
	var last *time.Time
	var mfa bool
	if err := s.DB.QueryRow(r.Context(), `SELECT display_name,email,phone,created_at,last_login_at,totp_enabled FROM users WHERE id=$1`, u.ID).
		Scan(&display, &email, &phone, &created, &last, &mfa); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{
		"username": u.Username, "display_name": display, "email": email, "phone": phone,
		"roles": u.Roles, "created_at": created, "last_login_at": last, "mfa_enabled": mfa,
	})
}

func (s *Service) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Phone       string `json:"phone"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.Email = strings.TrimSpace(req.Email)
	req.Phone = strings.TrimSpace(req.Phone)
	if n := utf8.RuneCountInString(req.DisplayName); n < 1 || n > 64 || hasControl(req.DisplayName) {
		httpx.Fail(w, r, httpx.BadRequest("display_name must be 1-64 characters without control characters"))
		return
	}
	if req.Email == "" {
		httpx.Fail(w, r, httpx.BadRequest("email is required"))
		return
	}
	a, err := mail.ParseAddress(req.Email)
	if err != nil || a.Address != req.Email || len(req.Email) > 254 || hasControl(req.Email) {
		httpx.Fail(w, r, httpx.BadRequest("invalid email"))
		return
	}
	if req.Phone == "" {
		httpx.Fail(w, r, httpx.BadRequest("phone is required"))
		return
	}
	if !phoneRe.MatchString(req.Phone) {
		httpx.Fail(w, r, httpx.BadRequest("phone must match +86 13800138000"))
		return
	}
	u := FromContext(r.Context())
	var od, oe, op string
	if err := s.DB.QueryRow(r.Context(), `SELECT display_name,email,phone FROM users WHERE id=$1`, u.ID).Scan(&od, &oe, &op); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET display_name=$2,email=$3,phone=$4,updated_at=now() WHERE id=$1`, u.ID, req.DisplayName, req.Email, req.Phone); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: u.ID, Action: "auth.profile_update", ResourceType: "user", ResourceID: u.ID,
		Before: map[string]any{"display_name": od, "email": oe, "phone": op},
		After:  map[string]any{"display_name": req.DisplayName, "email": req.Email, "phone": req.Phone}})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}
