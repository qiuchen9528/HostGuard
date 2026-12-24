package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/httpx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

const cookieName = "hg_session"

type ctxKey int

const userKey ctxKey = 1

type User struct {
	ID          string          `json:"id"`
	Username    string          `json:"username"`
	DisplayName string          `json:"display_name"`
	Roles       []string        `json:"roles"`
	Perms       map[string]bool `json:"-"`
	PermList    []string        `json:"permissions"`
	CSRF        string          `json:"-"`
	MustChange  bool            `json:"must_change_password"`
	SessionID   string          `json:"-"`
}

func (u *User) Can(p string) bool { return u != nil && u.Perms[p] }

func FromContext(ctx context.Context) *User {
	u, _ := ctx.Value(userKey).(*User)
	return u
}

func UserID(ctx context.Context) string {
	if u := FromContext(ctx); u != nil {
		return u.ID
	}
	return ""
}

type Service struct {
	DB          *pgxpool.Pool
	Audit       *audit.Logger
	TTL         time.Duration
	Secure      bool
	MaxFailures int
}

func token(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func ValidatePasswordStrength(pw string) error {
	if len(pw) < 12 {
		return errors.New("password must be at least 12 characters")
	}
	var up, low, dig, sym bool
	for _, c := range pw {
		switch {
		case unicode.IsUpper(c):
			up = true
		case unicode.IsLower(c):
			low = true
		case unicode.IsDigit(c):
			dig = true
		default:
			sym = true
		}
	}
	if !(up && low && dig && sym) {
		return errors.New("password must contain upper, lower, digit and symbol")
	}
	return nil
}

func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(b), err
}

func (s *Service) EnsureBootstrapAdmin(ctx context.Context, username, pw string) error {
	if username == "" {
		return nil
	}
	var n int
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if err := ValidatePasswordStrength(pw); err != nil {
		return fmt.Errorf("bootstrap demo-admin: %w", err)
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, `WITH u AS (INSERT INTO users(username,password_hash,display_name,must_change_password) VALUES($1,$2,$1,true) RETURNING id)
		INSERT INTO user_roles SELECT u.id, r.id FROM u, roles r WHERE r.name='super_admin'`, username, h)
	return err
}

func (s *Service) loadUser(ctx context.Context, uid string) (*User, error) {
	u := &User{Perms: map[string]bool{}}
	err := s.DB.QueryRow(ctx, `SELECT id::text, username, display_name, must_change_password FROM users WHERE id=$1 AND status='active'`, uid).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.MustChange)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, `SELECT DISTINCT r.name, p.code FROM user_roles ur JOIN roles r ON r.id=ur.role_id
		JOIN role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id WHERE ur.user_id=$1`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := map[string]bool{}
	for rows.Next() {
		var r, p string
		if err := rows.Scan(&r, &p); err != nil {
			return nil, err
		}
		if !roles[r] {
			roles[r] = true
			u.Roles = append(u.Roles, r)
		}
		if !u.Perms[p] {
			u.Perms[p] = true
			u.PermList = append(u.PermList, p)
		}
	}
	return u, rows.Err()
}

type loginReq struct {
	Username    string `json:"username"`
	Secret      string `json:"password"`
	CaptchaID   string `json:"captcha_id"`
	CaptchaCode string `json:"captcha_code"`
	OTPCode     string `json:"otp_code"`
}

var errBadLogin = httpx.NewError(401, "invalid_credentials", "invalid username or password")

func (s *Service) Login(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !loginLimiter.allow(httpx.ClientIP(r)) {
		httpx.Fail(w, r, httpx.NewError(429, "rate_limited", "too many login attempts, try later"))
		return
	}
	if !s.verifyCaptcha(r.Context(), req.CaptchaID, req.CaptchaCode) {
		httpx.Fail(w, r, httpx.NewError(400, "invalid_captcha", "invalid or expired captcha"))
		return
	}
	ctx := r.Context()
	var uid, hash string
	var failed int
	var locked *time.Time
	var mfaOn bool
	var totpSec *string
	var lastStep int64
	err := s.DB.QueryRow(ctx, `SELECT id::text,password_hash,failed_logins,locked_until,totp_enabled,totp_secret,totp_last_step FROM users WHERE username=$1 AND status='active'`,
		req.Username).Scan(&uid, &hash, &failed, &locked, &mfaOn, &totpSec, &lastStep)
	if errors.Is(err, pgx.ErrNoRows) {
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$12$000000000000000000000uGZk0o3m7v8xZ1Y8bH0rJ1k5vB8c2W"), []byte(req.Secret))
		httpx.Fail(w, r, errBadLogin)
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if locked != nil && locked.After(time.Now()) {
		_ = bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Secret))
		httpx.Fail(w, r, errBadLogin)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Secret)) != nil {
		failed++
		var lock any
		if failed >= s.MaxFailures {
			lock = time.Now().Add(15 * time.Minute)
			failed = 0
		}
		_, _ = s.DB.Exec(ctx, `UPDATE users SET failed_logins=$2, locked_until=$3 WHERE id=$1`, uid, failed, lock)
		_ = s.Audit.Record(ctx, r, audit.Entry{UserID: uid, Action: "auth.login_failed", ResourceType: "user", ResourceID: uid})
		httpx.Fail(w, r, errBadLogin)
		return
	}
	if mfaOn {
		if req.OTPCode == "" {
			httpx.Fail(w, r, httpx.NewError(401, "mfa_required", "one-time code required"))
			return
		}
		st, ok := verifyTOTP(deref(totpSec), req.OTPCode, lastStep, time.Now())
		if !ok {
			failed++
			var lock any
			if failed >= s.MaxFailures {
				lock = time.Now().Add(15 * time.Minute)
				failed = 0
			}
			_, _ = s.DB.Exec(ctx, `UPDATE users SET failed_logins=$2, locked_until=$3 WHERE id=$1`, uid, failed, lock)
			_ = s.Audit.Record(ctx, r, audit.Entry{UserID: uid, Action: "auth.mfa_failed", ResourceType: "user", ResourceID: uid})
			httpx.Fail(w, r, httpx.NewError(401, "invalid_otp", "invalid one-time code"))
			return
		}
		tag, err := s.DB.Exec(ctx, `UPDATE users SET totp_last_step=$2 WHERE id=$1 AND totp_last_step<$2`, uid, st)
		if err != nil || tag.RowsAffected() == 0 {
			httpx.Fail(w, r, httpx.NewError(401, "invalid_otp", "invalid one-time code"))
			return
		}
	}
	sid, csrf := token(32), token(24)
	if _, err := s.DB.Exec(ctx, `INSERT INTO sessions(id,user_id,csrf_token,source_ip,expires_at) VALUES($1,$2,$3,$4,$5)`,
		sid, uid, csrf, httpx.ClientIP(r), time.Now().Add(s.TTL)); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_, _ = s.DB.Exec(ctx, `UPDATE users SET failed_logins=0, locked_until=NULL, last_login_at=now() WHERE id=$1`, uid)
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: uid, Action: "auth.login", ResourceType: "user", ResourceID: uid})
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: sid, Path: "/", HttpOnly: true, Secure: s.Secure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(s.TTL.Seconds())})
	u, err := s.loadUser(ctx, uid)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"user": u, "csrf_token": csrf})
}

func (s *Service) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		_, _ = s.DB.Exec(r.Context(), `DELETE FROM sessions WHERE id=$1`, c.Value)
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: UserID(r.Context()), Action: "auth.logout", ResourceType: "user", ResourceID: UserID(r.Context())})
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: s.Secure, MaxAge: -1, SameSite: http.SameSiteStrictMode})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

func (s *Service) Me(w http.ResponseWriter, r *http.Request) {
	u := FromContext(r.Context())
	httpx.JSON(w, 200, map[string]any{"user": u, "csrf_token": u.CSRF})
}

func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil {
			httpx.Fail(w, r, httpx.ErrUnauthorized)
			return
		}
		var uid, csrf string
		var seen time.Time
		err = s.DB.QueryRow(r.Context(), `SELECT user_id::text, csrf_token, last_seen_at FROM sessions WHERE id=$1 AND expires_at>now()`, c.Value).Scan(&uid, &csrf, &seen)
		if err != nil {
			httpx.Fail(w, r, httpx.ErrUnauthorized)
			return
		}
		if time.Since(seen) > idleTimeout() {
			_, _ = s.DB.Exec(r.Context(), `DELETE FROM sessions WHERE id=$1`, c.Value)
			httpx.Fail(w, r, httpx.NewError(401, "session_idle", "session expired due to inactivity"))
			return
		}
		if time.Since(seen) > time.Minute {
			_, _ = s.DB.Exec(r.Context(), `UPDATE sessions SET last_seen_at=now() WHERE id=$1`, c.Value)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(csrf)) != 1 {
				httpx.Fail(w, r, httpx.NewError(403, "csrf_failed", "invalid CSRF token"))
				return
			}
		}
		u, err := s.loadUser(r.Context(), uid)
		if err != nil {
			httpx.Fail(w, r, httpx.ErrUnauthorized)
			return
		}
		u.CSRF, u.SessionID = csrf, c.Value
		if u.MustChange && !passwordChangeAllowed(r.URL.Path) {
			httpx.Fail(w, r, httpx.NewError(403, "password_change_required", "password change required"))
			return
		}
		if !mfaSetupAllowed(r.URL.Path) && s.securitySettings(r).RequireMFA && !s.mfaEnabled(r, uid) {
			httpx.Fail(w, r, httpx.NewError(403, "mfa_setup_required", "administrator requires MFA; enable it in user settings"))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

func Require(perm string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !FromContext(r.Context()).Can(perm) {
				httpx.Fail(w, r, httpx.ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func WithUser(ctx context.Context, u *User) context.Context {
	return context.WithValue(ctx, userKey, u)
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
