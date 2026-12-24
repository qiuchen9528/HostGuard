package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/httpx"
	"golang.org/x/crypto/bcrypt"
)

const totpPeriod = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b32.EncodeToString(b)
}

func totpAt(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000), nil
}

func verifyTOTP(secret, code string, lastStep int64, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 || secret == "" {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for d := int64(-1); d <= 1; d++ {
		st := cur + d
		if st <= lastStep {
			continue
		}
		c, err := totpAt(secret, st)
		if err == nil && hmac.Equal([]byte(c), []byte(code)) {
			return st, true
		}
	}
	return 0, false
}

func (s *Service) MFAStatus(w http.ResponseWriter, r *http.Request) {
	var on bool
	_ = s.DB.QueryRow(r.Context(), `SELECT totp_enabled FROM users WHERE id=$1`, UserID(r.Context())).Scan(&on)
	httpx.JSON(w, 200, map[string]any{"enabled": on})
}

func (s *Service) MFASetup(w http.ResponseWriter, r *http.Request) {
	u := FromContext(r.Context())
	var on bool
	if err := s.DB.QueryRow(r.Context(), `SELECT totp_enabled FROM users WHERE id=$1`, u.ID).Scan(&on); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if on {
		httpx.Fail(w, r, httpx.NewError(409, "mfa_enabled", "mfa already enabled"))
		return
	}
	sec := newTOTPSecret()
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET totp_pending=$2 WHERE id=$1`, u.ID, sec); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	uri := fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=HostGuard&period=%d&digits=6",
		url.PathEscape("HostGuard:"+u.Username), sec, totpPeriod)
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 200, map[string]string{"secret": sec, "otpauth_uri": uri})
}

type mfaReq struct {
	Code   string `json:"code"`
	Secret string `json:"password"`
}

func (s *Service) MFAEnable(w http.ResponseWriter, r *http.Request) {
	var req mfaReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	ctx := r.Context()
	uid := UserID(ctx)
	var pending *string
	if err := s.DB.QueryRow(ctx, `SELECT totp_pending FROM users WHERE id=$1`, uid).Scan(&pending); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if pending == nil {
		httpx.Fail(w, r, httpx.NewError(400, "mfa_not_setup", "call setup first"))
		return
	}
	st, ok := verifyTOTP(*pending, req.Code, 0, time.Now())
	if !ok {
		httpx.Fail(w, r, httpx.NewError(400, "invalid_otp", "invalid code"))
		return
	}
	if _, err := s.DB.Exec(ctx, `UPDATE users SET totp_secret=totp_pending, totp_pending=NULL, totp_enabled=true, totp_last_step=$2 WHERE id=$1`, uid, st); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: uid, Action: "auth.mfa_enable", ResourceType: "user", ResourceID: uid})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

func (s *Service) MFADisable(w http.ResponseWriter, r *http.Request) {
	var req mfaReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	ctx := r.Context()
	uid := UserID(ctx)
	var hash string
	var sec *string
	var last int64
	if err := s.DB.QueryRow(ctx, `SELECT password_hash,totp_secret,totp_last_step FROM users WHERE id=$1`, uid).Scan(&hash, &sec, &last); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Secret)) != nil || sec == nil {
		httpx.Fail(w, r, httpx.NewError(400, "invalid_credentials", "invalid password or code"))
		return
	}
	if _, ok := verifyTOTP(*sec, req.Code, last, time.Now()); !ok {
		httpx.Fail(w, r, httpx.NewError(400, "invalid_credentials", "invalid password or code"))
		return
	}
	if _, err := s.DB.Exec(ctx, `UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_enabled=false, totp_last_step=0 WHERE id=$1`, uid); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: uid, Action: "auth.mfa_disable", ResourceType: "user", ResourceID: uid})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}
