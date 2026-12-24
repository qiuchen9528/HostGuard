package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/hostguard/hostguard/backend/internal/httpx"
)

const captchaChars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

const captchaLen = 5

func rnd(n int) int {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(v.Int64())
}

func captchaHash(id, code string) string {
	h := sha256.Sum256([]byte(id + "|" + strings.ToUpper(strings.TrimSpace(code))))
	return hex.EncodeToString(h[:])
}

func captchaSVG(code string) string {
	var b strings.Builder
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" width="140" height="40" viewBox="0 0 140 40"><rect width="140" height="40" rx="8" fill="#eef3ff"/>`)
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="hsl(%d,60%%,65%%)" stroke-width="1"/>`, rnd(140), rnd(40), rnd(140), rnd(40), rnd(360))
	}
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&b, `<circle cx="%d" cy="%d" r="1" fill="hsl(%d,50%%,60%%)"/>`, rnd(140), rnd(40), rnd(360))
	}
	for i, c := range code {
		x, y := 12+i*25+rnd(5), 27+rnd(7)
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-family="Verdana,Arial,sans-serif" font-size="%d" font-weight="bold" fill="hsl(%d,65%%,38%%)" transform="rotate(%d %d %d)">%c</text>`,
			x, y, 20+rnd(6), 200+rnd(60), rnd(40)-20, x, y, c)
	}
	b.WriteString(`</svg>`)
	return b.String()
}

func (s *Service) Captcha(w http.ResponseWriter, r *http.Request) {
	code := make([]byte, captchaLen)
	for i := range code {
		code[i] = captchaChars[rnd(len(captchaChars))]
	}
	id := token(16)
	ctx := r.Context()
	_, _ = s.DB.Exec(ctx, `DELETE FROM captchas WHERE expires_at<now()`)
	if _, err := s.DB.Exec(ctx, `INSERT INTO captchas(id,code_hash,expires_at) VALUES($1,$2,$3)`,
		id, captchaHash(id, string(code)), time.Now().Add(5*time.Minute)); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 200, map[string]string{
		"captcha_id": id,
		"image":      "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(captchaSVG(string(code)))),
	})
}

func (s *Service) verifyCaptcha(ctx context.Context, id, code string) bool {
	if id == "" || code == "" || len(id) > 64 {
		return false
	}
	var h string
	err := s.DB.QueryRow(ctx, `DELETE FROM captchas WHERE id=$1 AND expires_at>now() RETURNING code_hash`, id).Scan(&h)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(h), []byte(captchaHash(id, code))) == 1
}
