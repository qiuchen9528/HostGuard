package httpx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type ctxKey int

const requestIDKey ctxKey = 1

type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func NewError(status int, code, msg string) *Error { return &Error{status, code, msg} }

var (
	ErrNotFound     = NewError(404, "not_found", "resource not found")
	ErrUnauthorized = NewError(401, "unauthorized", "authentication required")
	ErrForbidden    = NewError(403, "forbidden", "permission denied")
)

func BadRequest(msg string) *Error { return NewError(400, "bad_request", msg) }
func Conflict(msg string) *Error   { return NewError(409, "conflict", msg) }

func RequestID(ctx context.Context) string {
	v, _ := ctx.Value(requestIDKey).(string)
	return v
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if id == "" || len(id) > 64 {
			id = newID()
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey, id)))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(c int) { s.status = c; s.ResponseWriter.WriteHeader(c) }

func LogMiddleware(log *slog.Logger, module string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			st := time.Now()
			sw := &statusWriter{ResponseWriter: w, status: 200}
			next.ServeHTTP(sw, r)
			Observe(r.Method, sw.status, time.Since(st))
			log.Info("http", "module", module, "request_id", RequestID(r.Context()), "method", r.Method,
				"path", r.URL.Path, "status", sw.status, "duration_ms", time.Since(st).Milliseconds())
		})
	}
}

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func Fail(w http.ResponseWriter, r *http.Request, err error) {
	var he *Error
	if !errors.As(err, &he) {
		slog.Error("internal error", "request_id", RequestID(r.Context()), "path", r.URL.Path, "err", err)
		he = NewError(500, "internal_error", "internal server error")
	}
	JSON(w, he.Status, map[string]any{"error": he, "request_id": RequestID(r.Context())})
}

const maxBody = 8 << 20

func Decode(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return BadRequest("invalid JSON body")
	}
	return nil
}

var trustedProxies = parseCIDRs(envOr("HG_TRUSTED_PROXIES", "127.0.0.1/32,::1/128,172.16.0.0/12"))

func envOr(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func parseCIDRs(s string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range strings.Split(s, ",") {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func isTrusted(ip net.IP) bool {
	for _, n := range trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP returns the peer address, honouring X-Real-IP only when the peer is a trusted proxy.
func ClientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	if peer := net.ParseIP(h); peer != nil && isTrusted(peer) {
		if xr := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); xr != nil {
			return xr.String()
		}
	}
	return h
}

func Page(r *http.Request) (limit, offset int) {
	limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ = strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	return
}

func QueryList(r *http.Request, k string) []string {
	v := r.URL.Query().Get(k)
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}
