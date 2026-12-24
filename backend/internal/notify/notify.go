package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/auth"
	"github.com/hostguard/hostguard/backend/internal/event"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

type Service struct {
	DB       *pgxpool.Pool
	Audit    *audit.Logger
	Log      *slog.Logger
	SMTPAddr string
	SMTPFrom string
	HTTP     *http.Client
	larkOnce sync.Once
	larkSt   *larkState
}

type Channel struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Type        string          `json:"type"`
	Config      json.RawMessage `json:"config"`
	MinSeverity string          `json:"min_severity"`
	Enabled     bool            `json:"enabled"`
}

type cfg struct {
	URL           string   `json:"url"`
	Secret        string   `json:"secret,omitempty"`
	HasSecret     bool     `json:"has_secret,omitempty"`
	AtAll         bool     `json:"at_all,omitempty"`
	AtMobiles     []string `json:"at_mobiles,omitempty"`
	To            []string `json:"to,omitempty"`
	SMTPHost      string   `json:"smtp_host,omitempty"`
	SMTPPort      int      `json:"smtp_port,omitempty"`
	SMTPTLS       string   `json:"smtp_tls,omitempty"`
	SMTPUser      string   `json:"smtp_user,omitempty"`
	SMTPPass      string   `json:"smtp_pass,omitempty"`
	HasPass       bool     `json:"has_smtp_pass,omitempty"`
	SMTPFrom      string   `json:"smtp_from,omitempty"`
	AppID         string   `json:"app_id,omitempty"`
	AppSecret     string   `json:"app_secret,omitempty"`
	HasAppSecret  bool     `json:"has_app_secret,omitempty"`
	ReceiveIDType string   `json:"receive_id_type,omitempty"`
	ReceiveIDs    []string `json:"receive_ids,omitempty"`
}

var botHosts = map[string][]string{
	"feishu":   {"open.feishu.cn", "open.larksuite.com"},
	"dingtalk": {"oapi.dingtalk.com"},
	"wecom":    {"qyapi.weixin.qq.com"},
}

func (s *Service) client() *http.Client {
	if s.HTTP == nil {
		d := &net.Dialer{Timeout: 12 * time.Second, Resolver: &net.Resolver{PreferGo: true}, Control: func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(h); ip == nil || blockedIP(ip) {
				return fmt.Errorf("destination %s not allowed", h)
			}
			return nil
		}}
		s.HTTP = &http.Client{
			Timeout:       20 * time.Second,
			Transport:     &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp4", addr) }, TLSHandshakeTimeout: 5 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return s.HTTP
}

const selCols = `id::text,name,type,config,min_severity,enabled`

func (s *Service) Notify(ctx context.Context, alertID string, ev *event.Event) {
	rows, err := s.DB.Query(ctx, `SELECT `+selCols+` FROM notification_channels WHERE enabled`)
	if err != nil {
		return
	}
	var chs []Channel
	for rows.Next() {
		var c Channel
		if rows.Scan(&c.ID, &c.Name, &c.Type, &c.Config, &c.MinSeverity, &c.Enabled) == nil {
			chs = append(chs, c)
		}
	}
	rows.Close()
	for _, c := range chs {
		if event.SeverityRank(ev.Rule.Priority) < event.SeverityRank(event.MapPriority(c.MinSeverity)) {
			continue
		}
		go func(c Channel) {
			cx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := s.send(cx, c, alertID, ev); err != nil {
				httpx.M.Add("hostguard_notify_errors_total", 1)
				if s.Log != nil {
					s.Log.Warn("notify failed", "channel", c.Name, "err", err)
				}
			}
		}(c)
	}
}

func sv(p *string) string {
	if p == nil || *p == "" {
		return "-"
	}
	return *p
}

func clip(v string, n int) string {
	r := []rune(v)
	if len(r) > n {
		return string(r[:n]) + "..."
	}
	return v
}

func alertText(alertID string, ev *event.Event) (string, string) {
	title := fmt.Sprintf("[HostGuard][%s] %s", ev.Rule.Priority, ev.Rule.Name)
	lines := []string{
		title,
		"主机: " + ev.Hostname,
		"时间: " + ev.EventTime.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02 15:04:05"),
		"用户: " + sv(ev.User.Name),
		"进程: " + sv(ev.Process.Name) + " (父进程 " + sv(ev.Process.Parent) + ")",
		"命令行: " + clip(sv(ev.Process.Cmdline), 300),
	}
	if ev.File.Path != nil && *ev.File.Path != "" {
		lines = append(lines, "文件: "+clip(*ev.File.Path, 300))
	}
	if ev.Network.RemoteIP != nil && *ev.Network.RemoteIP != "" {
		lines = append(lines, "远端: "+*ev.Network.RemoteIP)
	}
	lines = append(lines, "告警ID: "+alertID)
	return title, strings.Join(lines, "\n")
}

func sign(key, msg string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(msg))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func botBody(typ string, cf cfg, text string, now time.Time) (string, any) {
	u := cf.URL
	switch typ {
	case "dingtalk":
		if cf.Secret != "" {
			ts := strconv.FormatInt(now.UnixMilli(), 10)
			sep := "?"
			if strings.Contains(u, "?") {
				sep = "&"
			}
			u += sep + "timestamp=" + ts + "&sign=" + url.QueryEscape(sign(cf.Secret, ts+"\n"+cf.Secret))
		}
		at := map[string]any{"isAtAll": cf.AtAll}
		if len(cf.AtMobiles) > 0 {
			at["atMobiles"] = cf.AtMobiles
			for _, m := range cf.AtMobiles {
				text += " @" + m
			}
		}
		return u, map[string]any{"msgtype": "text", "text": map[string]string{"content": text}, "at": at}
	case "wecom":
		t := map[string]any{"content": text}
		var ms []string
		ms = append(ms, cf.AtMobiles...)
		if cf.AtAll {
			ms = append(ms, "@all")
		}
		if len(ms) > 0 {
			t["mentioned_mobile_list"] = ms
		}
		return u, map[string]any{"msgtype": "text", "text": t}
	case "feishu":
		if cf.AtAll {
			text += "\n<at user_id=\"all\">所有人</at>"
		}
		b := map[string]any{"msg_type": "text", "content": map[string]string{"text": text}}
		if cf.Secret != "" {
			ts := strconv.FormatInt(now.Unix(), 10)
			b["timestamp"] = ts
			b["sign"] = sign(ts+"\n"+cf.Secret, "")
		}
		return u, b
	}
	return u, nil
}

func checkBotResp(typ string, body []byte) error {
	var r struct {
		ErrCode    *int   `json:"errcode"`
		ErrMsg     string `json:"errmsg"`
		Code       *int   `json:"code"`
		Msg        string `json:"msg"`
		StatusCode *int   `json:"StatusCode"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return fmt.Errorf("unexpected response: %s", clip(string(body), 200))
	}
	switch typ {
	case "dingtalk", "wecom":
		if r.ErrCode == nil || *r.ErrCode != 0 {
			return fmt.Errorf("errcode %v: %s", deref(r.ErrCode), r.ErrMsg)
		}
	case "feishu":
		if r.Code != nil && *r.Code != 0 {
			return fmt.Errorf("code %d: %s", *r.Code, r.Msg)
		}
		if r.Code == nil && (r.StatusCode == nil || *r.StatusCode != 0) {
			return fmt.Errorf("unexpected response: %s", clip(string(body), 200))
		}
	}
	return nil
}

func deref(p *int) any {
	if p == nil {
		return "none"
	}
	return *p
}

func (s *Service) post(ctx context.Context, typ, u string, body any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := s.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("status %d: %s", resp.StatusCode, clip(string(rb), 200))
	}
	if botHosts[typ] != nil {
		return checkBotResp(typ, rb)
	}
	return nil
}

func (s *Service) send(ctx context.Context, c Channel, alertID string, ev *event.Event) error {
	var cf cfg
	_ = json.Unmarshal(c.Config, &cf)
	title, text := alertText(alertID, ev)
	return s.deliver(ctx, c.Type, cf, title, text, map[string]any{"alert_id": alertID, "severity": alertSeverity(ev), "rule": ev.Rule.Name, "hostname": ev.Hostname, "event_time": ev.EventTime, "text": text})
}

func (s *Service) deliver(ctx context.Context, typ string, cf cfg, title, text string, hook map[string]any) error {
	switch typ {
	case "feishu_app":
		id, _ := hook["alert_id"].(string)
		sev, _ := hook["severity"].(string)
		return s.sendFeishuApp(ctx, cf, alertCard(id, strings.ToUpper(sev), title, text, "", cf.AtAll))
	case "webhook":
		return s.post(ctx, typ, cf.URL, hook)
	case "dingtalk", "wecom", "feishu":
		u, body := botBody(typ, cf, text, time.Now())
		return s.post(ctx, typ, u, body)
	case "email":
		if cf.SMTPHost != "" {
			if !validRecipients(cf.To) {
				return fmt.Errorf("invalid recipients")
			}
			return sendSMTP(ctx, cf, title, text)
		}
		if s.SMTPAddr == "" || len(cf.To) == 0 {
			return fmt.Errorf("smtp not configured")
		}
		if !validRecipients(cf.To) {
			return fmt.Errorf("invalid recipients")
		}
		subj := mime.QEncoding.Encode("utf-8", headerSafe(title))
		msg := "From: " + headerSafe(s.SMTPFrom) + "\r\nTo: " + strings.Join(cf.To, ",") + "\r\nSubject: " + subj +
			"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + strings.ReplaceAll(text, "\n", "\r\n") + "\r\n"
		return smtp.SendMail(s.SMTPAddr, nil, s.SMTPFrom, cf.To, []byte(msg))
	}
	return fmt.Errorf("unknown channel type %s", typ)
}

func masked(c Channel) Channel {
	var cf cfg
	_ = json.Unmarshal(c.Config, &cf)
	cf.HasSecret = cf.Secret != ""
	cf.Secret = ""
	cf.HasPass = cf.SMTPPass != ""
	cf.SMTPPass = ""
	cf.HasAppSecret = cf.AppSecret != ""
	cf.AppSecret = ""
	if cf.URL != "" {
		if u, err := url.Parse(cf.URL); err == nil {
			q := u.Query()
			for _, k := range []string{"access_token", "key"} {
				if v := q.Get(k); len(v) > 8 {
					q.Set(k, v[:4]+"****"+v[len(v)-4:])
				}
			}
			u.RawQuery = q.Encode()
			if i := strings.LastIndex(u.Path, "/"); u.Host != "" && strings.Contains(u.Path, "/hook/") && len(u.Path)-i > 9 {
				seg := u.Path[i+1:]
				u.Path = u.Path[:i+1] + seg[:4] + "****" + seg[len(seg)-4:]
			}
			cf.URL = u.String()
		}
	}
	c.Config, _ = json.Marshal(cf)
	return c
}

func (s *Service) List(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.Query(r.Context(), `SELECT `+selCols+` FROM notification_channels ORDER BY name`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []Channel{}
	for rows.Next() {
		var c Channel
		if rows.Scan(&c.ID, &c.Name, &c.Type, &c.Config, &c.MinSeverity, &c.Enabled) == nil {
			items = append(items, masked(c))
		}
	}
	httpx.JSON(w, 200, map[string]any{"items": items})
}

var types = map[string]bool{"webhook": true, "dingtalk": true, "wecom": true, "feishu": true, "email": true, "feishu_app": true}

var severities = map[string]bool{"LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true}

var mobileOK = func(m string) bool {
	if len(m) < 5 || len(m) > 20 {
		return false
	}
	for _, ch := range m {
		if (ch < '0' || ch > '9') && ch != '+' && ch != '-' {
			return false
		}
	}
	return true
}

func validate(c *Channel, cf *cfg) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || len([]rune(c.Name)) > 64 {
		return httpx.BadRequest("name required (max 64 chars)")
	}
	if !types[c.Type] {
		return httpx.BadRequest("invalid type")
	}
	c.MinSeverity = strings.ToUpper(strings.TrimSpace(c.MinSeverity))
	if c.MinSeverity == "" {
		c.MinSeverity = "HIGH"
	}
	if !severities[c.MinSeverity] {
		return httpx.BadRequest("min_severity must be LOW, MEDIUM, HIGH or CRITICAL")
	}
	if c.Type == "feishu_app" {
		if err := validFeishuApp(cf); err != nil {
			return httpx.BadRequest(err.Error())
		}
		*cf = cfg{AppID: cf.AppID, AppSecret: cf.AppSecret, ReceiveIDType: cf.ReceiveIDType, ReceiveIDs: cf.ReceiveIDs, AtAll: cf.AtAll && cf.ReceiveIDType == "chat_id"}
		return nil
	}
	if c.Type == "email" {
		if !validRecipients(cf.To) {
			return httpx.BadRequest("config.to must be valid email addresses")
		}
		if err := validSMTP(cf); err != nil {
			return httpx.BadRequest(err.Error())
		}
		*cf = cfg{To: cf.To, SMTPHost: cf.SMTPHost, SMTPPort: cf.SMTPPort, SMTPTLS: cf.SMTPTLS, SMTPUser: cf.SMTPUser, SMTPPass: cf.SMTPPass, SMTPFrom: cf.SMTPFrom}
		return nil
	}
	cf.URL = strings.TrimSpace(cf.URL)
	if !validWebhookURL(cf.URL) {
		return httpx.BadRequest("config.url must be a public https URL")
	}
	if hs := botHosts[c.Type]; hs != nil {
		u, _ := url.Parse(cf.URL)
		ok := false
		for _, h := range hs {
			if strings.EqualFold(u.Hostname(), h) {
				ok = true
			}
		}
		if !ok {
			return httpx.BadRequest("config.url host must be one of " + strings.Join(hs, ", "))
		}
	}
	cf.Secret = strings.TrimSpace(cf.Secret)
	if len(cf.Secret) > 256 {
		return httpx.BadRequest("secret too long")
	}
	if c.Type == "wecom" || c.Type == "webhook" {
		cf.Secret = ""
	}
	if c.Type == "feishu" || c.Type == "webhook" {
		cf.AtMobiles = nil
	}
	if c.Type == "webhook" {
		cf.AtAll = false
	}
	if len(cf.AtMobiles) > 20 {
		return httpx.BadRequest("too many at_mobiles")
	}
	for _, m := range cf.AtMobiles {
		if !mobileOK(m) {
			return httpx.BadRequest("invalid mobile: " + m)
		}
	}
	cf.To = nil
	cf.HasSecret = false
	return nil
}

type chReq struct {
	Channel
	Enabled *bool `json:"enabled"`
}

func (s *Service) Create(w http.ResponseWriter, r *http.Request) {
	var req chReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	c := req.Channel
	var cf cfg
	_ = json.Unmarshal(c.Config, &cf)
	if err := validate(&c, &cf); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	en := req.Enabled == nil || *req.Enabled
	b, _ := json.Marshal(cf)
	var id string
	if err := s.DB.QueryRow(r.Context(), `INSERT INTO notification_channels(name,type,config,min_severity,enabled) VALUES($1,$2,$3,$4,$5) RETURNING id::text`, c.Name, c.Type, b, c.MinSeverity, en).Scan(&id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "notification.create", ResourceType: "notification", ResourceID: id, After: map[string]any{"name": c.Name, "type": c.Type, "min_severity": c.MinSeverity, "enabled": en}})
	go s.ReloadFeishu()
	httpx.JSON(w, 201, map[string]string{"id": id})
}

func (s *Service) load(ctx context.Context, id string) (Channel, cfg, error) {
	var c Channel
	var cf cfg
	err := s.DB.QueryRow(ctx, `SELECT `+selCols+` FROM notification_channels WHERE id::text=$1`, id).Scan(&c.ID, &c.Name, &c.Type, &c.Config, &c.MinSeverity, &c.Enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, cf, httpx.NewError(404, "not_found", "channel not found")
	}
	if err != nil {
		return c, cf, err
	}
	_ = json.Unmarshal(c.Config, &cf)
	return c, cf, nil
}

func (s *Service) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	old, ocf, err := s.load(r.Context(), id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var req chReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	c := req.Channel
	if c.Type == "" {
		c.Type = old.Type
	}
	var cf cfg
	_ = json.Unmarshal(c.Config, &cf)
	if c.Type == old.Type {
		if strings.Contains(cf.URL, "****") || strings.TrimSpace(cf.URL) == "" {
			cf.URL = ocf.URL
		}
		if cf.Secret == "" && cf.HasSecret {
			cf.Secret = ocf.Secret
		}
	}
	if c.Type == old.Type && cf.SMTPPass == "" && cf.HasPass {
		cf.SMTPPass = ocf.SMTPPass
	}
	if c.Type == old.Type && strings.TrimSpace(cf.AppSecret) == "" && cf.HasAppSecret && cf.AppID == ocf.AppID {
		cf.AppSecret = ocf.AppSecret
	}
	if err := validate(&c, &cf); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	en := old.Enabled
	if req.Enabled != nil {
		en = *req.Enabled
	}
	b, _ := json.Marshal(cf)
	if _, err := s.DB.Exec(r.Context(), `UPDATE notification_channels SET name=$2,type=$3,config=$4,min_severity=$5,enabled=$6,updated_at=now() WHERE id::text=$1`, id, c.Name, c.Type, b, c.MinSeverity, en); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "notification.update", ResourceType: "notification", ResourceID: id,
		Before: map[string]any{"name": old.Name, "type": old.Type, "min_severity": old.MinSeverity, "enabled": old.Enabled},
		After:  map[string]any{"name": c.Name, "type": c.Type, "min_severity": c.MinSeverity, "enabled": en, "secret_changed": cf.Secret != ocf.Secret, "url_changed": cf.URL != ocf.URL}})
	go s.ReloadFeishu()
	httpx.JSON(w, 200, map[string]string{"id": id})
}

func (s *Service) SetEnabled(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	tag, err := s.DB.Exec(r.Context(), `UPDATE notification_channels SET enabled=$2,updated_at=now() WHERE id::text=$1`, id, req.Enabled)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if tag.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.NewError(404, "not_found", "channel not found"))
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "notification.enable", ResourceType: "notification", ResourceID: id, After: map[string]bool{"enabled": req.Enabled}})
	go s.ReloadFeishu()
	httpx.JSON(w, 200, map[string]any{"id": id, "enabled": req.Enabled})
}

func (s *Service) Test(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	c, cf, err := s.load(r.Context(), id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	now := time.Now()
	title := "[HostGuard] 告警通知测试"
	text := title + "\n渠道: " + c.Name + "\n时间: " + now.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02 15:04:05") + "\n收到此消息说明通知配置正确。"
	cx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err = s.deliver(cx, c.Type, cf, title, text, map[string]any{"test": true, "text": text, "event_time": now})
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "notification.test", ResourceType: "notification", ResourceID: id, After: map[string]bool{"ok": err == nil}})
	if err != nil {
		httpx.JSON(w, 200, map[string]any{"ok": false, "error": clip(err.Error(), 300)})
		return
	}
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

func (s *Service) Delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM notification_channels WHERE id::text=$1`, id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), r, audit.Entry{UserID: auth.UserID(r.Context()), Action: "notification.delete", ResourceType: "notification", ResourceID: id})
	go s.ReloadFeishu()
	httpx.JSON(w, 200, map[string]string{"id": id})
}

func blockedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() ||
		(ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1]&0xc0 == 64)
}

func validWebhookURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return false
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && blockedIP(ip) {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h != "localhost" && !strings.HasSuffix(h, ".localhost") && strings.Contains(h, ".")
}

func headerSafe(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(v)
}

func validRecipients(to []string) bool {
	if len(to) == 0 {
		return false
	}
	for _, a := range to {
		if _, err := mail.ParseAddress(a); err != nil || strings.ContainsAny(a, "\r\n,") {
			return false
		}
	}
	return true
}
