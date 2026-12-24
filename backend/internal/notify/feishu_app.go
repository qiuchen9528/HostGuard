package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
	larkws "github.com/larksuite/oapi-sdk-go/v3/ws"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/event"
)

const larkAPI = "https://open.feishu.cn/open-apis"

var receiveTypes = map[string]bool{"chat_id": true, "open_id": true, "email": true}

var cardActions = map[string]string{"investigating": "调查中", "confirmed": "确认威胁", "resolved": "已解决"}

type tokenEntry struct {
	tok string
	exp time.Time
}

type larkState struct {
	mu     sync.Mutex
	tokens map[string]tokenEntry
	conns  map[string]context.CancelFunc
	root   context.Context
}

func (s *Service) lark() *larkState {
	s.larkOnce.Do(func() {
		s.larkSt = &larkState{tokens: map[string]tokenEntry{}, conns: map[string]context.CancelFunc{}}
	})
	return s.larkSt
}

func validFeishuApp(cf *cfg) error {
	cf.AppID = strings.TrimSpace(cf.AppID)
	trimPtr(&cf.AppSecret)
	if cf.AppID == "" || len(cf.AppID) > 64 || strings.ContainsAny(cf.AppID, " /?&#\r\n") {
		return fmt.Errorf("config.app_id required")
	}
	if len(cf.AppSecret) == 0 || len(cf.AppSecret) > 256 {
		return fmt.Errorf("config.app_secret required")
	}
	if cf.ReceiveIDType == "" {
		cf.ReceiveIDType = "chat_id"
	}
	if !receiveTypes[cf.ReceiveIDType] {
		return fmt.Errorf("config.receive_id_type must be chat_id, open_id or email")
	}
	var ids []string
	for _, v := range cf.ReceiveIDs {
		if v = strings.TrimSpace(v); v != "" {
			if len(v) > 128 || strings.ContainsAny(v, " /?&#\r\n") {
				return fmt.Errorf("invalid receive id: %s", v)
			}
			ids = append(ids, v)
		}
	}
	if len(ids) == 0 || len(ids) > 20 {
		return fmt.Errorf("config.receive_ids requires 1-20 entries")
	}
	cf.ReceiveIDs = ids
	return nil
}

func (s *Service) larkToken(ctx context.Context, appID, secret string, force bool) (string, error) {
	st := s.lark()
	key := appID + "\x00" + secret
	st.mu.Lock()
	if e, ok := st.tokens[key]; ok && !force && time.Until(e.exp) > 5*time.Minute {
		st.mu.Unlock()
		return e.tok, nil
	}
	st.mu.Unlock()
	var r struct {
		Code   int    `json:"code"`
		Msg    string `json:"msg"`
		Token  string `json:"tenant_access_token"`
		Expire int    `json:"expire"`
	}
	if err := s.larkCall(ctx, http.MethodPost, larkAPI+"/auth/v3/tenant_access_token/internal", "", map[string]string{"app_id": appID, "app_secret": secret}, &r); err != nil {
		return "", err
	}
	if r.Code != 0 || r.Token == "" {
		return "", fmt.Errorf("feishu auth code %d: %s", r.Code, r.Msg)
	}
	st.mu.Lock()
	st.tokens[key] = tokenEntry{r.Token, time.Now().Add(time.Duration(r.Expire) * time.Second)}
	st.mu.Unlock()
	return r.Token, nil
}

func (s *Service) larkCall(ctx context.Context, method, u, tok string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err := json.Unmarshal(rb, out); err != nil {
		return fmt.Errorf("feishu status %d: %s", resp.StatusCode, clip(string(rb), 200))
	}
	return nil
}

type larkResp struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

func (s *Service) larkAuthed(ctx context.Context, cf cfg, method, u string, body, out any, code func() int) error {
	tok, err := s.larkToken(ctx, cf.AppID, cf.AppSecret, false)
	if err != nil {
		return err
	}
	if err := s.larkCall(ctx, method, u, tok, body, out); err != nil {
		return err
	}
	if c := code(); c == 99991663 || c == 99991661 || c == 99991668 {
		if tok, err = s.larkToken(ctx, cf.AppID, cf.AppSecret, true); err != nil {
			return err
		}
		return s.larkCall(ctx, method, u, tok, body, out)
	}
	return nil
}

func (s *Service) sendFeishuApp(ctx context.Context, cf cfg, card map[string]any) error {
	content, _ := json.Marshal(card)
	var errs []string
	for _, id := range cf.ReceiveIDs {
		var r larkResp
		err := s.larkAuthed(ctx, cf, http.MethodPost, larkAPI+"/im/v1/messages?receive_id_type="+cf.ReceiveIDType, map[string]string{"receive_id": id, "msg_type": "interactive", "content": string(content)}, &r, func() int { return r.Code })
		if err == nil && r.Code != 0 {
			err = fmt.Errorf("code %d: %s", r.Code, r.Msg)
		}
		if err != nil {
			errs = append(errs, id+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

var sevTemplate = map[string]string{"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "blue"}

func alertCard(alertID, severity, title, text, state string, atAll bool) map[string]any {
	body := strings.Join(strings.Split(text, "\n")[1:], "\n")
	els := []any{map[string]any{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": body}}}
	if atAll {
		els = append(els, map[string]any{"tag": "div", "text": map[string]string{"tag": "lark_md", "content": "<at id=all></at>"}})
	}
	if state != "" {
		els = append(els, map[string]any{"tag": "hr"}, map[string]any{"tag": "div", "text": map[string]string{"tag": "lark_md", "content": state}})
	} else if alertID != "" {
		var btns []any
		for _, k := range []string{"investigating", "confirmed", "resolved"} {
			typ := "default"
			if k == "confirmed" {
				typ = "danger"
			} else if k == "resolved" {
				typ = "primary"
			}
			btns = append(btns, map[string]any{"tag": "button", "type": typ, "text": map[string]string{"tag": "plain_text", "content": cardActions[k]},
				"value": map[string]string{"alert_id": alertID, "status": k, "severity": severity, "title": title}})
		}
		els = append(els, map[string]any{"tag": "action", "actions": btns})
	}
	tpl := sevTemplate[strings.ToUpper(severity)]
	if tpl == "" {
		tpl = "blue"
	}
	if state != "" {
		tpl = "grey"
	}
	return map[string]any{
		"config":   map[string]bool{"wide_screen_mode": true, "update_multi": true},
		"header":   map[string]any{"template": tpl, "title": map[string]string{"tag": "plain_text", "content": title}},
		"elements": els,
	}
}

func alertSeverity(ev *event.Event) string {
	return strings.ToUpper(event.MapPriority(ev.Rule.Priority))
}

func (s *Service) StartFeishu(ctx context.Context) {
	st := s.lark()
	st.mu.Lock()
	st.root = ctx
	st.mu.Unlock()
	s.ReloadFeishu()
}

func (s *Service) ReloadFeishu() {
	st := s.lark()
	ctx := context.Background()
	rows, err := s.DB.Query(ctx, `SELECT `+selCols+` FROM notification_channels WHERE enabled AND type='feishu_app'`)
	if err != nil {
		return
	}
	want := map[string]cfg{}
	for rows.Next() {
		var c Channel
		if rows.Scan(&c.ID, &c.Name, &c.Type, &c.Config, &c.MinSeverity, &c.Enabled) == nil {
			var cf cfg
			if json.Unmarshal(c.Config, &cf) == nil && cf.AppID != "" && cf.AppSecret != "" {
				want[cf.AppID+"\x00"+cf.AppSecret] = cf
			}
		}
	}
	rows.Close()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.root == nil || st.root.Err() != nil {
		return
	}
	for k, cancel := range st.conns {
		if _, ok := want[k]; !ok {
			cancel()
			delete(st.conns, k)
		}
	}
	for k, cf := range want {
		if _, ok := st.conns[k]; ok {
			continue
		}
		cx, cancel := context.WithCancel(st.root)
		st.conns[k] = cancel
		go s.runWS(cx, cf)
	}
}

type slogLark struct{ s *Service }

func (l slogLark) Debug(context.Context, ...interface{}) {}
func (l slogLark) Info(_ context.Context, a ...interface{}) {
	if l.s.Log != nil {
		l.s.Log.Info("feishu ws", "msg", fmt.Sprint(a...))
	}
}
func (l slogLark) Warn(_ context.Context, a ...interface{}) {
	if l.s.Log != nil {
		l.s.Log.Warn("feishu ws", "msg", fmt.Sprint(a...))
	}
}
func (l slogLark) Error(_ context.Context, a ...interface{}) {
	if l.s.Log != nil {
		l.s.Log.Error("feishu ws", "msg", fmt.Sprint(a...))
	}
}

func (s *Service) runWS(ctx context.Context, cf cfg) {
	h := dispatcher.NewEventDispatcher("", "").OnP2CardActionTrigger(func(c context.Context, e *callback.CardActionTriggerEvent) (*callback.CardActionTriggerResponse, error) {
		return s.onCardAction(c, cf, e), nil
	})
	for ctx.Err() == nil {
		cli := larkws.NewClient(cf.AppID, cf.AppSecret, larkws.WithEventHandler(h), larkws.WithLogger(slogLark{s}), larkws.WithLogLevel(larkcore.LogLevelInfo), larkws.WithAutoReconnect(true))
		err := cli.Start(ctx)
		if ctx.Err() != nil {
			return
		}
		if s.Log != nil {
			s.Log.Warn("feishu ws stopped, retrying", "app_id", cf.AppID, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func toast(typ, msg string) *callback.CardActionTriggerResponse {
	return &callback.CardActionTriggerResponse{Toast: &callback.Toast{Type: typ, Content: msg}}
}

type larkContact struct {
	Email  string
	Mobile string
}

func (s *Service) larkContact(ctx context.Context, cf cfg, openID string) (larkContact, error) {
	if openID == "" || strings.ContainsAny(openID, "/?&#") {
		return larkContact{}, fmt.Errorf("invalid open_id")
	}
	var r struct {
		larkResp
		Data struct {
			User struct {
				Email           string `json:"email"`
				EnterpriseEmail string `json:"enterprise_email"`
				Mobile          string `json:"mobile"`
			} `json:"user"`
		} `json:"data"`
	}
	if err := s.larkAuthed(ctx, cf, http.MethodGet, larkAPI+"/contact/v3/users/"+openID+"?user_id_type=open_id", nil, &r, func() int { return r.Code }); err != nil {
		return larkContact{}, err
	}
	if r.Code != 0 {
		return larkContact{}, fmt.Errorf("code %d: %s", r.Code, r.Msg)
	}
	c := larkContact{Mobile: normalizeLarkMobile(r.Data.User.Mobile)}
	if r.Data.User.EnterpriseEmail != "" {
		c.Email = r.Data.User.EnterpriseEmail
	} else {
		c.Email = r.Data.User.Email
	}
	return c, nil
}

var larkMobileRe = regexp.MustCompile(`^(\+86)(1\d{10})$`)

// normalizeLarkMobile turns feishu's raw mobile (e.g. "+8613698225500", no
// separator) into HostGuard's stored phone format "+86 13698225500". Only
// the +86 CN mobile format (11 digits starting with 1) is normalized, since
// a generic \d{1,3} country-code match is ambiguous (e.g. "+8617798247400"
// could wrongly split as "+861"+"7798247400" instead of "+86"+"17798247400").
// If the value doesn't match, it is returned unchanged.
func normalizeLarkMobile(m string) string {
	m = strings.TrimSpace(m)
	if m == "" {
		return ""
	}
	if parts := larkMobileRe.FindStringSubmatch(m); parts != nil {
		return parts[1] + " " + parts[2]
	}
	return m
}

func (s *Service) onCardAction(ctx context.Context, cf cfg, e *callback.CardActionTriggerEvent) *callback.CardActionTriggerResponse {
	if e == nil || e.Event == nil || e.Event.Action == nil || e.Event.Operator == nil {
		return toast("error", "无效的回调")
	}
	v := e.Event.Action.Value
	str := func(k string) string { x, _ := v[k].(string); return x }
	alertID, status := str("alert_id"), str("status")
	label, ok := cardActions[status]
	if !ok || alertID == "" {
		return toast("error", "无效的操作")
	}
	contact, err := s.larkContact(ctx, cf, e.Event.Operator.OpenID)
	if err != nil {
		slog.Warn("feishu card: get user contact failed", "open_id", e.Event.Operator.OpenID, "err", err)
		return toast("error", "无法获取飞书用户信息："+err.Error())
	}
	if contact.Email == "" && contact.Mobile == "" {
		slog.Warn("feishu card: empty contact", "open_id", e.Event.Operator.OpenID)
		return toast("error", "飞书用户的邮箱和手机号均为空：请确认通讯录中该用户已设置邮箱或手机号")
	}
	var uid, uname string
	err = s.DB.QueryRow(ctx, `SELECT id::text, COALESCE(NULLIF(display_name,''),username) FROM users WHERE status='active' AND ((NULLIF($1,'') IS NOT NULL AND lower(email)=lower($1)) OR (NULLIF($2,'') IS NOT NULL AND phone=$2)) LIMIT 1`, contact.Email, contact.Mobile).Scan(&uid, &uname)
	if err != nil {
		return toast("error", "飞书账号（邮箱 "+contact.Email+"，手机号 "+contact.Mobile+"）未绑定 HostGuard 账号")
	}
	var allowed bool
	_ = s.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles ur JOIN role_permissions rp ON rp.role_id=ur.role_id JOIN permissions p ON p.id=rp.permission_id WHERE ur.user_id=$1 AND p.code='alert:write')`, uid).Scan(&allowed)
	if !allowed {
		return toast("error", "你的 HostGuard 账号没有告警处置权限")
	}
	var before, sev, rule string
	if err := s.DB.QueryRow(ctx, `SELECT status, severity, rule_name FROM alerts WHERE id::text=$1`, alertID).Scan(&before, &sev, &rule); err != nil {
		return toast("error", "告警不存在")
	}
	if _, err := s.DB.Exec(ctx, `UPDATE alerts SET status=$2, updated_at=now() WHERE id::text=$1`, alertID, status); err != nil {
		return toast("error", "更新失败")
	}
	_, _ = s.DB.Exec(ctx, `INSERT INTO alert_notes(alert_id,user_id,content) VALUES($1,$2,$3)`, alertID, uid, "["+before+" → "+status+"] 通过飞书卡片操作")
	if s.Audit != nil {
		r, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/feishu/card", nil)
		_ = s.Audit.Record(ctx, r, audit.Entry{UserID: uid, Action: "alert.status", ResourceType: "alert", ResourceID: alertID, Before: map[string]string{"status": before}, After: map[string]any{"status": status, "via": "feishu", "feishu_open_id": e.Event.Operator.OpenID}})
	}
	title := fmt.Sprintf("[HostGuard][%s] %s", sev, rule)
	text := title + "\n" + s.alertSummary(ctx, alertID)
	state := fmt.Sprintf("已由 **%s** 标记为「%s」（%s）", uname, label, time.Now().In(time.FixedZone("CST", 8*3600)).Format("01-02 15:04"))
	card := alertCard(alertID, sev, title, text, state, false)
	return &callback.CardActionTriggerResponse{Toast: &callback.Toast{Type: "success", Content: "已标记为「" + label + "」"}, Card: &callback.Card{Type: "raw", Data: card}}
}

func (s *Service) alertSummary(ctx context.Context, alertID string) string {
	var sum string
	var t time.Time
	if err := s.DB.QueryRow(ctx, `SELECT summary, event_time FROM alerts WHERE id::text=$1`, alertID).Scan(&sum, &t); err != nil {
		return "告警ID: " + alertID
	}
	return "摘要: " + clip(sum, 300) + "\n时间: " + t.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02 15:04:05") + "\n告警ID: " + alertID
}

func trimPtr(p *string) { *p = strings.TrimSpace(*p) }
