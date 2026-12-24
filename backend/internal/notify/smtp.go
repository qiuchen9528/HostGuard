package notify

import (
	"context"
	"crypto/tls"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

func validSMTP(cf *cfg) error {
	cf.SMTPHost = strings.TrimSpace(cf.SMTPHost)
	cf.SMTPUser = strings.TrimSpace(cf.SMTPUser)
	cf.SMTPFrom = strings.TrimSpace(cf.SMTPFrom)
	cf.SMTPTLS = strings.ToLower(strings.TrimSpace(cf.SMTPTLS))
	if cf.SMTPHost == "" || len(cf.SMTPHost) > 253 || strings.ContainsAny(cf.SMTPHost, " /:\r\n") {
		return fmt.Errorf("config.smtp_host required")
	}
	if cf.SMTPPort <= 0 || cf.SMTPPort > 65535 {
		return fmt.Errorf("config.smtp_port invalid")
	}
	switch cf.SMTPTLS {
	case "":
		cf.SMTPTLS = "ssl"
	case "ssl", "starttls", "none":
	default:
		return fmt.Errorf("config.smtp_tls must be ssl, starttls or none")
	}
	if cf.SMTPFrom == "" {
		cf.SMTPFrom = cf.SMTPUser
	}
	if _, err := mail.ParseAddress(cf.SMTPFrom); err != nil {
		return fmt.Errorf("config.smtp_from must be a valid email address")
	}
	if len(cf.SMTPUser) > 256 || len(cf.SMTPPass) > 512 {
		return fmt.Errorf("smtp credentials too long")
	}
	return nil
}

func buildMail(from string, to []string, title, text string) []byte {
	subj := mime.QEncoding.Encode("utf-8", headerSafe(title))
	msg := "From: " + headerSafe(from) + "\r\nTo: " + strings.Join(to, ",") + "\r\nSubject: " + subj +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + strings.ReplaceAll(text, "\n", "\r\n") + "\r\n"
	return []byte(msg)
}

type loginAuth struct{ user, pass string }

func (a loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return "LOGIN", nil, nil }
func (a loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	s := strings.ToLower(string(from))
	if strings.Contains(s, "user") {
		return []byte(a.user), nil
	}
	if strings.Contains(s, "pass") {
		return []byte(a.pass), nil
	}
	return nil, fmt.Errorf("unexpected LOGIN challenge")
}

func sendSMTP(ctx context.Context, cf cfg, title, text string) error {
	addr := net.JoinHostPort(cf.SMTPHost, strconv.Itoa(cf.SMTPPort))
	d := &net.Dialer{Timeout: 10 * time.Second}
	tc := &tls.Config{ServerName: cf.SMTPHost, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if cf.SMTPTLS == "ssl" {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tc}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connect %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, cf.SMTPHost)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if cf.SMTPTLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("server does not support STARTTLS")
		}
		if err := c.StartTLS(tc); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if cf.SMTPUser != "" {
		if cf.SMTPTLS == "none" {
			return fmt.Errorf("refusing to send credentials without TLS")
		}
		var a smtp.Auth = smtp.PlainAuth("", cf.SMTPUser, cf.SMTPPass, cf.SMTPHost)
		if ok, mechs := c.Extension("AUTH"); ok && !strings.Contains(strings.ToUpper(mechs), "PLAIN") && strings.Contains(strings.ToUpper(mechs), "LOGIN") {
			a = loginAuth{cf.SMTPUser, cf.SMTPPass}
		}
		if err := c.Auth(a); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	if err := c.Mail(cf.SMTPFrom); err != nil {
		return fmt.Errorf("mail from: %w", err)
	}
	for _, t := range cf.To {
		if err := c.Rcpt(t); err != nil {
			return fmt.Errorf("rcpt %s: %w", t, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(buildMail(cf.SMTPFrom, cf.To, title, text)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
