package auth

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/hostguard/hostguard/backend/internal/audit"
	"github.com/hostguard/hostguard/backend/internal/httpx"
)

var builtinRoles = map[string]bool{"super_admin": true, "security_admin": true, "security_operator": true, "auditor": true}

var (
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$`)
	roleNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,31}$`)
)

type AdminUser struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Email       string     `json:"email"`
	Phone       string     `json:"phone"`
	Status      string     `json:"status"`
	Roles       []string   `json:"roles"`
	MFAEnabled  bool       `json:"mfa_enabled"`
	MustChange  bool       `json:"must_change_password"`
	Locked      bool       `json:"locked"`
	Failed      int        `json:"failed_logins"`
	LastLoginAt *time.Time `json:"last_login_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (s *Service) getAdminUser(ctx context.Context, id string) (*AdminUser, error) {
	var u AdminUser
	var locked *time.Time
	err := s.DB.QueryRow(ctx, `SELECT u.id::text,u.username,u.display_name,u.email,u.phone,u.status,u.totp_enabled,u.must_change_password,
		u.failed_logins,u.locked_until,u.last_login_at,u.created_at,
		COALESCE((SELECT array_agg(r.name ORDER BY r.name) FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id),'{}')
		FROM users u WHERE u.id::text=$1`, id).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Phone, &u.Status, &u.MFAEnabled,
		&u.MustChange, &u.Failed, &locked, &u.LastLoginAt, &u.CreatedAt, &u.Roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NewError(404, "not_found", "user not found")
	}
	if err != nil {
		return nil, err
	}
	u.Locked = locked != nil && locked.After(time.Now())
	return &u, nil
}

func (s *Service) ListUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.Query(r.Context(), `SELECT id::text FROM users ORDER BY created_at`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	out := []AdminUser{}
	for _, id := range ids {
		u, err := s.getAdminUser(r.Context(), id)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, *u)
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Service) roleIDs(ctx context.Context, tx pgx.Tx, names []string) ([]int, error) {
	var ids []int
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		var id int
		if err := tx.QueryRow(ctx, `SELECT id FROM roles WHERE name=$1`, n).Scan(&id); err != nil {
			return nil, httpx.BadRequest("unknown role: " + n)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func (s *Service) setUserRoles(ctx context.Context, tx pgx.Tx, uid string, names []string) error {
	ids, err := s.roleIDs(ctx, tx, names)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE user_id=$1`, uid); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `INSERT INTO user_roles(user_id,role_id) VALUES($1,$2)`, uid, id); err != nil {
			return err
		}
	}
	return nil
}

func ensureSuperAdminLeft(ctx context.Context, tx pgx.Tx) error {
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users u JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id
		WHERE r.name='super_admin' AND u.status='active'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return httpx.Conflict("at least one active super_admin must remain")
	}
	return nil
}

func validContact(email, phone, display string) error {
	if len(display) > 64 || hasControl(display) {
		return httpx.BadRequest("invalid display name")
	}
	if email == "" {
		return httpx.BadRequest("email is required")
	}
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email || len(email) > 254 || hasControl(email) {
		return httpx.BadRequest("invalid email")
	}
	if phone == "" {
		return httpx.BadRequest("phone is required")
	}
	if !phoneRe.MatchString(phone) {
		return httpx.BadRequest("phone must match +86 13800138000")
	}
	return nil
}

type userReq struct {
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name"`
	Email       string   `json:"email"`
	Phone       string   `json:"phone"`
	Secret      string   `json:"password"`
	Roles       []string `json:"roles"`
}

func (s *Service) CreateUser(w http.ResponseWriter, r *http.Request) {
	var req userReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if !usernameRe.MatchString(req.Username) {
		httpx.Fail(w, r, httpx.BadRequest("username must be 3-32 chars: letters, digits, . _ -"))
		return
	}
	if err := validContact(req.Email, req.Phone, req.DisplayName); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(req.Roles) == 0 {
		httpx.Fail(w, r, httpx.BadRequest("at least one role is required"))
		return
	}
	if err := ValidatePasswordStrength(req.Secret); err != nil {
		httpx.Fail(w, r, httpx.BadRequest(err.Error()))
		return
	}
	h, err := HashPassword(req.Secret)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.DisplayName == "" {
		req.DisplayName = req.Username
	}
	ctx := r.Context()
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO users(username,password_hash,display_name,email,phone,must_change_password)
		VALUES($1,$2,$3,$4,$5,true) ON CONFLICT (username) DO NOTHING RETURNING id::text`,
		req.Username, h, req.DisplayName, req.Email, req.Phone).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.Fail(w, r, httpx.Conflict("username already exists"))
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := s.setUserRoles(ctx, tx, id, req.Roles); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "user.create", ResourceType: "user", ResourceID: id,
		After: map[string]any{"username": req.Username, "display_name": req.DisplayName, "email": req.Email, "roles": req.Roles}})
	u, err := s.getAdminUser(ctx, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 201, u)
}

func (s *Service) UpdateUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req userReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := validContact(req.Email, req.Phone, req.DisplayName); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(req.Roles) == 0 {
		httpx.Fail(w, r, httpx.BadRequest("at least one role is required"))
		return
	}
	ctx := r.Context()
	before, err := s.getAdminUser(ctx, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.DisplayName == "" {
		req.DisplayName = before.Username
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE users SET display_name=$2,email=$3,phone=$4,updated_at=now() WHERE id=$1`, id, req.DisplayName, req.Email, req.Phone); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := s.setUserRoles(ctx, tx, id, req.Roles); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := ensureSuperAdminLeft(ctx, tx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	after, _ := s.getAdminUser(ctx, id)
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "user.update", ResourceType: "user", ResourceID: id,
		Before: map[string]any{"display_name": before.DisplayName, "email": before.Email, "phone": before.Phone, "roles": before.Roles},
		After:  map[string]any{"display_name": req.DisplayName, "email": req.Email, "phone": req.Phone, "roles": req.Roles}})
	httpx.JSON(w, 200, after)
}

func (s *Service) SetUserStatus(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Status string `json:"status"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.Status != "active" && req.Status != "disabled" {
		httpx.Fail(w, r, httpx.BadRequest("status must be active or disabled"))
		return
	}
	ctx := r.Context()
	if id == UserID(ctx) {
		httpx.Fail(w, r, httpx.Conflict("cannot change your own status"))
		return
	}
	before, err := s.getAdminUser(ctx, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE users SET status=$2,updated_at=now() WHERE id=$1`, id, req.Status); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.Status == "disabled" {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	if err := ensureSuperAdminLeft(ctx, tx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "user.status", ResourceType: "user", ResourceID: id,
		Before: map[string]string{"status": before.Status}, After: req})
	httpx.JSON(w, 200, map[string]any{"id": id, "status": req.Status})
}

func (s *Service) ResetUserPassword(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Secret string `json:"password"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	ctx := r.Context()
	if id == UserID(ctx) {
		httpx.Fail(w, r, httpx.Conflict("use the change-password page for your own account"))
		return
	}
	if err := ValidatePasswordStrength(req.Secret); err != nil {
		httpx.Fail(w, r, httpx.BadRequest(err.Error()))
		return
	}
	h, err := HashPassword(req.Secret)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	ct, err := s.DB.Exec(ctx, `UPDATE users SET password_hash=$2,must_change_password=true,failed_logins=0,locked_until=NULL,updated_at=now() WHERE id::text=$1`, id, h)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.NewError(404, "not_found", "user not found"))
		return
	}
	_, _ = s.DB.Exec(ctx, `DELETE FROM sessions WHERE user_id::text=$1`, id)
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "user.password_reset", ResourceType: "user", ResourceID: id})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

func (s *Service) UnlockUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	ct, err := s.DB.Exec(ctx, `UPDATE users SET failed_logins=0,locked_until=NULL,updated_at=now() WHERE id::text=$1`, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.NewError(404, "not_found", "user not found"))
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "user.unlock", ResourceType: "user", ResourceID: id})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

func (s *Service) ResetUserMFA(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	if id == UserID(ctx) {
		httpx.Fail(w, r, httpx.Conflict("manage your own MFA in user settings"))
		return
	}
	ct, err := s.DB.Exec(ctx, `UPDATE users SET totp_enabled=false,totp_secret=NULL,totp_last_step=0,updated_at=now() WHERE id::text=$1`, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		httpx.Fail(w, r, httpx.NewError(404, "not_found", "user not found"))
		return
	}
	_, _ = s.DB.Exec(ctx, `DELETE FROM sessions WHERE user_id::text=$1`, id)
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "user.mfa_reset", ResourceType: "user", ResourceID: id})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

func (s *Service) RevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	if id == UserID(ctx) {
		httpx.Fail(w, r, httpx.Conflict("manage your own sessions in user settings"))
		return
	}
	ct, err := s.DB.Exec(ctx, `DELETE FROM sessions WHERE user_id::text=$1`, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "user.sessions_revoke", ResourceType: "user", ResourceID: id, After: map[string]int64{"revoked": ct.RowsAffected()}})
	httpx.JSON(w, 200, map[string]any{"revoked": ct.RowsAffected()})
}

func (s *Service) DeleteUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	if id == UserID(ctx) {
		httpx.Fail(w, r, httpx.Conflict("cannot delete yourself"))
		return
	}
	before, err := s.getAdminUser(ctx, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if before.Status != "disabled" {
		httpx.Fail(w, r, httpx.Conflict("disable the user before deleting"))
		return
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM users WHERE id=$1`, id); err != nil {
		httpx.Fail(w, r, httpx.Conflict("user is referenced by other records; keep it disabled instead"))
		return
	}
	if err := ensureSuperAdminLeft(ctx, tx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "user.delete", ResourceType: "user", ResourceID: id,
		Before: map[string]any{"username": before.Username, "roles": before.Roles}})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}

type Role struct {
	ID          int      `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Builtin     bool     `json:"builtin"`
	Permissions []string `json:"permissions"`
	UserCount   int      `json:"user_count"`
}

func (s *Service) getRole(ctx context.Context, id int) (*Role, error) {
	var ro Role
	err := s.DB.QueryRow(ctx, `SELECT r.id,r.name,r.description,
		COALESCE((SELECT array_agg(p.code ORDER BY p.code) FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id WHERE rp.role_id=r.id),'{}'),
		(SELECT count(*) FROM user_roles ur WHERE ur.role_id=r.id)
		FROM roles r WHERE r.id=$1`, id).Scan(&ro.ID, &ro.Name, &ro.Description, &ro.Permissions, &ro.UserCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NewError(404, "not_found", "role not found")
	}
	if err != nil {
		return nil, err
	}
	ro.Builtin = builtinRoles[ro.Name]
	return &ro, nil
}

func (s *Service) ListRoles(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.Query(r.Context(), `SELECT id FROM roles ORDER BY id`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var ids []int
	for rows.Next() {
		var id int
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	out := []Role{}
	for _, id := range ids {
		ro, err := s.getRole(r.Context(), id)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, *ro)
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Service) ListPermissions(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.Query(r.Context(), `SELECT code FROM permissions ORDER BY code`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var c string
		if rows.Scan(&c) == nil {
			out = append(out, c)
		}
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

type roleReq struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

func setRolePerms(ctx context.Context, tx pgx.Tx, rid int, perms []string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM role_permissions WHERE role_id=$1`, rid); err != nil {
		return err
	}
	for _, p := range perms {
		ct, err := tx.Exec(ctx, `INSERT INTO role_permissions(role_id,permission_id) SELECT $1,id FROM permissions WHERE code=$2 ON CONFLICT DO NOTHING`, rid, p)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			var ok bool
			_ = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM permissions WHERE code=$1)`, p).Scan(&ok)
			if !ok {
				return httpx.BadRequest("unknown permission: " + p)
			}
		}
	}
	return nil
}

func (s *Service) CreateRole(w http.ResponseWriter, r *http.Request) {
	var req roleReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !roleNameRe.MatchString(req.Name) {
		httpx.Fail(w, r, httpx.BadRequest("role name must be 2-32 chars: lowercase letters, digits, _"))
		return
	}
	if len(req.Description) > 128 || hasControl(req.Description) {
		httpx.Fail(w, r, httpx.BadRequest("invalid description"))
		return
	}
	ctx := r.Context()
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	var id int
	err = tx.QueryRow(ctx, `INSERT INTO roles(name,description) VALUES($1,$2) ON CONFLICT (name) DO NOTHING RETURNING id`, req.Name, req.Description).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.Fail(w, r, httpx.Conflict("role already exists"))
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := setRolePerms(ctx, tx, id, req.Permissions); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "role.create", ResourceType: "role", ResourceID: strconv.Itoa(id), After: req})
	ro, _ := s.getRole(ctx, id)
	httpx.JSON(w, 201, ro)
}

func (s *Service) UpdateRole(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Fail(w, r, httpx.BadRequest("invalid role id"))
		return
	}
	var req roleReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(req.Description) > 128 || hasControl(req.Description) {
		httpx.Fail(w, r, httpx.BadRequest("invalid description"))
		return
	}
	ctx := r.Context()
	before, err := s.getRole(ctx, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if before.Name == "super_admin" {
		httpx.Fail(w, r, httpx.Conflict("super_admin role cannot be modified"))
		return
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE roles SET description=$2 WHERE id=$1`, id, req.Description); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := setRolePerms(ctx, tx, id, req.Permissions); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	after, _ := s.getRole(ctx, id)
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "role.update", ResourceType: "role", ResourceID: strconv.Itoa(id),
		Before: map[string]any{"description": before.Description, "permissions": before.Permissions},
		After:  map[string]any{"description": req.Description, "permissions": after.Permissions}})
	httpx.JSON(w, 200, after)
}

func (s *Service) DeleteRole(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Fail(w, r, httpx.BadRequest("invalid role id"))
		return
	}
	ctx := r.Context()
	ro, err := s.getRole(ctx, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ro.Builtin {
		httpx.Fail(w, r, httpx.Conflict("built-in roles cannot be deleted"))
		return
	}
	if ro.UserCount > 0 {
		httpx.Fail(w, r, httpx.Conflict("role is still assigned to users"))
		return
	}
	if _, err := s.DB.Exec(ctx, `DELETE FROM roles WHERE id=$1`, id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_ = s.Audit.Record(ctx, r, audit.Entry{UserID: UserID(ctx), Action: "role.delete", ResourceType: "role", ResourceID: strconv.Itoa(id), Before: ro})
	httpx.JSON(w, 200, map[string]any{"ok": true})
}
