package es

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hostguard/hostguard/backend/internal/event"
)

const DataStream = "hostguard-events"

type Client struct {
	URL    string
	User   string
	Secret string
	HTTP   *http.Client
}

func New(url, user, secret string) *Client {
	c := &Client{URL: strings.TrimRight(url, "/"), User: user, HTTP: &http.Client{Timeout: 15 * time.Second}}
	c.Secret = secret
	return c
}

func (c *Client) do(ctx context.Context, method, path, ctype string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if c.User != "" {
		req.SetBasicAuth(c.User, c.Secret)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	return b, resp.StatusCode, err
}

func (c *Client) put(ctx context.Context, path string, v any) error {
	b, _ := json.Marshal(v)
	out, code, err := c.do(ctx, http.MethodPut, path, "application/json", b)
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("es %s: %d %s", path, code, string(out))
	}
	return nil
}

func (c *Client) Setup(ctx context.Context, retentionDays int) error {
	if retentionDays <= 0 {
		retentionDays = 180
	}
	policy := map[string]any{"policy": map[string]any{"phases": map[string]any{
		"hot":    map[string]any{"actions": map[string]any{"rollover": map[string]any{"max_primary_shard_size": "20gb", "max_age": "7d"}}},
		"delete": map[string]any{"min_age": fmt.Sprintf("%dd", retentionDays), "actions": map[string]any{"delete": map[string]any{}}},
	}}}
	if err := c.put(ctx, "/_ilm/policy/hostguard-events", policy); err != nil {
		return err
	}
	kw := map[string]any{"type": "keyword"}
	tmpl := map[string]any{
		"index_patterns": []string{DataStream + "*"},
		"data_stream":    map[string]any{},
		"priority":       200,
		"template": map[string]any{
			"settings": map[string]any{"index.lifecycle.name": "hostguard-events"},
			"mappings": map[string]any{"dynamic": false, "properties": map[string]any{
				"@timestamp": map[string]any{"type": "date"},
				"event_id":   kw, "agent_id": kw, "hostname": kw, "source": kw, "falco_version": kw,
				"received_at": map[string]any{"type": "date"},
				"rule":        map[string]any{"properties": map[string]any{"name": kw, "key": kw, "priority": kw, "category": kw, "version": kw}},
				"process":     map[string]any{"properties": map[string]any{"name": kw, "pid": map[string]any{"type": "long"}, "ppid": map[string]any{"type": "long"}, "parent": kw, "exe": kw, "cmdline": map[string]any{"type": "text", "fields": map[string]any{"raw": map[string]any{"type": "keyword", "ignore_above": 2048}}}}},
				"user":        map[string]any{"properties": map[string]any{"name": kw, "uid": map[string]any{"type": "long"}}},
				"file":        map[string]any{"properties": map[string]any{"path": kw, "operation": kw}},
				"network":     map[string]any{"properties": map[string]any{"protocol": kw, "remote_ip": map[string]any{"type": "ip"}, "remote_port": map[string]any{"type": "integer"}}},
				"raw":         map[string]any{"type": "object", "enabled": false},
			}},
		},
	}
	return c.put(ctx, "/_index_template/hostguard-events", tmpl)
}

func (c *Client) Index(ctx context.Context, evs []event.Event) error {
	if len(evs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, e := range evs {
		meta, _ := json.Marshal(map[string]any{"create": map[string]any{"_index": DataStream, "_id": e.EventID}})
		doc, err := json.Marshal(e)
		if err != nil {
			return err
		}
		var m map[string]any
		_ = json.Unmarshal(doc, &m)
		m["@timestamp"] = e.EventTime.UTC().Format(time.RFC3339Nano)
		doc, _ = json.Marshal(m)
		buf.Write(meta)
		buf.WriteByte('\n')
		buf.Write(doc)
		buf.WriteByte('\n')
	}
	out, code, err := c.do(ctx, http.MethodPost, "/_bulk", "application/x-ndjson", buf.Bytes())
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("es bulk: %d", code)
	}
	var r struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int             `json:"status"`
			Error  json.RawMessage `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return err
	}
	if r.Errors {
		for _, it := range r.Items {
			for _, v := range it {
				if v.Status >= 300 && v.Status != http.StatusConflict {
					return fmt.Errorf("es bulk item: %d %s", v.Status, string(v.Error))
				}
			}
		}
	}
	return nil
}

func (c *Client) Ping(ctx context.Context) error {
	_, code, err := c.do(ctx, http.MethodGet, "/_cluster/health", "", nil)
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("es health: %d", code)
	}
	return nil
}

func (c *Client) Search(ctx context.Context, query map[string]any) (json.RawMessage, error) {
	b, _ := json.Marshal(query)
	out, code, err := c.do(ctx, http.MethodPost, "/"+DataStream+"/_search", "application/json", b)
	if err != nil {
		return nil, err
	}
	if code >= 300 {
		return nil, fmt.Errorf("es search: %d %s", code, string(out))
	}
	return out, nil
}
