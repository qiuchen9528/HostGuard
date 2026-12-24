package httpx

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"
)

type metrics struct {
	mu       sync.Mutex
	counters map[string]float64
	gauges   map[string]func() float64
}

var M = &metrics{counters: map[string]float64{}, gauges: map[string]func() float64{}}

func (m *metrics) Add(name string, v float64) {
	m.mu.Lock()
	m.counters[name] += v
	m.mu.Unlock()
}

func (m *metrics) Gauge(name string, f func() float64) {
	m.mu.Lock()
	m.gauges[name] = f
	m.mu.Unlock()
}

func Observe(method string, status int, d time.Duration) {
	M.Add(fmt.Sprintf(`api_request_total{method=%q,status="%d"}`, method, status), 1)
	M.Add(`api_request_duration_seconds_sum`, d.Seconds())
	M.Add(`api_request_duration_seconds_count`, 1)
}

func (m *metrics) Handler(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	lines := make([]string, 0, len(m.counters)+len(m.gauges))
	for k, v := range m.counters {
		lines = append(lines, fmt.Sprintf("%s %g", k, v))
	}
	gs := make(map[string]func() float64, len(m.gauges))
	for k, f := range m.gauges {
		gs[k] = f
	}
	m.mu.Unlock()
	for k, f := range gs {
		lines = append(lines, fmt.Sprintf("%s %g", k, f()))
	}
	sort.Strings(lines)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
}
