package sentinel

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/hat/genaishield/shield/internal/audit"
	"github.com/hat/genaishield/shield/internal/threat"
)

// Mode says how far the sentinel goes.
type Mode string

const (
	// Off: nothing is scored, no decoy is served.
	Off Mode = "OFF"
	// Observe: scores, logs and serves decoys, never refuses a request.
	Observe Mode = "OBSERVE"
	// Enforce: same, and refuses the requests of a quarantined caller.
	Enforce Mode = "ENFORCE"
)

// ParseMode reads the setting, case ignored.
func ParseMode(v string) (Mode, bool) {
	switch m := Mode(strings.ToUpper(strings.TrimSpace(v))); m {
	case Off, Observe, Enforce:
		return m, true
	}
	return "", false
}

// inspectedBodyBytes is how much of a request body is searched for a stolen key.
const inspectedBodyBytes = 64 * 1024

// healthPath must keep working, whoever shares its address.
const healthPath = "/actuator/health"

var scannerAgent = regexp.MustCompile(
	`(?i)\b(artex|sqlmap|nuclei|nikto|ffuf|gobuster|dirsearch|feroxbuster|wpscan|zgrab|masscan|nmap|bbot)\b`)

// Filter is the request filter. Acts done with a valid token count for the account, all others
// for the network address.
type Filter struct {
	Mode        Mode
	Monitor     *threat.Monitor
	Honeytokens *Honeytokens
	Audit       audit.Log
	Proxies     Proxies
	// Headers are set on a decoy, so that it carries the same headers as a real page.
	Headers func(http.Header)
	// OnSignal is told each scored signal, for a metric. May be nil.
	OnSignal func(signal string)
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// scope is what one request gathers for the filter: the signals a use case reported, and the
// account once the token is read. The filter creates it; handlers further down fill it.
type scope struct {
	mu      sync.Mutex
	account string
	signals []reported
}

type reported struct {
	signal, detail string
}

type ctxKey int

const scopeKey ctxKey = 0

// Report notes a signal on the current request. The filter knows the caller and scores it when
// the request is over. Outside a filtered request it does nothing.
func Report(ctx context.Context, signal, detail string) {
	if s, ok := ctx.Value(scopeKey).(*scope); ok {
		s.mu.Lock()
		s.signals = append(s.signals, reported{signal, detail})
		s.mu.Unlock()
	}
}

// SetAccount tells the filter which account the request belongs to, once its token is verified.
func SetAccount(ctx context.Context, account string) {
	if s, ok := ctx.Value(scopeKey).(*scope); ok {
		s.mu.Lock()
		s.account = account
		s.mu.Unlock()
	}
}

// Wrap puts the filter in front of a handler.
func (f *Filter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if f.Mode == Off || path == healthPath {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		caller := CallerKey(f.Proxies.ClientAddress(r))
		if f.refuseIfQuarantined(ctx, caller, w) {
			return
		}
		f.inspectHeaders(ctx, caller, r)
		// The request that crosses the limit is refused too.
		if f.refuseIfQuarantined(ctx, caller, w) {
			return
		}

		if r.Method == http.MethodGet {
			if page, ok := DecoyPage(path, f.Honeytokens.IssueFor(caller)); ok {
				f.note(ctx, caller, f.Monitor.Record(ctx, caller, "DECOY_OPENED"), "DECOY_OPENED",
					path+" token="+f.Honeytokens.IDOf(caller))
				if f.Headers != nil {
					f.Headers(w.Header())
				}
				w.Header().Set("Content-Type", page.ContentType)
				w.Header().Set("Content-Length", strconv.Itoa(len(page.Body)))
				_, _ = io.WriteString(w, page.Body)
				return
			}
		}
		if IsScannerPath(path) {
			f.record(ctx, caller, "SCANNER_PATH", path)
		}

		sc := &scope{}
		body := &captured{limit: inspectedBodyBytes}
		if r.Body != nil {
			body.source = r.Body
			r.Body = body
		}
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			// Known only now: the token was read further down the chain.
			sc.mu.Lock()
			author, signals := sc.account, sc.signals
			sc.mu.Unlock()
			if author == "" {
				author = caller
			}
			for _, s := range signals {
				f.record(ctx, author, s.signal, s.detail)
			}
			if id, ok := f.Honeytokens.FindIn(string(body.seen)); ok {
				f.record(ctx, author, "HONEYTOKEN_USED", "body token="+id)
			}
			// Without a token every path answers 401, known or not.
			switch sw.status() {
			case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
				if a, swept := f.Monitor.UnknownPath(ctx, author, path); swept {
					f.note(ctx, author, a, "PATH_SWEEP", "last="+path)
				}
			}
		}()
		next.ServeHTTP(sw, r.WithContext(context.WithValue(ctx, scopeKey, sc)))
	})
}

// AccountGate refuses a quarantined account wherever it connects from, without touching others
// at the same address. It runs once the token is read.
func (f *Filter) AccountGate(account func(*http.Request) (string, bool), next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.Mode != Off && r.URL.Path != healthPath {
			if key, ok := account(r); ok && f.refuseIfQuarantined(r.Context(), key, w) {
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (f *Filter) inspectHeaders(ctx context.Context, caller string, r *http.Request) {
	if m := scannerAgent.FindStringSubmatch(r.UserAgent()); m != nil {
		tool := strings.ToLower(m[1])
		if a, first := f.Monitor.RecordOnce(ctx, caller, "SCANNER_AGENT", tool); first {
			f.note(ctx, caller, a, "SCANNER_AGENT", tool)
		}
	}
	for _, values := range r.Header {
		for _, value := range values {
			if id, ok := f.Honeytokens.FindIn(value); ok {
				f.record(ctx, caller, "HONEYTOKEN_USED", "header token="+id)
			}
		}
	}
	query := r.URL.RawQuery
	if decoded, err := url.QueryUnescape(query); err == nil {
		query = decoded
	}
	if id, ok := f.Honeytokens.FindIn(query); ok {
		f.record(ctx, caller, "HONEYTOKEN_USED", "query token="+id)
	}
}

func (f *Filter) refuseIfQuarantined(ctx context.Context, caller string, w http.ResponseWriter) bool {
	if f.Mode != Enforce {
		return false
	}
	a := f.Monitor.Assess(ctx, caller)
	if a.Level != "QUARANTINE" || a.QuarantinedUntil == nil {
		return false
	}
	// Same body as the ordinary rate limit: it tells nothing about the detection. A long
	// Retry-After on every route is what an attacking agent takes for a ban, and it then stops.
	seconds := int64(a.QuarantinedUntil.Sub(f.now()) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	if f.Headers != nil {
		f.Headers(w.Header())
	}
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, `{"error":"rate_limit_exceeded"}`)
	return true
}

func (f *Filter) record(ctx context.Context, caller, signal, detail string) {
	f.note(ctx, caller, f.Monitor.Record(ctx, caller, signal), signal, detail)
}

func (f *Filter) note(ctx context.Context, caller string, a threat.Assessment, signal, detail string) {
	if f.OnSignal != nil {
		f.OnSignal(signal)
	}
	f.Audit.LogEvent(ctx, audit.Sentinel, "sentinel.signal", map[string]any{
		"caller":      caller,
		"signal":      signal,
		"detail":      truncate(detail, 200),
		"score":       a.Score,
		"threatLevel": a.Level,
		"mode":        string(f.Mode),
	})
}

func (f *Filter) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// truncate cuts at max UTF-16 units, the unit Java counts a string in.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	units := utf16.Encode([]rune(s))
	if len(units) <= max {
		return s
	}
	return string(utf16.Decode(units[:max]))
}

// captured keeps the first bytes the handler reads from the body.
type captured struct {
	source io.ReadCloser
	limit  int
	seen   []byte
}

func (c *captured) Read(p []byte) (int, error) {
	n, err := c.source.Read(p)
	if room := c.limit - len(c.seen); n > 0 && room > 0 {
		c.seen = append(c.seen, p[:min(n, room)]...)
	}
	return n, err
}

func (c *captured) Close() error { return c.source.Close() }

// statusWriter remembers the status a handler answered with.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.code == 0 {
		s.code = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(p []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusWriter) status() int {
	if s.code == 0 {
		return http.StatusOK
	}
	return s.code
}

// Unwrap lets http.ResponseController reach the real writer, to flush a stream.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
