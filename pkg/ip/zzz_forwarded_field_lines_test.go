package ip

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fieldLinesCase is one GetRemoteIP call on a request whose header has several field lines.
type fieldLinesCase struct {
	name       string
	remoteAddr string
	lines      []string
	strategy   *PoolStrategy
	insecure   bool
	wantIP     string
	wantParsed string // expected net.IP in String() form; empty means nil
	wantErr    error
}

// newFieldLinesRequest adds each line as a separate X-Forwarded-For field line.
func newFieldLinesRequest(t *testing.T, remoteAddr string, lines []string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = remoteAddr
	for _, line := range lines {
		req.Header.Add("X-Forwarded-For", line)
	}
	if got := len(req.Header.Values("X-Forwarded-For")); got != len(lines) {
		t.Fatalf("request has %d X-Forwarded-For lines, want %d", got, len(lines))
	}
	return req
}

func runFieldLinesCases(t *testing.T, cases []fieldLinesCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := newFieldLinesRequest(t, tc.remoteAddr, tc.lines)
			got, parsed, err := GetRemoteIP(req, tc.strategy, "X-Forwarded-For", tc.insecure)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("GetRemoteIP err = %v, want %v", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("GetRemoteIP = %q, %v", got, err)
			}
			if got != tc.wantIP {
				t.Fatalf("GetRemoteIP = %q, want %q", got, tc.wantIP)
			}
			assertFieldLinesParsed(t, tc.wantParsed, parsed)
		})
	}
}

func assertFieldLinesParsed(t *testing.T, want string, parsed net.IP) {
	t.Helper()
	if want == "" {
		if parsed != nil {
			t.Fatalf("parsed = %v, want nil", parsed)
		}
		return
	}
	if parsed == nil || !parsed.Equal(net.ParseIP(want)) {
		t.Fatalf("parsed = %v, want %s", parsed, want)
	}
}

// TestGetRemoteIP_ForwardedFieldLines checks that every X-Forwarded-For field line is read in
// order, as if joined with commas, and walked right to left (RFC 9110 section 5.3).
func TestGetRemoteIP_ForwardedFieldLines(t *testing.T) {
	strategy, _, catchallStrategy, trustedProxyAddr := newTestGetRemoteIPStrategies(t)
	linkLocalChecker, err := NewChecker(slog.Default(), []string{"10.0.0.0/8", "fe80::/10"})
	if err != nil {
		t.Fatal(err)
	}
	linkLocalStrategy := &PoolStrategy{Checker: linkLocalChecker}

	runFieldLinesCases(t, []fieldLinesCase{
		{
			name:       "second line wins over a client-forged first line",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"198.51.100.66", "203.0.113.10, 10.0.0.1"},
			strategy:   strategy,
			wantIP:     "203.0.113.10",
			wantParsed: "203.0.113.10",
		},
		{
			name:       "mixed commas and several lines",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"198.51.100.1, 198.51.100.2", "198.51.100.3", "203.0.113.20, 10.0.0.2"},
			strategy:   strategy,
			wantIP:     "203.0.113.20",
			wantParsed: "203.0.113.20",
		},
		{
			name:       "trusted hops spread across lines are skipped",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"198.51.100.1", "203.0.113.30, 10.0.0.3", "10.0.0.4", "10.0.0.5, 10.0.0.1"},
			strategy:   strategy,
			wantIP:     "203.0.113.30",
			wantParsed: "203.0.113.30",
		},
		{
			name:       "empty last line is ignored",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"203.0.113.40, 10.0.0.1", ""},
			strategy:   strategy,
			wantIP:     "203.0.113.40",
			wantParsed: "203.0.113.40",
		},
		{
			name:       "empty and blank lines in between are ignored",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"203.0.113.41", "", "  ", "10.0.0.1"},
			strategy:   strategy,
			wantIP:     "203.0.113.41",
			wantParsed: "203.0.113.41",
		},
		{
			name:       "unparseable hop in a later line fails closed",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"203.0.113.50", "203.0.113.51:443, 10.0.0.1"},
			strategy:   strategy,
			wantIP:     "203.0.113.51:443",
			wantErr:    ErrUnparseableClient,
		},
		{
			name:       "IPv6 client in the second line",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"2001:db8::66", "2001:db8::10, 10.0.0.1"},
			strategy:   strategy,
			wantIP:     "2001:db8::10",
			wantParsed: "2001:db8::10",
		},
		{
			name:       "zoned IPv6 hop in a later line yields a zone-free IP",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"2001:db8::66", "fe80::1%eth0", "10.0.0.1"},
			strategy:   strategy,
			wantIP:     "fe80::1%eth0",
			wantParsed: "fe80::1",
		},
		{
			name:       "trusted zoned IPv6 hop in a later line is skipped",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"2001:db8::20", "fe80::1%eth0, 10.0.0.1"},
			strategy:   linkLocalStrategy,
			wantIP:     "2001:db8::20",
			wantParsed: "2001:db8::20",
		},
		{
			name:       "control: single line behavior unchanged",
			remoteAddr: trustedProxyAddr,
			lines:      []string{"198.51.100.66, 203.0.113.10, 10.0.0.1"},
			strategy:   strategy,
			wantIP:     "203.0.113.10",
			wantParsed: "203.0.113.10",
		},
		{
			name:       "all hops trusted across lines falls back to RemoteAddr",
			remoteAddr: "10.0.0.9:443",
			lines:      []string{"203.0.113.60", "2001:db8::60, 10.0.0.1"},
			strategy:   catchallStrategy,
			wantIP:     "10.0.0.9",
			wantParsed: "10.0.0.9",
		},
		{
			name:       "untrusted RemoteAddr ignores every line",
			remoteAddr: "198.51.100.5:443",
			lines:      []string{"203.0.113.70", "203.0.113.71, 10.0.0.1"},
			strategy:   strategy,
			wantIP:     "198.51.100.5",
			wantParsed: "198.51.100.5",
		},
	})
}

// TestGetRemoteIP_InsecureForwardedFieldLines characterizes insecure mode, which is unchanged:
// it trusts the header from any peer and reads only the first field line, with no hop walk.
func TestGetRemoteIP_InsecureForwardedFieldLines(t *testing.T) {
	emptyChecker, err := NewChecker(slog.Default(), nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyStrategy := &PoolStrategy{Checker: emptyChecker}

	runFieldLinesCases(t, []fieldLinesCase{
		{
			name:       "insecure reads the first line only",
			remoteAddr: "198.51.100.5:443",
			lines:      []string{"203.0.113.80", "203.0.113.81"},
			strategy:   emptyStrategy,
			insecure:   true,
			wantIP:     "203.0.113.80",
			wantParsed: "203.0.113.80",
		},
		{
			name:       "insecure comma list in the first line still fails closed",
			remoteAddr: "198.51.100.5:443",
			lines:      []string{"203.0.113.80, 10.0.0.1", "203.0.113.81"},
			strategy:   emptyStrategy,
			insecure:   true,
			wantIP:     "203.0.113.80, 10.0.0.1",
			wantErr:    ErrUnparseableClient,
		},
	})
}
