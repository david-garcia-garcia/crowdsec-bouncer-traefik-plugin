package appsec

import (
	"log/slog"
	"net/http"
	"time"

	configuration "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

// transport is AppSec HTTP plus the API key.
// Stored on Client as atomic.Value: Yaegi v0.16 cannot take atomic.Pointer[T]
// from another package as a struct field.
type transport struct {
	httpClient                    *http.Client
	key                           string
	queue                         wafhop.Queue
	httpTimeout                   time.Duration
	maxConnections                int
	appsecTLSInsecureVerify       bool
	appsecTLSCertificateAuthority string
	TLSClientCertificate          string
}

// newTransport builds HTTP+auth from cfg. AppSec TLS uses GetTLSConfigCrowdsec(..., true).
func newTransport(config *configuration.Config, log *slog.Logger) (*transport, error) {
	tlsConfig, err := configuration.GetTLSConfigCrowdsec(config, log, true)
	if err != nil {
		return nil, err
	}
	// Store the AppSec timeout so AdoptTransport last-writes a knob change.
	httpTimeout, err := configuration.AppsecHTTPTimeoutDuration(config)
	if err != nil {
		return nil, err
	}
	// Every connection the cap allows is kept for reuse. Keeping fewer closes and redials them under load,
	// until Traefik runs out of local ports.
	maxConnections := int(config.AppsecMaxConnections)
	return &transport{
		httpClient: &http.Client{
			Transport: &http.Transport{
				MaxConnsPerHost:     maxConnections,
				MaxIdleConns:        maxConnections,
				MaxIdleConnsPerHost: maxConnections,
				IdleConnTimeout:     30 * time.Second,
				TLSClientConfig:     tlsConfig,
			},
			Timeout: httpTimeout,
		},
		key:                           config.AppsecKey,
		queue:                         wafhop.NewQueue(config.AppsecQueueEnabled, maxConnections),
		httpTimeout:                   httpTimeout,
		maxConnections:                maxConnections,
		appsecTLSInsecureVerify:       config.AppsecTLSInsecureVerify,
		appsecTLSCertificateAuthority: config.AppsecTLSCertificateAuthority,
		TLSClientCertificate:          config.AppsecTLSClientCertificate,
	}, nil
}

// fieldsDiffer reports whether timeout, connections, or AppSec TLS extras changed.
func (t *transport) fieldsDiffer(other *transport) bool {
	if t == nil || other == nil {
		return t != other
	}
	return t.httpTimeout != other.httpTimeout ||
		t.maxConnections != other.maxConnections ||
		t.appsecTLSInsecureVerify != other.appsecTLSInsecureVerify ||
		t.appsecTLSCertificateAuthority != other.appsecTLSCertificateAuthority ||
		t.TLSClientCertificate != other.TLSClientCertificate
}

type idleCloser interface {
	CloseIdleConnections()
}

func closeIdle(httpClient *http.Client) {
	if httpClient == nil {
		return
	}
	if closer, ok := httpClient.Transport.(idleCloser); ok {
		closer.CloseIdleConnections()
	}
}

// currentTransport is the stored HTTP+auth snapshot, or nil before the first Store.
func (c *Client) currentTransport() *transport {
	stored := c.transport.Load()
	if stored == nil {
		return nil
	}
	loaded, _ := stored.(*transport)
	return loaded
}

// AdoptTransport replaces AppSec HTTP+auth with cfg and idle-closes the previous client.
// Last Store wins. Returns whether timeout, connections, or TLS extras changed.
func (c *Client) AdoptTransport(cfg *configuration.Config) (bool, error) {
	next, err := newTransport(cfg, c.log)
	if err != nil {
		return false, err
	}
	replaced := next.fieldsDiffer(c.currentTransport())
	previous, _ := c.transport.Swap(next).(*transport)
	if previous != nil {
		closeIdle(previous.httpClient)
	}
	if replaced {
		c.log.Info("appsec transport replaced",
			"httpTimeout", next.httpTimeout.String(),
			"maxConnections", next.maxConnections,
			"appsecTlsInsecureVerify", next.appsecTLSInsecureVerify,
			"appsecTlsCa", next.appsecTLSCertificateAuthority != "",
			"appsecTlsCert", next.TLSClientCertificate != "",
		)
	}
	return replaced, nil
}
