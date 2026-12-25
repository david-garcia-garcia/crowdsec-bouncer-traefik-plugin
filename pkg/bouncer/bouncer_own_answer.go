package bouncer

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/answerwriter"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

const (
	msgAnswerWriteExpired = "client did not receive the response before the write deadline; response cut"
	msgAnswerClientLeft   = "client closed the connection before the response ended"
)

// answerWriteExpiredWarnWindow is the debounce window of the write deadline WARN.
const answerWriteExpiredWarnWindow = 5 * time.Second

// finishOwnAnswer ends a response the bouncer wrote itself and logs why it did not reach the client whole.
// The WARN names the request by path only, so a query string never reaches the log.
func (b *Bouncer) finishOwnAnswer(answer *answerwriter.Writer, httpReq *http.Request, clientIP string) {
	failure := answer.Finish()
	if failure == nil {
		return
	}
	if !failure.Expired {
		b.log.Debug(msgAnswerClientLeft, "ip", clientIP, "error", failure.Err)
		return
	}
	logger.Debounced(b.log, slog.LevelWarn, answerWriteExpiredWarnWindow, msgAnswerWriteExpired,
		"ip", clientIP, "method", httpReq.Method, "host", httpReq.Host, "path", httpReq.URL.Path,
		"timeout", failure.Allowed.Round(time.Millisecond).String(), "error", failure.Err)
}
