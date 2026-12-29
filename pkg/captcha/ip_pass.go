package captcha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/admission"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	simpleredis "github.com/david-garcia-garcia/traefik-middleware-utilities/simpleredis"
)

const (
	// ipPassKeyPrefix starts every Redis key of a remembered solve.
	ipPassKeyPrefix = "captcha:pass:" //nolint:gosec // G101: a key prefix, not a credential
	// ipPassBudget bounds one Redis lookup or write, dial included.
	ipPassBudget = 250 * time.Millisecond
	// ipPassBackOffSecs is how long Redis is skipped after repeated failures.
	ipPassBackOffSecs = 10
	// ipPassMaxConnections is the most connections open to Redis at once. Requests that are due a captcha come
	// in bursts during an attack; past this they wait for a connection.
	ipPassMaxConnections = 64
	// ipPassUnavailableInterval is how often msgRedisUnavailable may repeat.
	ipPassUnavailableInterval = 5 * time.Second
)

// Log messages of the Redis behind gate mode ip.
const (
	msgRedisUnavailable    = "crowdsec captcha redis unavailable"
	msgRedisBackoffStarted = "crowdsec captcha redis backoff started"
	msgRedisBackoffEnded   = "crowdsec captcha redis backoff ended"
)

// redisSettings are the Redis server, database and resolved password of gate mode ip.
type redisSettings struct {
	Database string `json:"database"`
	Host     string `json:"host"`
	Password string `json:"password"`
}

// redisSettingsFrom reads the captchaRedis* settings in gate mode ip, and returns nil in mode cookie.
func redisSettingsFrom(cfg *configuration.Config) *redisSettings {
	if cfg.CaptchaGateMode != configuration.CaptchaGateModeIP {
		return nil
	}
	password, _ := configuration.GetVariable(cfg, "CaptchaRedisPassword")
	return &redisSettings{
		Database: cfg.CaptchaRedisDatabase,
		Host:     strings.TrimSpace(cfg.CaptchaRedisHost),
		Password: password,
	}
}

// ipPassStore remembers in Redis which client IPs solved the captcha. When Redis cannot answer, no IP has a
// pass, so the visitor gets the captcha.
type ipPassStore struct {
	gate               *admission.Gate // skips Redis for a cooldown after repeated failures
	gracePeriodSeconds int64
	host               string
	keyPrefix          string
	log                *slog.Logger
	password           string // only to keep it out of the logs
	redis              *simpleredis.SimpleRedis
}

// newIPPassStore builds the Redis client and its admission gate. It does not dial.
// Keys carry the provider and a hash of the site key: a solve counts for every captcha of that widget, on
// any replica, and for no other widget.
func newIPPassStore(settings redisSettings, provider, siteKey string, gracePeriodSeconds int64, log *slog.Logger) (*ipPassStore, error) {
	gate, err := admission.New(admission.Config{
		Leg:        "captcha-redis",
		PeriodSecs: ipPassBackOffSecs,
		MsgStarted: msgRedisBackoffStarted,
		MsgEnded:   msgRedisBackoffEnded,
	}, log)
	if err != nil {
		return nil, err
	}
	redis, err := simpleredis.New(simpleredis.Config{
		Host:           settings.Host,
		Pass:           settings.Password,
		Database:       settings.Database,
		PoolSize:       ipPassMaxConnections,
		MaxIdleConns:   ipPassMaxConnections,
		CommandTimeout: ipPassBudget,
		Logger:         logger.CappedAtDebug(log),
	})
	if err != nil {
		gate.Close()
		return nil, fmt.Errorf("captcha: redis: %w", err)
	}
	return &ipPassStore{
		gate:               gate,
		gracePeriodSeconds: gracePeriodSeconds,
		host:               settings.Host,
		keyPrefix:          ipPassKeyPrefix + provider + ":" + hashBytes([]byte(siteKey)) + ":",
		log:                log,
		password:           settings.Password,
		redis:              redis,
	}, nil
}

// has reports whether remoteIP solved the captcha within the grace period. The stored value is the time of
// the solve, so a shorter captchaGracePeriodSeconds also applies to solves already stored.
func (s *ipPassStore) has(ctx context.Context, remoteIP string, now time.Time) bool {
	if remoteIP == "" {
		return false
	}
	var value []byte
	answered := s.runRedisCommand(ctx, func(callCtx context.Context) error {
		stored, err := s.redis.Get(callCtx, s.keyPrefix+remoteIP)
		if simpleredis.IsMiss(err) {
			return nil
		}
		value = stored
		return err
	})
	if !answered {
		return false
	}
	issuedUnix, err := strconv.ParseInt(string(value), 10, 64)
	return err == nil && withinGrace(issuedUnix, now, s.gracePeriodSeconds)
}

// remember stores the solve of remoteIP for the grace period. It does not follow the request: the provider
// already accepted the answer, which cannot be sent twice.
func (s *ipPassStore) remember(remoteIP string, now time.Time) {
	if remoteIP == "" {
		return
	}
	s.runRedisCommand(context.Background(), func(callCtx context.Context) error {
		return s.redis.Set(callCtx, s.keyPrefix+remoteIP, []byte(strconv.FormatInt(now.Unix(), 10)), s.gracePeriodSeconds)
	})
}

// runRedisCommand runs command within ipPassBudget, unless the gate is backing off, and reports whether Redis
// answered. A failure goes to the gate and to a debounced ERROR; a client that left is neither. A wait for a
// free connection is logged but not a failure of Redis: a burst of requests must not start a backoff.
func (s *ipPassStore) runRedisCommand(ctx context.Context, command func(context.Context) error) bool {
	ticket, err := s.gate.Admit(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("fail to admit captcha redis command", "error", err)
		}
		return false
	}
	if !ticket.Admitted {
		return false
	}
	callCtx, cancel := context.WithTimeout(ctx, ipPassBudget)
	defer cancel()
	err = command(callCtx)
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	if !simpleredis.IsPoolWait(err) {
		s.gate.Record(ticket, err == nil)
	}
	if err != nil {
		logger.Debounced(s.log, slog.LevelError, ipPassUnavailableInterval, msgRedisUnavailable, "host", s.host, "error", s.withoutPassword(err))
		return false
	}
	return true
}

// withoutPassword is the text of err without the Redis password: a server that does not know AUTH repeats its
// arguments in the reply.
func (s *ipPassStore) withoutPassword(err error) string {
	if s.password == "" {
		return err.Error()
	}
	return strings.ReplaceAll(err.Error(), s.password, "***")
}

// close releases the Redis client and the gate. A nil store (mode cookie) has nothing to release.
func (s *ipPassStore) close() {
	if s == nil {
		return
	}
	s.gate.Close()
	s.redis.Close()
}
