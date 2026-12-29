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
	// The two WARN lines are those of the other legs with a gate.
	msgBackOffLaxerThanFailure    = "crowdsec bouncer backoff action laxer than failure action"
	msgBackOffStricterThanFailure = "crowdsec bouncer backoff action stricter than failure action"
)

// redisSettings are the resolved captchaRedis* settings of gate mode ip.
type redisSettings struct {
	BackOffAction     string `json:"backOffAction"`
	BackOffPeriodSecs int64  `json:"backOffPeriodSecs"`
	Database          string `json:"database"`
	FailureAction     string `json:"failureAction"`
	Host              string `json:"host"`
	Password          string `json:"password"`
}

// redisOutcome is how one Redis command ended.
type redisOutcome int

const (
	// redisAnswered means that Redis answered the command.
	redisAnswered redisOutcome = iota
	// redisFailed means no answer: an error, the budget, or no free connection.
	redisFailed
	// redisSkipped means that the gate is backing off and Redis was not called.
	redisSkipped
	// redisClientLeft means that the client ended the request first.
	redisClientLeft
)

// redisSettingsFrom reads the captchaRedis* settings in gate mode ip, and returns nil in mode cookie.
func redisSettingsFrom(cfg *configuration.Config) *redisSettings {
	if cfg.CaptchaGateMode != configuration.CaptchaGateModeIP {
		return nil
	}
	password, _ := configuration.GetVariable(cfg, "CaptchaRedisPassword")
	return &redisSettings{
		BackOffAction:     configuration.EffectiveCaptchaRedisAction(cfg.CaptchaRedisBackOffAction),
		BackOffPeriodSecs: cfg.CaptchaRedisUnhealthyBackOffPeriodSecs,
		Database:          cfg.CaptchaRedisDatabase,
		FailureAction:     configuration.EffectiveCaptchaRedisAction(cfg.CaptchaRedisFailureAction),
		Host:              strings.TrimSpace(cfg.CaptchaRedisHost),
		Password:          password,
	}
}

// ipPassStore remembers in Redis which client IPs solved the captcha. When Redis cannot answer, the
// failure or backoff action says what the visitor gets.
type ipPassStore struct {
	backOffAction      string          // answer while the gate skips Redis
	failureAction      string          // answer when Redis fails
	gate               *admission.Gate // skips Redis for a cooldown after repeated failures; nil when off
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
		PeriodSecs: settings.BackOffPeriodSecs,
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
	warnBackOffActionRank(log, settings)
	return &ipPassStore{
		backOffAction:      settings.BackOffAction,
		failureAction:      settings.FailureAction,
		gate:               gate,
		gracePeriodSeconds: gracePeriodSeconds,
		host:               settings.Host,
		keyPrefix:          ipPassKeyPrefix + provider + ":" + hashBytes([]byte(siteKey)) + ":",
		log:                log,
		password:           settings.Password,
		redis:              redis,
	}, nil
}

// warnBackOffActionRank logs one WARN when the gate is on and the backoff action differs from the failure
// action: after the first failures the outage gets the other answer. The configuration is accepted.
func warnBackOffActionRank(log *slog.Logger, settings redisSettings) {
	failure, backOff := configuration.ActionSeverity(settings.FailureAction), configuration.ActionSeverity(settings.BackOffAction)
	if settings.BackOffPeriodSecs <= 0 || failure == backOff {
		return
	}
	message := msgBackOffStricterThanFailure
	if backOff < failure {
		message = msgBackOffLaxerThanFailure
	}
	log.Warn(message, "leg", "captcha-redis", "failureAction", settings.FailureAction, "backOffAction", settings.BackOffAction,
		"hint", "set captchaRedisBackOffAction to "+settings.FailureAction+" to keep one answer for the whole outage")
}

// check reports whether remoteIP holds a pass, and the configured action when Redis could not say.
func (s *ipPassStore) check(ctx context.Context, remoteIP string, now time.Time) GateCheck {
	passed, outcome := s.has(ctx, remoteIP, now)
	switch outcome {
	case redisFailed:
		return GateCheck{OutageAction: s.failureAction}
	case redisSkipped:
		return GateCheck{OutageAction: s.backOffAction, BackingOff: true}
	default:
		return GateCheck{Passed: passed}
	}
}

// has reports whether remoteIP solved the captcha within the grace period, and how the lookup ended. The stored value is the time of
// the solve, so a shorter captchaGracePeriodSeconds also applies to solves already stored.
func (s *ipPassStore) has(ctx context.Context, remoteIP string, now time.Time) (bool, redisOutcome) {
	if remoteIP == "" {
		return false, redisAnswered
	}
	var value []byte
	outcome := s.runRedisCommand(ctx, func(callCtx context.Context) error {
		stored, err := s.redis.Get(callCtx, s.keyPrefix+remoteIP)
		if simpleredis.IsMiss(err) {
			return nil
		}
		value = stored
		return err
	})
	if outcome != redisAnswered {
		return false, outcome
	}
	issuedUnix, err := strconv.ParseInt(string(value), 10, 64)
	return err == nil && withinGrace(issuedUnix, now, s.gracePeriodSeconds), redisAnswered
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

// runRedisCommand runs command within ipPassBudget, unless the gate is backing off, and reports how it ended.
// A failure goes to the gate and to a debounced ERROR; a client that left is neither. Two failures do not
// start a backoff, because Redis is up: a wait for a free connection, and a rejected password.
func (s *ipPassStore) runRedisCommand(ctx context.Context, command func(context.Context) error) redisOutcome {
	ticket, err := s.gate.Admit(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return redisClientLeft
		}
		s.log.Error("fail to admit captcha redis command", "error", err)
		return redisFailed
	}
	if !ticket.Admitted {
		return redisSkipped
	}
	callCtx, cancel := context.WithTimeout(ctx, ipPassBudget)
	defer cancel()
	err = command(callCtx)
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		return redisClientLeft
	}
	if !simpleredis.IsPoolWait(err) {
		s.gate.Record(ticket, err == nil || errors.Is(err, simpleredis.ErrNoAuth))
	}
	if err != nil {
		logger.Debounced(s.log, slog.LevelError, ipPassUnavailableInterval, msgRedisUnavailable, "host", s.host, "error", s.withoutPassword(err))
		return redisFailed
	}
	return redisAnswered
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
