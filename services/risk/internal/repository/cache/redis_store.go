package cache

import (
	"context"
	"encoding/json"
	"time"

	"risk/internal/model"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"
)

const (
	rulesTTL        = 5 * time.Minute
	policiesTTL     = 5 * time.Minute
	latestDeviceTTL = 2 * time.Minute
	idempotencyTTL  = 10 * time.Minute
	velocityTTL     = 1 * time.Hour

	redisOpTimeout = 50 * time.Millisecond
)

type cachedIdempotencyEntry struct {
	RequestHash string                   `json:"request_hash"`
	Response    model.EvaluationResponse `json:"response"`
}

// RedisStore provides circuit-breaker-wrapped caching, singleflight loading, and fast idempotency.
type RedisStore struct {
	rdb *redis.Client
	cb  *CircuitBreaker
	sf  singleflight.Group
}

// NewRedisStore creates a RedisStore. Passing nil client runs safely in degraded mode.
func NewRedisStore(rdb *redis.Client) *RedisStore {
	return &RedisStore{
		rdb: rdb,
		cb:  NewCircuitBreaker(defaultFailureThresh, defaultCircuitResetTTL),
	}
}

// IsDegraded returns true when Redis is unconfigured or its circuit breaker is open.
func (s *RedisStore) IsDegraded() bool {
	if s.rdb == nil {
		return true
	}
	return s.cb.IsOpen()
}

func (s *RedisStore) canUseRedis() bool {
	return s.rdb != nil && s.cb.Allow()
}

// InvalidateRules removes cached active rules for a tenant.
func (s *RedisStore) InvalidateRules(ctx context.Context, tenantID uuid.UUID) {
	if !s.canUseRedis() {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	if err := s.rdb.Del(opCtx, rulesKey(tenantID)).Err(); err != nil {
		s.cb.RecordFailure()
		return
	}
	s.cb.RecordSuccess()
}

// InvalidatePolicies removes cached active policies for a tenant.
func (s *RedisStore) InvalidatePolicies(ctx context.Context, tenantID uuid.UUID) {
	if !s.canUseRedis() {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	if err := s.rdb.Del(opCtx, policiesKey(tenantID)).Err(); err != nil {
		s.cb.RecordFailure()
		return
	}
	s.cb.RecordSuccess()
}

// GetOrLoadActiveRules returns active rules from Redis or loads from PostgreSQL using singleflight.
func (s *RedisStore) GetOrLoadActiveRules(
	ctx context.Context,
	tenantID uuid.UUID,
	loader func(context.Context) ([]model.PublishedRule, error),
) ([]model.PublishedRule, bool, error) {
	if s.canUseRedis() {
		opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
		raw, err := s.rdb.Get(opCtx, rulesKey(tenantID)).Bytes()
		cancel()
		if err == nil {
			s.cb.RecordSuccess()
			var rules []model.PublishedRule
			if uerr := json.Unmarshal(raw, &rules); uerr == nil {
				return rules, false, nil
			}
		} else if err != redis.Nil {
			s.cb.RecordFailure()
		} else {
			s.cb.RecordSuccess()
		}
	}

	degraded := s.IsDegraded()
	res, err, _ := s.sf.Do("rules:"+tenantID.String(), func() (any, error) {
		rules, lerr := loader(ctx)
		if lerr != nil {
			return nil, lerr
		}
		if s.canUseRedis() {
			if b, merr := json.Marshal(rules); merr == nil {
				opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
				if serr := s.rdb.Set(opCtx, rulesKey(tenantID), b, rulesTTL).Err(); serr != nil {
					s.cb.RecordFailure()
				} else {
					s.cb.RecordSuccess()
				}
				cancel()
			}
		}
		return rules, nil
	})
	if err != nil {
		return nil, degraded, err
	}
	return res.([]model.PublishedRule), degraded, nil
}

// GetOrLoadActivePolicies returns active policies from Redis or loads from PostgreSQL using singleflight.
func (s *RedisStore) GetOrLoadActivePolicies(
	ctx context.Context,
	tenantID uuid.UUID,
	loader func(context.Context) ([]model.PublishedPolicy, error),
) ([]model.PublishedPolicy, bool, error) {
	if s.canUseRedis() {
		opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
		raw, err := s.rdb.Get(opCtx, policiesKey(tenantID)).Bytes()
		cancel()
		if err == nil {
			s.cb.RecordSuccess()
			var policies []model.PublishedPolicy
			if uerr := json.Unmarshal(raw, &policies); uerr == nil {
				return policies, false, nil
			}
		} else if err != redis.Nil {
			s.cb.RecordFailure()
		} else {
			s.cb.RecordSuccess()
		}
	}

	degraded := s.IsDegraded()
	res, err, _ := s.sf.Do("policies:"+tenantID.String(), func() (any, error) {
		policies, lerr := loader(ctx)
		if lerr != nil {
			return nil, lerr
		}
		if s.canUseRedis() {
			if b, merr := json.Marshal(policies); merr == nil {
				opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
				if serr := s.rdb.Set(opCtx, policiesKey(tenantID), b, policiesTTL).Err(); serr != nil {
					s.cb.RecordFailure()
				} else {
					s.cb.RecordSuccess()
				}
				cancel()
			}
		}
		return policies, nil
	})
	if err != nil {
		return nil, degraded, err
	}
	return res.([]model.PublishedPolicy), degraded, nil
}

// GetIdempotent checks Redis for a cached evaluation response and its original request_hash.
func (s *RedisStore) GetIdempotent(ctx context.Context, tenantID uuid.UUID, key string) (*model.EvaluationResponse, string, bool) {
	if key == "" || !s.canUseRedis() {
		return nil, "", false
	}
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()

	raw, err := s.rdb.Get(opCtx, idemKey(tenantID, key)).Bytes()
	if err != nil {
		if err != redis.Nil {
			s.cb.RecordFailure()
		} else {
			s.cb.RecordSuccess()
		}
		return nil, "", false
	}
	s.cb.RecordSuccess()

	var entry cachedIdempotencyEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, "", false
	}
	resp := entry.Response
	return &resp, entry.RequestHash, true
}

// SetIdempotent caches an evaluation response and its request_hash best-effort in Redis.
func (s *RedisStore) SetIdempotent(ctx context.Context, tenantID uuid.UUID, key, requestHash string, resp *model.EvaluationResponse) {
	if key == "" || resp == nil || !s.canUseRedis() {
		return
	}
	b, err := json.Marshal(cachedIdempotencyEntry{
		RequestHash: requestHash,
		Response:    *resp,
	})
	if err != nil {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	if err := s.rdb.Set(opCtx, idemKey(tenantID, key), b, idempotencyTTL).Err(); err != nil {
		s.cb.RecordFailure()
		return
	}
	s.cb.RecordSuccess()
}

// SetLatestDeviceEvaluation caches the latest evaluation summary for a device.
func (s *RedisStore) SetLatestDeviceEvaluation(ctx context.Context, tenantID, deviceID uuid.UUID, resp *model.EvaluationResponse) {
	if resp == nil || !s.canUseRedis() {
		return
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	if err := s.rdb.Set(opCtx, latestDeviceKey(tenantID, deviceID), b, latestDeviceTTL).Err(); err != nil {
		s.cb.RecordFailure()
		return
	}
	s.cb.RecordSuccess()
}

// IncrementVelocity1h atomically increments the 1-hour device telemetry counter.
func (s *RedisStore) IncrementVelocity1h(ctx context.Context, tenantID, deviceID uuid.UUID) (int, bool) {
	if !s.canUseRedis() {
		return 0, false
	}
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()

	k := velocityKey(tenantID, deviceID)
	pipe := s.rdb.TxPipeline()
	incr := pipe.Incr(opCtx, k)
	pipe.Expire(opCtx, k, velocityTTL)
	if _, err := pipe.Exec(opCtx); err != nil {
		s.cb.RecordFailure()
		return 0, false
	}
	s.cb.RecordSuccess()
	return int(incr.Val()), true
}

func rulesKey(tenantID uuid.UUID) string {
	return "risk:rules:" + tenantID.String()
}

func policiesKey(tenantID uuid.UUID) string {
	return "risk:policies:" + tenantID.String()
}

func latestDeviceKey(tenantID, deviceID uuid.UUID) string {
	return "risk:device:latest:" + tenantID.String() + ":" + deviceID.String()
}

func idemKey(tenantID uuid.UUID, key string) string {
	return "risk:idem:" + tenantID.String() + ":" + key
}

func velocityKey(tenantID, deviceID uuid.UUID) string {
	return "risk:vel:" + tenantID.String() + ":" + deviceID.String() + ":1h"
}
