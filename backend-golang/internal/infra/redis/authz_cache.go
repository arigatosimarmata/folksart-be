package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"folksart-be/backend-golang/internal/domain"
	goredis "github.com/redis/go-redis/v9"
)

const invalidationChannel = "iam:pubsub:invalidate"

// AuthZCache implements domain.AuthZCache backed by the Redis AuthZ Cache (allkeys-lru)
// plus a small L1 local cache invalidated via Redis Pub/Sub.
type AuthZCache struct {
	client *goredis.Client
	mu     sync.RWMutex
	l1     map[string]l1Entry
}

type l1Entry struct {
	bundle    domain.AuthZBundle
	expiresAt time.Time
}

func NewAuthZCache(client *goredis.Client) *AuthZCache {
	return &AuthZCache{
		client: client,
		l1:     make(map[string]l1Entry),
	}
}

func (c *AuthZCache) Ping(ctx context.Context) error {
	return c.client.Ping(ctx).Err()
}

func (c *AuthZCache) GetBundle(ctx context.Context, key string) (*domain.AuthZBundle, error) {
	now := time.Now().UTC()
	c.mu.RLock()
	if entry, ok := c.l1[key]; ok && entry.expiresAt.After(now) {
		if entry.bundle.NearestJITExpiry == nil || entry.bundle.NearestJITExpiry.After(now) {
			cp := entry.bundle
			c.mu.RUnlock()
			return &cp, nil
		}
	}
	c.mu.RUnlock()

	raw, err := c.client.Get(ctx, key).Result()
	if errors.Is(err, goredis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var bundle domain.AuthZBundle
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		return nil, fmt.Errorf("unmarshal authz bundle: %w", err)
	}
	if bundle.NearestJITExpiry != nil && !bundle.NearestJITExpiry.After(now) {
		return nil, nil
	}

	c.mu.Lock()
	l1Exp := now.Add(30 * time.Second)
	if bundle.NearestJITExpiry != nil && bundle.NearestJITExpiry.Before(l1Exp) {
		l1Exp = *bundle.NearestJITExpiry
	}
	c.l1[key] = l1Entry{bundle: bundle, expiresAt: l1Exp}
	c.mu.Unlock()

	return &bundle, nil
}

// SetBundle persists an immutable AuthZ bundle with TTL strictly capped at min(baseTTL, nearest_jit_expires_at - now).
func (c *AuthZCache) SetBundle(ctx context.Context, key string, bundle domain.AuthZBundle, baseTTL time.Duration) error {
	now := time.Now().UTC()
	ttl := baseTTL
	if bundle.NearestJITExpiry != nil {
		remaining := bundle.NearestJITExpiry.Sub(now)
		if remaining <= 0 {
			return nil
		}
		if remaining < ttl {
			ttl = remaining
		}
	}
	if ttl <= 0 {
		return nil
	}

	raw, err := json.Marshal(bundle)
	if err != nil {
		return fmt.Errorf("marshal authz bundle: %w", err)
	}
	if err := c.client.Set(ctx, key, string(raw), ttl).Err(); err != nil {
		return err
	}

	c.mu.Lock()
	l1Exp := now.Add(minDuration(ttl, 30*time.Second))
	c.l1[key] = l1Entry{bundle: bundle, expiresAt: l1Exp}
	c.mu.Unlock()
	return nil
}

func (c *AuthZCache) ClearL1() {
	c.mu.Lock()
	c.l1 = make(map[string]l1Entry)
	c.mu.Unlock()
}

func (c *AuthZCache) DeleteBundle(ctx context.Context, key string) error {
	c.mu.Lock()
	delete(c.l1, key)
	c.mu.Unlock()
	if c.client == nil || key == "" {
		return nil
	}
	return c.client.Del(ctx, key).Err()
}

func (c *AuthZCache) PublishInvalidation(ctx context.Context, ev domain.InvalidationEvent) error {
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	c.ClearL1()
	return c.client.Publish(ctx, invalidationChannel, string(raw)).Err()
}

func (c *AuthZCache) SubscribeInvalidations(ctx context.Context, handler func(domain.InvalidationEvent)) error {
	pubsub := c.client.Subscribe(ctx, invalidationChannel)
	defer pubsub.Close()

	ch := pubsub.Channel()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			c.ClearL1()
			if handler != nil {
				var ev domain.InvalidationEvent
				if err := json.Unmarshal([]byte(msg.Payload), &ev); err == nil {
					handler(ev)
				}
			}
		}
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
