package events

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

type Subscription struct {
	UseEventID                     bool
	ID, Name, Resource, Generation string
	Expires                        time.Time
	MaxAgeMs                       int64
	Credentials                    []byte
	Endpoint                       `gorm:"-"`
}
type Endpoint struct {
	URL              string
	Secret, Previous []byte
	Until            time.Time
}
type Receipt struct {
	ID        string
	CreatedAt time.Time
}
type Delivery struct {
	ID, SubscriptionID, Generation, EventID string
	Body                                    []byte
	Attempts                                int
	Due, CreatedAt                          time.Time
}

//go:generate mockgen -source=store.go -destination=callback_mock_test.go -package=events
type Callback interface {
	Allowed(string) bool
	Post(context.Context, Subscription, string, []byte) int
}
type Store struct {
	db   *gorm.DB
	box  cipher.AEAD
	hook Callback
}

func Open(dsn string, key []byte, h *Hook) (*Store, error) {
	if len(key) != 32 {
		return nil, errors.New("expected 32 byte storage key")
	}
	block, _ := aes.NewCipher(key)
	box, _ := cipher.NewGCMWithRandomNonce(block)
	db, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if e != nil {
		return nil, e
	}
	store := &Store{db, box, h}
	err := db.AutoMigrate(&Subscription{}, &Receipt{}, &Delivery{})
	if err == nil {
		var batch []Subscription
		err = db.Select("id", "credentials").Where(clause.Gt{Column: "expires", Value: time.Now()}).FindInBatches(&batch, 100, func(_ *gorm.DB, _ int) error {
			for i := range batch {
				if store.decrypt(&batch[i]) != nil {
					return errors.New("cannot decrypt active subscriptions with STORAGE_KEY")
				}
			}
			return nil
		}).Error
	}
	if err != nil {
		pool, _ := db.DB()
		_ = pool.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	pool, err := s.db.DB()
	if err != nil {
		return err
	}
	return pool.PingContext(ctx)
}

type Options struct {
	Meta      map[string]any `json:"_meta"`
	Name      string
	Arguments struct{ ResourceID string }
	Delivery  struct{ Mode, URL, Secret string }
	TTL       *int64 `json:"ttlMs"`
	MaxAge    *int64 `json:"maxAgeMs"`
	Cursor    *string
}

// Beta clients advertise the extension per request. Direct events clients
// use the event ID as their signed webhook ID.
func (p Options) DeclaresExtension() bool {
	caps, _ := p.Meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any)
	extensions, _ := caps["extensions"].(map[string]any)
	_, ok := extensions["io.modelcontextprotocol/events"].(map[string]any)
	return ok
}

type Obj = map[string]any

func problem(code int, message string) Obj { return Obj{"code": code, "message": message} }
func (s *Store) Change(ctx context.Context, p Options, remove bool) (Obj, Obj) {
	invalid := problem(-32602, "Invalid parameters")
	failure := problem(-32603, "Storage unavailable")
	d := p.Delivery
	if Types[p.Name] == "" {
		return nil, problem(-32023, "Unknown event")
	}
	if !s.hook.Allowed(d.URL) || p.Arguments.ResourceID != "" && !safe.MatchString(p.Arguments.ResourceID) {
		return nil, invalid
	}
	sum := sha256.Sum256([]byte(p.Name + "\n" + p.Arguments.ResourceID + "\n" + d.URL))
	sub := Subscription{UseEventID: !p.DeclaresExtension(), ID: "sub_" + hex.EncodeToString(sum[:]), Name: p.Name, Resource: p.Arguments.ResourceID}

	if remove {
		if d.Secret != "" || d.Mode != "" && d.Mode != "webhook" {
			return nil, invalid
		}
		r := s.db.WithContext(ctx).Delete(&sub)
		if r.Error != nil {
			return nil, failure
		}
		if r.RowsAffected == 0 && !sub.UseEventID {
			return nil, problem(-32023, "Unknown subscription")
		}
		return Obj{}, nil
	}
	if d.Mode == "" {
		return nil, invalid
	}
	if d.Mode != "webhook" || p.Cursor != nil {
		feature := "deliveryMode"
		if p.Cursor != nil {
			feature = "replay"
		}
		return nil, Obj{"code": -32026, "message": "Unsupported feature", "data": Obj{"feature": feature}}
	}
	secret, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(d.Secret, "whsec_"))
	if err != nil || !strings.HasPrefix(d.Secret, "whsec_") || len(secret) < 24 || len(secret) > 64 || strings.ContainsAny(d.Secret, "\r\n") || p.TTL != nil && *p.TTL < 0 || p.MaxAge != nil && *p.MaxAge < 0 {
		return nil, invalid
	}
	ttl := 24 * time.Hour
	if p.TTL != nil {
		ttl = time.Duration(min(ttl.Milliseconds(), max(*p.TTL, 1000))) * time.Millisecond
	}
	if p.MaxAge != nil {
		sub.MaxAgeMs = min(*p.MaxAge, ttl.Milliseconds())
	}
	sub.Endpoint = Endpoint{URL: d.URL, Secret: secret}
	if s.hook.Post(ctx, sub, "msg_"+rand.Text(), nil)/100 != 2 {
		code := -32027
		if sub.UseEventID {
			code = -32015
		}
		return nil, Obj{"code": code, "message": "Verification failed", "data": Obj{"reason": "challenge_failed"}}
	}
	sub.Expires = time.Now().UTC().Add(ttl)
	sub.Generation = rand.Text()
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&sub).Error; e != nil {
			return e
		}
		var old Subscription
		if e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&old, Subscription{ID: sub.ID}).Error; e != nil {
			return e
		}
		if old.Expires.After(time.Now()) && old.Generation != sub.Generation {
			if e := s.decrypt(&old); e != nil {
				return e
			}
			sub.Generation = old.Generation
			sub.Previous, sub.Until = old.Secret, minTime(old.Expires, time.Now().Add(5*time.Minute))
			if string(old.Secret) == string(secret) {
				sub.Endpoint = old.Endpoint
			}
		}
		raw, _ := json.Marshal(sub.Endpoint)
		sub.Credentials = s.box.Seal(nil, nil, raw, []byte(sub.ID))
		return tx.Save(&sub).Error
	})
	if err != nil {
		return nil, failure
	}
	return Obj{"id": sub.ID, "refreshBefore": sub.Expires, "cursor": nil, "truncated": false}, nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func (s *Store) decrypt(sub *Subscription) error {
	raw, e := s.box.Open(nil, nil, sub.Credentials, []byte(sub.ID))
	if e != nil {
		return e
	}
	return json.Unmarshal(raw, &sub.Endpoint)
}

func (s *Store) enqueue(ctx context.Context, id, name string, data Obj, occurred time.Time) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		r := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&Receipt{ID: id})
		if r.Error != nil || r.RowsAffected == 0 {
			return r.Error
		}
		now := time.Now().UTC()
		var subs []Subscription
		if e := tx.Where(&Subscription{Name: name}).Where(clause.Gt{Column: "expires", Value: now}).Find(&subs).Error; e != nil {
			return e
		}
		body, _ := json.Marshal(Obj{"name": name, "eventId": "evt_" + id, "timestamp": occurred, "data": data, "cursor": nil})
		for _, sub := range subs {
			if sub.Resource != "" && sub.Resource != data["resourceId"] {
				continue
			}
			job := Delivery{ID: "msg_" + rand.Text(), EventID: "evt_" + id, SubscriptionID: sub.ID, Generation: sub.Generation, Due: now, Body: body}
			if e := tx.Create(&job).Error; e != nil {
				return e
			}
		}
		return nil
	})
}

// Use the signed envelope timestamp on every retry. CreatedAt governs queue retention only.
func (job Delivery) fresh(maxAgeMs int64) bool {
	var event struct{ Timestamp time.Time }
	return json.Unmarshal(job.Body, &event) == nil && time.Since(event.Timestamp) <= time.Duration(maxAgeMs)*time.Millisecond
}

func (s *Store) deliver(ctx context.Context) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var job Delivery
		r := tx.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).Where(clause.Lte{Column: "due", Value: time.Now()}).Order("due").Limit(1).Find(&job)
		if r.Error != nil || r.RowsAffected == 0 {
			return r.Error
		}
		var sub Subscription
		r = tx.Where(Subscription{ID: job.SubscriptionID, Generation: job.Generation}).Where(clause.Gt{Column: "expires", Value: time.Now()}).Limit(1).Find(&sub)
		if r.Error != nil {
			return r.Error
		}
		if r.RowsAffected > 0 && (sub.MaxAgeMs == 0 || job.fresh(sub.MaxAgeMs)) {
			if e := s.decrypt(&sub); e != nil {
				return e
			}
			id := job.ID
			if sub.UseEventID {
				id = job.EventID
			}
			status := s.hook.Post(ctx, sub, id, job.Body)
			if status/100 != 2 && status != 410 && status != 413 && job.Attempts < 5 {
				job.Due = time.Now().Add(time.Minute << job.Attempts)
				job.Attempts++
				return tx.Save(&job).Error
			}
		}
		return tx.Delete(&job).Error
	})
}

func (s *Store) Run(ctx context.Context) {
	nextCleanup := time.Now()
	for ctx.Err() == nil {
		if s.deliver(ctx) != nil {
			time.Sleep(time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
		if time.Now().After(nextCleanup) {
			nextCleanup = time.Now().Add(time.Minute)
			db := s.db.WithContext(ctx)
			db.Where(clause.Lte{Column: "expires", Value: time.Now()}).Delete(&Subscription{})
			db.Where(clause.Lt{Column: "created_at", Value: time.Now().Add(-7 * 24 * time.Hour)}).Delete(&Receipt{})
			db.Where(clause.Lt{Column: "created_at", Value: time.Now().Add(-24 * time.Hour)}).Delete(&Delivery{})
		}
	}
}
