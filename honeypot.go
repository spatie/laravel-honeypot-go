// Package honeypot prevents spam submitted through forms in Laravel Go.
package honeypot

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
)

// ErrSpam identifies a rejected submission. Wrap it in custom checkers to reject spam.
var ErrSpam = errors.New("honeypot: spam detected")

// Checker replaces the complete spam checking policy.
// Implementations must be safe for concurrent requests and must not modify fields.
type Checker interface {
	Check(context.Context, map[string]any) error
}

// Service generates fields and checks submissions using application-scoped keys and time.
type Service struct {
	config Config
}

type token struct {
	Purpose string    `json:"purpose"`
	Scope   string    `json:"scope"`
	Name    string    `json:"name"`
	Timing  string    `json:"timing"`
	ValidAt time.Time `json:"validAt"`
}

// Fields generates fresh template data or an Inertia prop in an application context.
func (s *Service) Fields(ctx context.Context) (Fields, error) {
	f := Fields{
		Enabled: s.config.Enabled, NameFieldName: s.config.NameFieldName,
		UnrandomizedNameFieldName: s.config.NameFieldName,
		ValidFromFieldName:        s.config.ValidFromFieldName,
	}
	if err := ctx.Err(); err != nil {
		return f, err
	}
	if !f.Enabled {
		return f, nil
	}
	if s.config.RandomizeNameFieldName {
		f.NameFieldName += "_" + rand.Text()
	}
	var err error
	f.EncryptedValidFrom, err = crypt.Encrypt(ctx, token{
		Purpose: "spatie-honeypot:go:v1", Scope: s.config.Scope,
		Name: f.NameFieldName, Timing: f.ValidFromFieldName,
		ValidAt: date.Now(ctx).Add(s.config.MinimumAge),
	})
	return f, err
}

// Check validates a complete input map without changing it or dispatching events.
// Only nil and exactly empty strings are accepted in the trap. Other errors
// from a custom checker are operational failures, not spam.
func (s *Service) Check(ctx context.Context, fields map[string]any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.config.Enabled {
		return nil
	}
	if s.config.Checker != nil {
		return s.config.Checker.Check(ctx, fields)
	}
	name := ""
	for key := range fields {
		if strings.HasPrefix(key, s.config.NameFieldName+"[") ||
			strings.HasPrefix(key, s.config.ValidFromFieldName+"[") {
			return ErrSpam
		}
		if key == s.config.NameFieldName || (s.config.RandomizeNameFieldName && strings.HasPrefix(key, s.config.NameFieldName+"_")) {
			if name != "" {
				return ErrSpam
			}
			name = key
		}
	}
	value, hasName := fields[name]
	hasName = hasName && name != ""
	timing, hasTiming := fields[s.config.ValidFromFieldName]
	if !s.config.FieldsRequired && !hasName && !hasTiming {
		return nil
	}
	if !hasName || (value != nil && value != "") {
		return ErrSpam
	}
	if !s.config.ValidFromTimestamp {
		return nil
	}
	encrypted, ok := timing.(string)
	if !ok || encrypted == "" || len(encrypted) > 4096 {
		return ErrSpam
	}
	t, err := crypt.Decrypt[token](ctx, encrypted)
	if errors.Is(err, crypt.ErrMissingKey) {
		return err
	}
	if err != nil || t.Purpose != "spatie-honeypot:go:v1" || t.Scope != s.config.Scope ||
		t.Name != name || t.Timing != s.config.ValidFromFieldName || t.ValidAt.IsZero() || date.Now(ctx).Before(t.ValidAt) {
		return ErrSpam
	}
	return nil
}
