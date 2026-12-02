package honeypot

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"regexp"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/view"
	"go.laravel.com/web"
)

// Config controls field generation, checking and the response to spam.
// Callbacks passed to New run after environment defaults.
type Config struct {
	Enabled                bool
	NameFieldName          string
	RandomizeNameFieldName bool
	ValidFromTimestamp     bool
	ValidFromFieldName     string
	MinimumAge             time.Duration
	FieldsRequired         bool
	Scope                  string
	Checker                Checker
	Responder              web.MiddlewareFunc
}

// DefaultConfig returns PHP-compatible defaults. Fields are optional until
// either protection field is present. Set FieldsRequired on sensitive forms.
func DefaultConfig() Config {
	return Config{
		Enabled: true, NameFieldName: "my_name", RandomizeNameFieldName: true,
		ValidFromTimestamp: true, ValidFromFieldName: "valid_from",
		MinimumAge: time.Second, Scope: "honeypot",
	}
}

// Package installs an app-scoped service, views and the honeypot template function.
type Package struct {
	configure []func(*Config)
}

// New returns a repeatable package registration. It does not enable middleware.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

//go:embed views
var views embed.FS

// Register installs fresh state each time Laravel builds an application.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := DefaultConfig()
	env := app.Env()
	cfg.Enabled = env.Bool("HONEYPOT_ENABLED", cfg.Enabled)
	cfg.NameFieldName = env.String("HONEYPOT_NAME", cfg.NameFieldName)
	cfg.RandomizeNameFieldName = env.Bool("HONEYPOT_RANDOMIZE", cfg.RandomizeNameFieldName)
	cfg.ValidFromTimestamp = env.Bool("HONEYPOT_VALID_FROM_TIMESTAMP", cfg.ValidFromTimestamp)
	cfg.ValidFromFieldName = env.String("HONEYPOT_VALID_FROM", cfg.ValidFromFieldName)
	cfg.MinimumAge = env.Value("HONEYPOT_SECONDS", cfg.MinimumAge, func(value string) (time.Duration, error) {
		return time.ParseDuration(value + "s")
	})
	cfg.FieldsRequired = env.Bool("HONEYPOT_FIELDS_REQUIRED", cfg.FieldsRequired)
	cfg.Scope = env.String("HONEYPOT_SCOPE", cfg.Scope)
	if err := env.Err(); err != nil {
		return err
	}
	for _, change := range p.configure {
		change(&cfg)
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	app.Services(&Service{config: cfg})
	files, err := fs.Sub(views, "views")
	if err != nil {
		return err
	}
	app.Views("honeypot", files)
	app.ViewFuncs(func(ctx context.Context) template.FuncMap {
		return template.FuncMap{"honeypot": func() (template.HTML, error) {
			return From(ctx).Render(ctx)
		}}
	})
	return nil
}

func (cfg Config) validate() error {
	identifier := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	if !identifier.MatchString(cfg.NameFieldName) || !identifier.MatchString(cfg.ValidFromFieldName) ||
		strings.HasPrefix(cfg.ValidFromFieldName, cfg.NameFieldName) ||
		strings.HasPrefix(cfg.NameFieldName, cfg.ValidFromFieldName) {
		return fmt.Errorf("honeypot: field names must be distinct, non-overlapping ASCII identifiers of 1 to 64 bytes")
	}
	if cfg.MinimumAge < 0 {
		return fmt.Errorf("honeypot: minimum age must not be negative")
	}
	if cfg.Scope == "" || len(cfg.Scope) > 128 {
		return fmt.Errorf("honeypot: scope must contain 1 to 128 bytes")
	}
	return nil
}

// From returns the service installed in ctx's application.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// Fields is serializable data for custom templates and Inertia forms.
type Fields struct {
	Enabled                   bool   `json:"enabled"`
	NameFieldName             string `json:"nameFieldName"`
	UnrandomizedNameFieldName string `json:"unrandomizedNameFieldName"`
	ValidFromFieldName        string `json:"validFromFieldName"`
	EncryptedValidFrom        string `json:"encryptedValidFrom"`
}

// Render generates fields through the overridable honeypot::honeypotFormFields view.
func (s *Service) Render(ctx context.Context) (template.HTML, error) {
	fields, err := s.Fields(ctx)
	if err != nil {
		return "", err
	}
	html, err := view.Render(ctx, "honeypot::honeypotFormFields", fields)
	return template.HTML(html), err
}

var _ laravel.Package = (*Package)(nil)
var _ Checker = (*Service)(nil)
