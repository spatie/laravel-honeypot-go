package honeypot_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	honeypot "github.com/spatie/laravel-honeypot-go"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/eventtest"
	"go.laravel.com/inertia"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"
)

func app(t testing.TB, pkg *honeypot.Package, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{pkg},
		Views:    fstest.MapFS{"form.html": {Data: []byte(`<form method="POST">{{honeypot}}<input name="email"></form>`)}},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Get("/form", func(*web.Request) *web.Response { return web.View("form", nil) })
			route.Get("/inertia", func(r *web.Request) *web.Response {
				f, err := honeypot.From(r).Fields(r)
				if err != nil {
					return web.Fail(err)
				}
				return inertia.Render("Contact", inertia.Props{"honeypot": f})
			}).Middleware(inertia.Middleware{})
			route.Any("/submit", func(r *web.Request) *web.Response {
				return web.Text("accepted")
			}).Middleware(honeypot.ProtectAgainstSpam{})
			route.Post("/echo", func(r *web.Request) *web.Response {
				data, err := r.Bind[map[string]any]()
				if err != nil {
					return web.Fail(err)
				}
				return web.JSON(data)
			}).Middleware(honeypot.ProtectAgainstSpam{})
		}},
	}, with...)
}

func fields(t testing.TB, client *laraveltest.Client) honeypot.Fields {
	t.Helper()
	f, err := honeypot.From(client.Context()).Fields(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func form(f honeypot.Fields) url.Values {
	return url.Values{f.NameFieldName: {""}, f.ValidFromFieldName: {f.EncryptedValidFrom}, "email": {"person@example.com"}}
}

func blank(t testing.TB, response *webtest.Response) {
	t.Helper()
	response.AssertOK()
	if response.Body != "" {
		t.Fatalf("expected a blank spam response, got %q", response.Body)
	}
}

func TestTimingAndSpamFields(t *testing.T) {
	client := app(t, honeypot.New()).Freeze()
	events := eventtest.New(client)
	f := fields(t, client)
	if !f.Enabled || !strings.HasPrefix(f.NameFieldName, "my_name_") || f.NameFieldName == fields(t, client).NameFieldName {
		t.Fatalf("expected fresh randomized fields: %+v", f)
	}
	client.Post("/submit", nil).AssertOK().AssertSee("accepted")
	blank(t, client.Post("/submit", form(f)))
	client.Travel(time.Second - time.Nanosecond)
	blank(t, client.Post("/submit", form(f)))
	client.Travel(time.Nanosecond)
	client.Post("/submit", form(f)).AssertOK().AssertSee("accepted")
	client.Post("/echo", form(f)).AssertOK().AssertJSON(map[string]any{"email": "person@example.com"})
	events.AssertDispatchedTimes[honeypot.SpamDetectedEvent](2)
	for _, value := range []any{"0", " ", "bot", 0, false, []string{}, map[string]any{}} {
		t.Run(fmt.Sprintf("filled-%T-%v", value, value), func(t *testing.T) {
			blank(t, client.PostJSON("/submit", map[string]any{f.NameFieldName: value, f.ValidFromFieldName: f.EncryptedValidFrom}))
		})
	}
	client.PostJSON("/submit", map[string]any{f.NameFieldName: nil, f.ValidFromFieldName: f.EncryptedValidFrom}).AssertOK().AssertSee("accepted")
	for _, test := range []url.Values{
		{f.NameFieldName: {""}},
		{f.ValidFromFieldName: {f.EncryptedValidFrom}},
		{f.NameFieldName: {""}, f.ValidFromFieldName: {"tampered"}},
		{f.NameFieldName: {"", "bot"}, f.ValidFromFieldName: {f.EncryptedValidFrom}},
		{f.NameFieldName: {""}, "my_name_other": {""}, f.ValidFromFieldName: {f.EncryptedValidFrom}},
		{"my_name_other": {""}, f.ValidFromFieldName: {f.EncryptedValidFrom}},
		{"my_name[]": {""}},
		{"valid_from[]": {""}},
	} {
		blank(t, client.Post("/submit", test))
	}
	client.Post("/submit?"+form(f).Encode(), nil).AssertOK().AssertSee("accepted")
	for _, method := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		request, err := http.NewRequest(method, "/submit", strings.NewReader("my_name=bot"))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		client.Do(request).AssertOK().AssertSee("accepted")
	}
}

func TestConfigurationAndIsolatedRegistration(t *testing.T) {
	pkg := honeypot.New(func(c *honeypot.Config) { c.ValidFromTimestamp = false })
	first := app(t, pkg, laraveltest.Env(map[string]string{"HONEYPOT_NAME": "first", "HONEYPOT_RANDOMIZE": "false", "HONEYPOT_FIELDS_REQUIRED": "true"}))
	second := app(t, pkg, laraveltest.Env(map[string]string{"HONEYPOT_NAME": "second", "HONEYPOT_RANDOMIZE": "false"}))
	if fields(t, first).NameFieldName != "first" || fields(t, second).NameFieldName != "second" {
		t.Fatal("registration leaked configuration between applications")
	}
	blank(t, first.Post("/submit", nil))
	blank(t, first.Post("/submit?first=&valid_from=ignored", nil))
	first.Post("/submit", url.Values{"first": {""}}).AssertOK().AssertSee("accepted")
	blank(t, first.PostJSON("/submit", map[string]any{"": ""}))
	second.Post("/submit", nil).AssertOK().AssertSee("accepted")
	second.Post("/submit", url.Values{"second": {""}, "valid_from": {"bad"}}).AssertOK().AssertSee("accepted")
	override := app(t, honeypot.New(func(c *honeypot.Config) { c.Enabled = false }), laraveltest.Env(map[string]string{"HONEYPOT_ENABLED": "true"}))
	override.Post("/submit", url.Values{"my_name": {"bot"}}).AssertOK().AssertSee("accepted")
	if fields(t, override).Enabled || fields(t, override).EncryptedValidFrom != "" {
		t.Fatal("disabled generation should not create a token")
	}

	custom := app(t, honeypot.New(func(c *honeypot.Config) { c.MinimumAge = 2500 * time.Millisecond }), laraveltest.Env(map[string]string{"HONEYPOT_SECONDS": "7"})).Freeze()
	f := fields(t, custom)
	custom.Travel(2500 * time.Millisecond)
	custom.Post("/submit", form(f)).AssertOK().AssertSee("accepted")
}

type checker struct{ err error }

func (c checker) Check(ctx context.Context, input map[string]any) error {
	if input["email"] == "friend@example.com" {
		return nil
	}
	return c.err
}

func TestCustomCheckerResponderAndEvents(t *testing.T) {
	var detected bool
	client := app(t, honeypot.New(func(c *honeypot.Config) {
		c.Checker = checker{fmt.Errorf("custom policy: %w", honeypot.ErrSpam)}
		c.Responder = func(r *web.Request, next web.Next) *web.Response {
			if !detected {
				t.Error("responder ran before the event listener")
			}
			return next(r)
		}
	}), laraveltest.OptionFunc(func(t testing.TB, o *laravel.Options) {
		o.Listeners = []laravel.Listener{laravel.Listen(func(ctx context.Context, e honeypot.SpamDetectedEvent) error {
			detected = e.Request.URL.Path == "/submit" && errors.Is(e.Reason, honeypot.ErrSpam)
			return nil
		})}
	}))
	client.Post("/submit", url.Values{"email": {"friend@example.com"}}).AssertOK().AssertSee("accepted")
	if detected {
		t.Fatal("custom checker was not used")
	}
	client.Post("/submit", nil).AssertOK().AssertSee("accepted")
	if !detected {
		t.Fatal("spam event was not dispatched")
	}
	failed := app(t, honeypot.New(func(c *honeypot.Config) { c.Checker = checker{errors.New("operational failure")} }))
	failed.Post("/submit", nil).AssertStatus(500)
	brokenListener := app(t, honeypot.New(func(c *honeypot.Config) { c.FieldsRequired = true }), laraveltest.OptionFunc(func(t testing.TB, o *laravel.Options) {
		o.Listeners = []laravel.Listener{laravel.Listen(func(context.Context, honeypot.SpamDetectedEvent) error { return errors.New("listener failed") })}
	}))
	brokenListener.Post("/submit", nil).AssertStatus(500)
}

func TestSpamListenerRunsBeforeResponderInsideTransaction(t *testing.T) {
	detected := false
	client := app(t, honeypot.New(func(c *honeypot.Config) {
		c.FieldsRequired = true
		c.Responder = func(r *web.Request, next web.Next) *web.Response {
			if !detected {
				t.Error("spam listener did not run before responder")
			}
			return web.Text("rejected")
		}
	}), laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite://" + filepath.ToSlash(filepath.Join(t.TempDir(), "test.sqlite"))}),
		laraveltest.OptionFunc(func(t testing.TB, o *laravel.Options) {
			o.Drivers = []db.Driver{sqlite.Driver}
			o.Listeners = []laravel.Listener{laravel.Listen(func(context.Context, honeypot.SpamDetectedEvent) error {
				detected = true
				return nil
			})}
			o.Middleware = func(m *laravel.Middleware, _ *config.Config) {
				m.Global.Append(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
					var response *web.Response
					if err := db.Transaction(r, func(ctx context.Context) error {
						response = next(r.WithContext(ctx))
						return nil
					}); err != nil {
						return web.Fail(err)
					}
					return response
				}))
			}
		}))
	client.Post("/submit", nil).AssertOK().AssertSee("rejected")
}

func TestMultipartAndBodyFailures(t *testing.T) {
	client := app(t, honeypot.New(func(c *honeypot.Config) { c.FieldsRequired = true })).Freeze()
	f := fields(t, client)
	client.Travel(time.Second)
	for _, fileTrap := range []bool{false, true} {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if fileTrap {
			file, err := writer.CreateFormFile(f.NameFieldName, "bot.txt")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(file, "bot"); err != nil {
				t.Fatal(err)
			}
		} else if err := writer.WriteField(f.NameFieldName, ""); err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteField(f.ValidFromFieldName, f.EncryptedValidFrom); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		response := client.PostBody("/submit", writer.FormDataContentType(), body.Bytes()).AssertOK()
		if fileTrap {
			blank(t, response)
		} else {
			response.AssertSee("accepted")
		}
	}
	client.PostBody("/submit", "application/json", []byte(`{"my_name":"bot","my_name":""}`)).AssertStatus(400)
	client.PostBody("/submit", "application/json", []byte(`[]`)).AssertStatus(400)
	client.PostBody("/submit", "application/json", []byte(`{"broken"`)).AssertStatus(400)
	client.PostBody("/submit", "text/plain", []byte("bot")).AssertStatus(415)
	client.PostBody("/submit", "application/x-www-form-urlencoded", []byte("a=%zz")).AssertStatus(400)
	limited := app(t, honeypot.New(), laraveltest.OptionFunc(func(t testing.TB, o *laravel.Options) {
		o.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			m.Global.Append(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
				limits := r.Limits()
				limits.Body = 16
				r.SetLimits(limits)
				return next(r)
			}))
		}
	}))
	limited.PostBody("/submit", "application/x-www-form-urlencoded", []byte(strings.Repeat("a", 17))).AssertStatus(413)
}

func TestTokensAreBoundToApplicationAndScope(t *testing.T) {
	key := crypt.GenerateKey(crypt.AES256CBC)
	first := app(t, honeypot.New(), laraveltest.Env(map[string]string{"APP_KEY": key})).Freeze()
	f := fields(t, first)
	first.Travel(time.Second)
	first.Post("/submit", form(f)).AssertOK().AssertSee("accepted")
	rotated := app(t, honeypot.New(), laraveltest.Env(map[string]string{"APP_PREVIOUS_KEYS": key})).Travel(time.Second)
	rotated.Post("/submit", form(f)).AssertOK().AssertSee("accepted")
	other := app(t, honeypot.New()).Travel(time.Second)
	blank(t, other.Post("/submit", form(f)))
	scoped := app(t, honeypot.New(func(c *honeypot.Config) { c.Scope = "login" }), laraveltest.Env(map[string]string{"APP_KEY": key})).Travel(time.Second)
	blank(t, scoped.Post("/submit", form(f)))
	ctx, cancel := context.WithCancel(first.Context())
	cancel()
	if err := honeypot.From(first.Context()).Check(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestTemplateAndViewOverride(t *testing.T) {
	client := app(t, honeypot.New())
	client.Get("/form").AssertOK().AssertSee("aria-hidden=\"true\"").AssertSee("tabindex=\"-1\"").AssertDontSee("style=")
	custom := app(t, honeypot.New(), laraveltest.OptionFunc(func(t testing.TB, o *laravel.Options) {
		o.Views = fstest.MapFS{
			"form.html": {Data: []byte(`{{honeypot}}`)},
			"vendor/honeypot/honeypotFormFields.html": {Data: []byte(`<div hidden data-custom="yes"><input name="{{.NameFieldName}}"></div>`)},
		}
	}))
	custom.Get("/form").AssertOK().AssertSee(`data-custom="yes"`)
	disabled := app(t, honeypot.New(func(c *honeypot.Config) { c.Enabled = false }))
	disabled.Get("/form").AssertOK().AssertDontSee("my_name").AssertDontSee("valid_from")
}

func TestInertiaFieldsRoundTrip(t *testing.T) {
	client := app(t, honeypot.New(func(c *honeypot.Config) {
		c.RandomizeNameFieldName = false
		c.NameFieldName = "trap"
		c.ValidFromFieldName = "earliest"
		c.FieldsRequired = true
	})).Freeze()
	response := client.WithHeader("X-Inertia", "true").Get("/inertia").AssertOK().
		AssertInertia("Contact").AssertProp("honeypot.enabled", true).
		AssertProp("honeypot.nameFieldName", "trap").
		AssertProp("honeypot.unrandomizedNameFieldName", "trap").
		AssertProp("honeypot.validFromFieldName", "earliest")
	page := response.JSON[struct {
		Props struct {
			Honeypot honeypot.Fields `json:"honeypot"`
		} `json:"props"`
	}]()
	if page.Props.Honeypot.EncryptedValidFrom == "" {
		t.Fatal("Inertia did not serialize the token")
	}
	client.Travel(time.Second)
	client.Post("/submit", form(page.Props.Honeypot)).AssertOK().AssertSee("accepted")
}

func TestInvalidConfigurationStopsStartup(t *testing.T) {
	for _, env := range []map[string]string{
		{"HONEYPOT_ENABLED": "not-a-bool"}, {"HONEYPOT_SECONDS": "many"}, {"HONEYPOT_SECONDS": "-1"},
		{"HONEYPOT_NAME": "a\"b"}, {"HONEYPOT_NAME": "valid_from"}, {"HONEYPOT_NAME": "valid"},
	} {
		o := laravel.Options{Env: config.NewEnv(env), Packages: []laravel.Package{honeypot.New()}}
		a, err := laravel.New(o)
		if err == nil {
			a.Close()
			t.Fatalf("expected startup failure for %v", env)
		}
	}
}
