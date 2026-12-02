package honeypot_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"

	honeypot "github.com/spatie/laravel-honeypot-go"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func Example() {
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{"APP_KEY": crypt.GenerateKey(crypt.AES256CBC)}),
		Packages: []laravel.Package{honeypot.New(func(cfg *honeypot.Config) {
			cfg.FieldsRequired = true
			cfg.MinimumAge = 0
		})},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Post("/contact", func(r *web.Request) *web.Response {
				return web.Text("accepted")
			}).Middleware(honeypot.ProtectAgainstSpam{})
		}},
	})
	if err != nil {
		panic(err)
	}
	defer app.Close()
	ctx := app.Context(context.Background())
	fields, err := honeypot.From(ctx).Fields(ctx)
	if err != nil {
		panic(err)
	}
	values := url.Values{fields.NameFieldName: {""}, fields.ValidFromFieldName: {fields.EncryptedValidFrom}}
	request := httptest.NewRequest("POST", "http://localhost/contact", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	app.ServeHTTP(response, request)
	fmt.Println(response.Code, response.Body.String())
	// Output: 200 accepted
}
