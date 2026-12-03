# Preventing spam submitted through forms in Laravel Go

[![Latest version](https://img.shields.io/github/v/release/spatie/laravel-honeypot-go?style=flat-square)](https://github.com/spatie/laravel-honeypot-go/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/spatie/laravel-honeypot-go/ci.yml?branch=main&style=flat-square)](https://github.com/spatie/laravel-honeypot-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/spatie/laravel-honeypot-go.svg)](https://pkg.go.dev/github.com/spatie/laravel-honeypot-go)

When adding a form to a public site, there's a risk that spam bots will try to submit it with fake values. Luckily, the majority of these bots are pretty dumb. You can thwart most of them by adding an invisible field to your form that should never contain a value when submitted. Such a field is called a honeypot. These spam bots will just fill all fields, including the honeypot.

When a submission comes in with a filled honeypot field, this package will discard that request. On top of that this package also checks how long it took to submit the form. This is done using an encrypted timestamp in another invisible field. If the form was submitted in a ridiculously short time, the anti spam will also be triggered.

This is the Go port of [spatie/laravel-honeypot](https://github.com/spatie/laravel-honeypot), built for Laravel Go. Add `{{honeypot}}` to your form and attach `honeypot.ProtectAgainstSpam{}` to its POST route.

```html
<form method="POST" action="/contact">
    {{csrfField}}
    {{honeypot}}
    <input name="email" type="email">
</form>
```

The package also supports manually passing the necessary values to your view layer, so you can easily add honeypot fields to your Inertia powered app.

## Support us

[<img src="https://spatie.be/github-ad-image/laravel-honeypot-go.jpg" alt="Support Spatie's open source work" width="419px" />](https://spatie.be/github-ad-click/laravel-honeypot-go)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Video tutorial

The [original PHP tutorial](https://vimeo.com/381197983) explains the honeypot technique. Its installation and Blade examples are for PHP, not Go.

## Installation

Requires Go 1.27 or newer and Laravel Go `go.laravel.com v0.1.0`.

```sh
go get github.com/spatie/laravel-honeypot-go@v0.1.1
```

Install the package explicitly in `bootstrap/app.go`:

```go
import (
    honeypot "github.com/spatie/laravel-honeypot-go"
    laravel "go.laravel.com"
)

func Options() laravel.Options {
    return laravel.Options{
        Packages: []laravel.Package{
            honeypot.New(func(cfg *honeypot.Config) {
                cfg.FieldsRequired = true
            }),
        },
    }
}
```

Keep your application's `APP_KEY` stable across servers. Previous keys in `APP_PREVIOUS_KEYS` continue to decrypt existing forms. No database or additional Spatie module is required.

## Usage

Add `{{honeypot}}` and `{{csrfField}}` to any form you wish to protect. Attach the middleware to the route that handles the submission:

```go
route.Post("/contact", func(r *web.Request) *web.Response {
    return web.Text("Thanks for your message!")
}).Middleware(honeypot.ProtectAgainstSpam{})
```

The helper adds an empty `my_name_<random>` field and an encrypted `valid_from` field. Both names and all PHP protection switches are configurable. The middleware only checks POST requests and returns an empty 200 response for spam by default.

Like PHP, the default permits forms with neither protection field. Set `FieldsRequired = true` for registration, login and other sensitive forms. A partially supplied pair fails. Keep CSRF and rate limiting enabled separately.

### Usage in Inertia

```go
fields, err := honeypot.From(r).Fields(r)
if err != nil {
    return web.Fail(err)
}
return inertia.Render("Contact", inertia.Props{"honeypot": fields})
```

Initialize the frontend form value named by `honeypot.nameFieldName` to `""` and the value named by `honeypot.validFromFieldName` to `honeypot.encryptedValidFrom`. Submit those values to the protected POST route. Use the same pair throughout the form's lifetime.

### Customizing the response and checker

Set `cfg.Responder` to a `web.MiddlewareFunc` to replace the blank response. It receives the request and `next`, so it may deliberately continue to the regular handler. Set `cfg.Checker` to an implementation of `Check(context.Context, map[string]any) error` to replace the entire checking policy. Return or wrap `honeypot.ErrSpam` to reject a submission. Other errors become application errors.

### Customizing the generated honeypot fields

Override `resources/views/vendor/honeypot/honeypotFormFields.html`, or pass `Fields` to your own template. The default view uses `hidden`, `aria-hidden="true"` and `tabindex="-1"`. It needs no inline style, CSP nonce or CSP package.

### Events fired

Whenever middleware detects spam, it dispatches `honeypot.SpamDetectedEvent` through Laravel's native event system before calling the responder, including inside database transactions. Listeners run immediately rather than waiting for commit. The event has `Request` and `Reason` fields. Direct `Check` calls do not dispatch it. Do not retain or serialize the live request.

### Disabling in testing

Set `HONEYPOT_ENABLED=false` or `cfg.Enabled = false` to disable generation and checking. You can also disable only timing with `cfg.ValidFromTimestamp = false`.

See the [documentation](https://spatie.be/docs/laravel-honeypot-go/v1/introduction) for all configuration options, customization examples, request parsing limits and differences from PHP and Rust.

## Testing

```sh
go test -race ./...
```

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Alternatives

If you need stronger spam protection, consider a CAPTCHA or a dedicated spam detection service. Honeypots are not a substitute for authentication, CSRF protection or throttling.

## Contributing

Please see [CONTRIBUTING](CONTRIBUTING.md) for details. Coding agents should read [AGENTS.md](AGENTS.md) and the relevant skills in `.agents/skills/`.

## Security

If you've found a bug regarding security please mail [security@spatie.be](mailto:security@spatie.be) instead of using the issue tracker.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [All Contributors](https://github.com/spatie/laravel-honeypot-go/graphs/contributors)

This package was inspired by [the Honeypot package](https://github.com/msurguy/Honeypot) by [Maksim Surguy](https://github.com/msurguy).

## License

The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
