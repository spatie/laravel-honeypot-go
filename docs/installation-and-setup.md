---
title: Installation and setup
weight: 2
---

## Upgrading to v0.1.4

Upgrade Laravel Go to v0.7.0 with this package. Apply the [v0.6 and v0.7 migration steps](https://github.com/laravel/go-framework/blob/v0.7.0/docs/upgrade.md) in order. Check inferred table and resource parameter names, custom commands and jobs, and decimal comparisons before deploying.

You can install the package with Go modules:

```sh
go get github.com/spatie/laravel-honeypot-go@v0.1.4
```

Requires Go 1.27 or newer and Laravel Go `go.laravel.com v0.7.0`. Add the package to `bootstrap/app.go`. Installing the module alone does not activate it.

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

Keep `APP_KEY` stable across all application servers. Laravel's native encryption supports `APP_PREVIOUS_KEYS` during key rotation. Missing or invalid keys are application errors, not successful spam checks. Registration does not generate tokens or protect any routes until you attach the middleware.

## Configuration

Configure the package in the callbacks passed to `New`. These run after the environment settings:

| Config field | Environment variable | Default |
| --- | --- | --- |
| `Enabled` | `HONEYPOT_ENABLED` | `true` |
| `NameFieldName` | `HONEYPOT_NAME` | `my_name` |
| `RandomizeNameFieldName` | `HONEYPOT_RANDOMIZE` | `true` |
| `ValidFromTimestamp` | `HONEYPOT_VALID_FROM_TIMESTAMP` | `true` |
| `ValidFromFieldName` | `HONEYPOT_VALID_FROM` | `valid_from` |
| `MinimumAge` | `HONEYPOT_SECONDS` | `time.Second` |
| `FieldsRequired` | `HONEYPOT_FIELDS_REQUIRED` | `false` |
| `Scope` | `HONEYPOT_SCOPE` | `honeypot` |
| `Checker` | Code only | Built-in checker |
| `Responder` | Code only | Empty 200 response |

`MinimumAge` is a `time.Duration`. The environment value is a number of seconds. Use distinct field names that don't collide with fields your form actually uses.

Set `FieldsRequired = true` when every submission to the protected route must carry honeypot fields. The default is `false`, which allows forms with neither field. When using global middleware with required fields, be sure to add honeypot fields to each form.

Use a different `Scope` for forms that should not accept each other's tokens. Do not use a shared response cache for pages containing generated fields. Honeypot protection does not replace CSRF protection or rate limiting.
