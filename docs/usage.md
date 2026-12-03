---
title: Usage
weight: 3
---

First, add the `honeypot` template function to any form you wish to protect:

```html
<form method="POST" action="/contact">
    {{csrfField}}
    {{honeypot}}
    <input name="email" type="email">
</form>
```

This adds two fields, `my_name_<random>` and `valid_from`. You can change the names in the package configuration. Keep the normal session and CSRF middleware on browser routes.

Next, use the `ProtectAgainstSpam` middleware on the route that handles the form submission:

```go
route.Post("/contact", func(r *web.Request) *web.Response {
    return web.Text("Thanks for your message!")
}).Middleware(honeypot.ProtectAgainstSpam{})
```

The middleware discards requests with a nonempty honeypot value or a form submitted before the encrypted timestamp. Only POST requests are checked.

By default, forms with neither field are allowed through. Set `cfg.FieldsRequired = true` when every submission must carry honeypot fields, such as on login and registration routes. If either field is present, the complete pair must be valid.

To cover a route group, use `route.Middleware(honeypot.ProtectAgainstSpam{})`. To cover every web route, append it to the web stack:

```go
Middleware: func(m *laravel.Middleware, cfg *config.Config) {
    m.Web.Append(honeypot.ProtectAgainstSpam{})
},
```

## Usage in Inertia

When using Inertia, manually pass the values used in the honeypot fields:

```go
fields, err := honeypot.From(r).Fields(r)
if err != nil {
    return web.Fail(err)
}
return inertia.Render("Contact", inertia.Props{"honeypot": fields})
```

Your frontend gets an object with `enabled`, `nameFieldName`, `unrandomizedNameFieldName`, `validFromFieldName` and `encryptedValidFrom` keys. Initialize the form with an empty string under `nameFieldName` and `encryptedValidFrom` under `validFromFieldName`. Keep those values together until submission.

Here's how these values could be rendered using Vue:

```html
<div v-if="honeypot.enabled" hidden aria-hidden="true">
    <input :name="honeypot.nameFieldName" v-model="form[honeypot.nameFieldName]" type="text" autocomplete="off" tabindex="-1">
    <input :name="honeypot.validFromFieldName" v-model="form[honeypot.validFromFieldName]" type="text" autocomplete="off" tabindex="-1">
</div>
```

```javascript
const form = useForm({
    email: '',
    [props.honeypot.nameFieldName]: '',
    [props.honeypot.validFromFieldName]: props.honeypot.encryptedValidFrom,
})
```

The backend accepts JSON, URL-encoded forms and multipart forms. The blank default response may not give an Inertia client useful feedback. Configure a responder returning a status or redirect appropriate to your frontend.

### Usage with a Content Security Policy

The fields are hidden with the HTML `hidden` attribute rather than an inline style. You don't need a nonce or CSP package. Keep your stylesheets from overriding `[hidden]`.

## Disabling in testing

By default, a protected form submitted in less than one second is marked as spam. To disable generation and checking, set `HONEYPOT_ENABLED=false` or configure:

```go
honeypot.New(func(cfg *honeypot.Config) {
    cfg.Enabled = false
})
```

To disable timing only, set `cfg.ValidFromTimestamp = false`. To test the real timing behavior, use Laravel's `client.Freeze()` and `client.Travel(time.Second)` rather than sleeping.

## Customizing the response

When a spammy submission is detected, the package shows a blank page by default. Supply your own responder to change that behavior:

```go
honeypot.New(func(cfg *honeypot.Config) {
    cfg.Responder = func(r *web.Request, next web.Next) *web.Response {
        return web.Text("Please reload this form.").WithStatus(422)
    }
})
```

A responder may inspect the request to determine the source of spam. If the package wrongly determined that the request is spammy, call `next(r)` to generate the regular response, like you would in middleware.

## Customizing the spam protection

To replace the protection rules, implement the `Checker` interface:

```go
type Checker interface {
    Check(context.Context, map[string]any) error
}
```

Set `cfg.Checker` to your implementation. Return nil to accept, or return or wrap `honeypot.ErrSpam` to reject. Other errors become application failures and do not trigger the spam responder.

## Customizing the generated honeypot fields

Publish the embedded view with Laravel's native command:

```sh
laravel vendor:publish honeypot honeypotFormFields
```

Edit `resources/views/vendor/honeypot/honeypotFormFields.html`. This is the default content:

```html
{{if .Enabled}}<div id="{{.NameFieldName}}_wrap" hidden aria-hidden="true">
    <input id="{{.NameFieldName}}" name="{{.NameFieldName}}" type="text" value="" autocomplete="off" tabindex="-1">
    <input name="{{.ValidFromFieldName}}" type="text" value="{{.EncryptedValidFrom}}" autocomplete="off" tabindex="-1">
</div>{{end}}
```

The `honeypot` helper and `honeypot.From(r).Render(r)` both use this overridable view. You can also call `Fields(r)` and use your own template. Keep normal attribute escaping in place. Only trusted application views should return safe HTML.

## Events fired

Whenever middleware detects spam, it dispatches `honeypot.SpamDetectedEvent`. It has the live `Request` and the checking error as `Reason`. Register listeners through Laravel's native events:

```go
Listeners: []laravel.Listener{
    laravel.Listen(func(ctx context.Context, e honeypot.SpamDetectedEvent) error {
        // Record safe metadata such as e.Request.URL.Path, not the request body.
        return nil
    }),
},
```

Listeners run before the responder. Do not retain the live request after it finishes. Direct `Check` calls do not dispatch the event.
