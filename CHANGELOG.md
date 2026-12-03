# Changelog

All notable changes will be documented here.

## v0.1.1

- Run spam listeners before the responder inside database transactions, using Laravel's native `AtDispatch` event contract.
- Add a transaction regression test and document listener timing.

## v0.1.0

- Initial Laravel Go port of Spatie's Honeypot package.
- Randomized trap fields, authenticated encrypted timing tokens and POST middleware.
- Replaceable checking policy, responder and embedded view, with native spam events.
- Inertia field data and CSP-compatible markup without inline styles.
- PHP-compatible optional-field defaults with an explicit required-field setting.
