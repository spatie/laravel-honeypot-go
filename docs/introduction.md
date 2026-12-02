---
title: Introduction
weight: 1
---

When adding a form to a public site, there's a risk that spam bots will try to submit it with fake values. Luckily, the majority of these bots are pretty dumb. You can thwart most of them by adding an invisible field to your form that should never contain a value when submitted. Such a field is called a honeypot. These spam bots will just fill all fields, including the honeypot.

When a submission comes in with a filled honeypot field, this package will discard that request. On top of that this package also checks how long it took to submit the form. This is done using an encrypted timestamp in another invisible field. If the form was submitted in a ridiculously short time, the anti spam will also be triggered.

This is the Go port of Spatie's Laravel Honeypot package. After installing it, add `{{honeypot}}` to your Go template and attach `honeypot.ProtectAgainstSpam{}` to the submission route. The package also supports manually passing the necessary values to your view layer, so you can easily add honeypot fields to your Inertia powered app.

Start with [installation and setup](installation-and-setup.md), then read [usage](usage.md).
