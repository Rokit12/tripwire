# Account takeover (ATO) playbook

## Kill chain
Account takeover usually runs in steps: probing with failed logins, a foothold from a new device, hijacking recovery (support request to change the phone number, reset 2FA, or a password reset), adding a new payee, then moving money out. Each step alone often looks harmless; the pattern only shows across channels.

## Responses
- allow: no meaningful risk.
- step-up: require an out-of-band verification (call-back to the phone on file before the change, in-app approval on an existing device, or a selfie check). Use when signals from two or more channels line up, or a single strong signal appears.
- block: stop the action and lock money movement. Use when the event matches a confirmed attacker pattern (shared network, mule payee, phone range or support script), or when risk is overwhelming at a payee or transfer step.

## Guardrails
- A new phone or travel alone is common and legitimate: prefer step-up, never block on it alone.
- Never treat the victim's own account details as attacker indicators.
- Every decision must list the signals and patterns it used.
