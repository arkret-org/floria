# floria Operational Runbook

This runbook covers the operational tasks specific to running a production
floria push gateway. Provider-credential rotation specifics live in
[`credential-rotation.md`](./credential-rotation.md); this file focuses on
the higher-level operational decisions that ops engineers face on-call.

## APNS provider cert rotation

The APNS surface supports two auth modes: JWT (`.p8`) and certificate
(`.p12`). The JWT mode is the recommended posture; the cert mode remains
available for deployments that require APNS certificate authentication.

### Pre-rotation checklist

1. Check certificate expiry in the deployment certificate monitor. Confirm the
   current cert is still inside its validity window. Rotation MUST land
   before expiry; rotation under expiry leaves a delivery gap.
2. Confirm a non-production stage exists for this APNS topic. Cert
   rotations have non-trivial blast radius — never rotate the production
   cert as your first move.
3. Capture APNs HTTP status counts from provider logs. Post-rotation
   you'll compare against this.

### Rotation steps

1. Mint the new cert in the Apple Developer Portal, exported as `.p12` or
   converted to PEM with `openssl pkcs12 -in newcert.p12 -out newcert.pem -nodes`.
2. Stage the new PEM bundle on disk; do **not** swap the active config
   yet. Old cert remains in `cert_file`; new cert lands under a staging
   path.
3. Roll one canary instance with the new cert. Observe
   APNs status counts for 5 minutes. Investigate any increase in 403s
   before proceeding. Check the topic, environment and team.
4. If canary is clean, roll the rest of the fleet.
5. Old cert remains valid in the Apple console until the next ceremony;
   leave it provisioned for at least 24h to allow rollback.
6. After 24h, revoke the old cert in the Apple console and remove the old
   PEM from disk.

### Rollback

If rotation produces a 403 spike on any instance:

1. Re-stage the old PEM; flip the canary back; re-roll.
2. The old cert is still valid until you've revoked it in the Apple
   console, so rollback is reversible inside that window.

## FCM service account rotation

FCM's HTTP v1 API uses Google service-account credentials (a JSON keyfile
with an OAuth 2.0 service account). Rotation is conceptually simpler than
APNS but has a few sharp edges.

### Pre-rotation checklist

1. Confirm the service account has `firebaseMessaging.messages.send` in
   IAM and **only** that. Rotation is a good moment to audit privilege
   creep.
2. Check `/metrics` for the configured FCM pushkin name. Record a five-minute
   baseline for delivery outcomes. Substitute that name for `my-fcm` in
   `sum by (outcome) (increase(floria_notify_delivery_outcome_by_provider_total{pushkin="my-fcm"}[5m]))`.
   Use provider logs to confirm the cause of any rejections.
3. Verify no client-side `Unregistered` token spike is in flight; rotating
   during a spike makes the post-rotation signal hard to read.

### Rotation steps

1. In the Google Cloud console, generate a new key on the service account.
   This adds a new active key — both old and new are valid until you
   delete the old.
2. Stage the new JSON keyfile on disk under a versioned path
   (`fcm/sa-key-YYYY-MM.json`).
3. Update floria config to point at the new keyfile. The gateway's in-memory
   OAuth access-token cache is invalidated on config reload (or restart);
   confirm via logs that the next `getAccessToken` call uses the new
   credentials.
4. Roll the deployment. Repeat the same query after five minutes. If
   rejections rise, check the provider response and IAM settings before
   retiring the old key.
5. After 24h, delete the old key from the Google Cloud console.

### Rollback

If the new key produces a rejected-outcome spike:

1. Re-point config at the old keyfile; restart.
2. The old key remains valid until explicitly deleted, so rollback is
   reversible inside the same console session.

## Dispatch telemetry and visible metadata

Read the series exposed by `/metrics` for the configured pushkin.
The gateway does not export a visible-versus-silent breakdown, a payload
overrun counter or a low-power fallback reason. Check the selected
provider's payload and device behavior in staging before drawing conclusions
about visibility.

Privacy boundary: visible notifications are provider- and OS-visible by
design. Only callers with `allow_plaintext_metadata=true` and a reviewed
eligible `service_kind` may supply displayable title/body metadata. Any
change to `is_plaintext_eligible_service_kind` or any newly accepted
visible plaintext field needs a fresh privacy review before rollout.

- `floria_pushkin_dispatch_seconds` measures dispatch time by `pushkin` and
  `outcome`. The histogram records attempts, including retries. It cannot
  measure time to display on the device.
- `floria_notify_retry_replayed_total` counts queue worker outcomes by
  `pushkin` and `outcome`. Repeated attempts for a single notification
  can contribute more than once. Keep this separate from delivery rates.
- Certificate expiry and provider HTTP status alerts require external
  instrumentation. Check local recording rules before relying on an alias.

## Media token issuer role in v1 (proxy posture)

floria's role in the `ak.self.call.media.exchange.issue_token.v1` strand is **not an
issuer** in v1. The current floria HTTP router and describe endpoints do
not expose a public `/rtc/token` minting surface. If a deployment adds a
separate proxy in front of coland, the canonical issuer is still coland
and floria must relay responses byte-for-byte without caching,
re-signing, or mutating tokens. See
[`docs/zh/media-token-issuer-cn.md`](../zh/media-token-issuer-cn.md) for
the Chinese summary of this decision and the rationale.

There is no local media-token signing module in floria. If you see floria
attempting to mint a token locally, or `/_arkret/describe` advertising an
RTC/media token self-issue feature, that is a bug.

## Delivery worker recovery

Check `floria_worker_slots` by role for a gap between configured and running
workers. Unexpected exits increment `floria_worker_exits_total`. The gateway
reports degraded readiness during restart backoff and drains the service on
five consecutive short-lived failures of one slot. A replacement waits for
the database lease before it can reclaim an unfinished attempt.

The authenticated dead-letter endpoint accepts `state=corrupt` and a limit
of 1–1000. It returns metadata only. Check `floria_quarantined_jobs`,
`floria_quarantined_payload_bytes` and `floria_quarantined_oldest_seconds`
for the configured gateway. Replicas report the same database totals.
Unreadable jobs are never dispatched and become eligible for cleanup after
24 hours in quarantine. Receipts are retained for at least 24 hours and
until all associated jobs are removed.

Use `floria_notify_requests_total` for incoming request volume and
`floria_notify_devices_selected_total` by pushkin for devices selected before
admission. Sum the latter across pushkins for the device total. Use
`floria_notify_delivery_outcome_by_provider_total` for worker results.
The gateway no longer emits per-device app IDs as labels.
