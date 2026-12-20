# Troubleshooting

Common operational failure modes for floria, with diagnostic commands
and a recovery path. Pair this with `docs/en/grafana-dashboard.json`
and the alert rules in `docs/en/prometheus-alerts.yml`.

## Notification storage unavailable

If the gateway cannot commit a receipt, check PostgreSQL connectivity, privileges and free space. Retry unknown results with the original idempotency key and body. Jobs in floria_notify_jobs with terminal='corrupt' are quarantined. Check the configured encryption key before investigating individual jobs. Redis is used only for optional nonce and rate limit backends.

## Retry queue backlog

**Symptom**: `floria_retry_queue_depth` keeps climbing; alert
`FloriaRetryQueueBackedUp` fires; dead-letter ring fills (visible
through the dead-letter snapshot route
`GET /_floria/admin/push/dead-letters?limit=N` — internal-auth bearer,
see `docs/en/internal-endpoints.md`).

**Triage**:

1. Identify the offending provider — check
   `floria_notify_retry_enqueued_total{pushkin}` and the
   `floria_notify_retry_queue_depth` gauge by provider.
2. Look at `floria_pushkin_dispatch_seconds{outcome="error"}` — slow
   provider responses are usually a provider-side outage or a stale
   credential.
3. Inspect dead-letter entries: each carries `last_error` so a
   misconfigured provider key surfaces quickly.

**Recovery**:

- If a single provider is at fault, you can drain the queue by
  tightening `notify_rate_limits.per_provider` so new traffic backs
  off, then let the retry worker catch up.
- If the queue is stuck behind a permanently-broken provider, use
  `GET /_floria/admin/push/dead-letters?limit=N` (internal-auth
  bearer) to extract envelopes for manual replay; the retry worker
  eventually dead-letters them after `max_attempt_count`.
- Increase `batch_item_count` on the retry worker (it polls every
  `poll_interval_ms`) if the backlog is caused by burstiness rather
  than provider failure.

## Circuit breaker open

**Symptom**: `floria_circuit_breaker_deferrals_total` increases for a provider while workers defer delivery on open routes.

**Triage**:

Each PostgreSQL gateway shares a budget per signed source, configured adapter, application, endpoint origin and routing scope. Two calls may run concurrently. A provider cooldown or five consecutive temporary failures defer new work. After five failures a single probe may proceed once the longer of 30 seconds and the provider delay has elapsed. A successful probe closes the circuit. Restarting a worker does not clear a cooldown.

Each dispatch consumes one durable attempt. The queue waits at least the provider Retry-After interval and its own jittered backoff. A deferred provider permit consumes no attempt. Crashed calls release their permits at lease expiry. Check the provider response class and rotate rejected credentials before probing again.
