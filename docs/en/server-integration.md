# Server Integration Guide

This guide covers coland or another trusted server calling floria's push
gateway APIs. Mobile clients do not call floria directly.

## Discovery

Use the standard discovery endpoint during rollout. Local diagnostics require a bearer token configured in `http.internal_auth`.

| Endpoint | Purpose |
|----------|---------|
| `GET /_floria/integration/describe` | Lists supported integration surfaces and readiness checks (internal) |
| `GET /_floria/admin/hardening` | Reports process checks and external verification warnings (internal) |
| `GET /_floria/admin/push/dead-letters?state=corrupt` | Lists quarantined job IDs, payload sizes and quarantine timestamps (internal) |
| `GET /_arkret/describe` | Gateway profile and operational feature snapshot at the root meta position |
| `GET /ready` | Lightweight process readiness |
| `GET /readyz` | Strict readiness, including provider registry and reachable Redis-backed dependencies |

The [Floria OpenAPI document](./openapi.json) references the Arkret v1
contract for each mounted standard route and describes local integration discovery.

## Authentication

Production deployments should enable `http.notify_auth.production_mode` and use
HTTP Message Signatures or mTLS-bound service principals. Bearer tokens are
supported for local deployments, but production mode rejects gateway-wide
bearer tokens and per-principal plaintext bearer tokens.

The caller should set:

| Header | Required | Notes |
|--------|----------|-------|
| `Content-Type: application/json` | Yes | Request body must be JSON |
| `Idempotency-Key` | Recommended | Stable key for retry-safe `/notify` calls |
| `Authorization: Bearer ...` | Conditional | Only when bearer fallback is configured |
| HTTP Message Signature headers | Conditional | Required when the caller principal requires signatures |
| `Source-Service-ID` | Required whenever notify auth is enabled | Stable caller service core ID; must match the authenticated principal and is covered by HTTP Message Signatures |
| `Destination-Service-ID` | Required when `gateway_service_did` is configured | Must match the core projection of the gateway DID and is covered by HTTP Message Signatures |

## Notify Request

`POST /_arkret/edge/push/notify` accepts the body for
`ak.edge.push.command.notify.v1`. The operation and transport identity are selected
by the URL and headers, not repeated in the body:

```json
{
  "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
  "wakeup_kind": "message",
  "devices": [
    {
      "registration_id": "registration_Y8k4DVQpRX5LyQPTWzjZ1g"
    }
  ]
}
```

`push_hint` is only a body-free wakeup hint. Do not put message text, encrypted
payload bytes, SDP, ICE, TURN credentials, device names, actor DIDs, or stable
correlation identifiers into provider payload fields.

## Retry And Idempotency

Use a stable idempotency key for every logical notification. On success, floria
commits the receipt and device jobs together and retains the receipt for at least 24 hours.
Retries with the same body return the cached response. Reusing the same key with
a different body returns `duplicate_conflict`.

`accepted` and `duplicate` both mean the gateway owns the route and the caller
must not resend it. A `rejected` route remains caller-owned; the caller may retry
only when that device outcome carries `retry_after_ms`. Provider retry and
terminal delivery state remain gateway-private and never change the original
gateway outcome.

## Response Shape

Successful responses conserve the requested device set and contain no provider
or token metadata:

```json
{
  "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
  "outcomes": [
    {
      "registration_id": "registration_Y8k4DVQpRX5LyQPTWzjZ1g",
      "gateway_status": "accepted"
    }
  ]
}
```

Every requested `registration_id` appears exactly once. A target-level failure is
expanded into one same-reason rejected outcome for every requested device.
Raw tokens, token hashes, app ids, provider ids, provider retries, delivery
receipts, and private provider errors never appear in this response. HTTP
errors use the Arkret Problem response described in the [OpenAPI document](./openapi.json).

## Account deactivation

Stations revoke each formal registration through the signed
`POST /_arkret/edge/push/registrations/apply` operation with `state: revoked`.
The closed SDK request identifies the installed route by opaque registration id
and pairwise push target. It excludes Device id, AccountId and principal DID. The Gateway
terminalizes the provider route and returns the durable signed installation
receipt; the Station verifies that receipt before completing its deactivation
leg. Exact retries preserve the original request and receipt.

The former `/_floria/internal/account_deactivate_fanout` route is absent,
including for callers holding an operator bearer token.
