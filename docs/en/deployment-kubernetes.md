# Kubernetes Deployment

Replicas share PostgreSQL for durable registration handoff, admission receipts,
encrypted retry jobs, leases and dead letters. Provision the database before
starting the Deployment. All replicas serving one gateway use the same gateway
identity and encryption keys. Use a shared Redis service for signature nonce
replay protection and distributed rate limits. Configure the signing key of
each approved caller and ensure the ingress preserves the signed request URI.

## Redis

The example below illustrates a standalone instance. In production, configure
a highly available primary endpoint and a no-eviction policy to retain live
replay keys.

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: floria-redis
spec:
  serviceName: floria-redis
  replicas: 2
  selector:
    matchLabels: { app: floria-redis }
  template:
    metadata:
      labels: { app: floria-redis }
    spec:
      containers:
        - name: redis
          image: redis:7.4-alpine
          args: ["--maxmemory", "512mb", "--maxmemory-policy", "noeviction"]
          ports: [{ containerPort: 6379 }]
          volumeMounts:
            - { name: data, mountPath: /data }
  volumeClaimTemplates:
    - metadata: { name: data }
      spec:
        accessModes: [ReadWriteOnce]
        resources: { requests: { storage: 1Gi } }
```

## floria Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: floria
spec:
  replicas: 3
  selector:
    matchLabels: { app: floria }
  template:
    metadata:
      labels: { app: floria }
    spec:
      serviceAccountName: floria
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        readOnlyRootFilesystem: true
      containers:
        - name: floria
          image: floria:local        # build locally; do NOT push
          env:
            - { name: FLORIA_CONF, value: /etc/floria/floria.kdl }
            - { name: RUST_LOG, value: info }
          ports:
            - { name: http,    containerPort: 5000 }
            - { name: metrics, containerPort: 8000 }
          # The default Dockerfile HEALTHCHECK is a TCP probe. The
          # Kubernetes probes below add the HTTP /readyz and /health
          # endpoints that floria publishes — keep both layers so a
          # half-broken process is taken out of rotation.
          readinessProbe:
            httpGet: { path: /readyz,  port: http }
            initialDelaySeconds: 5
            periodSeconds: 5
            failureThreshold: 3
          livenessProbe:
            httpGet: { path: /health, port: http }
            initialDelaySeconds: 15
            periodSeconds: 15
            failureThreshold: 5
          startupProbe:
            tcpSocket: { port: http }
            failureThreshold: 30
            periodSeconds: 2
          volumeMounts:
            - { name: config, mountPath: /etc/floria, readOnly: true }
      volumes:
        - name: config
          secret:
            secretName: floria-config
            defaultMode: 0400
```

## Probe semantics

| Probe        | Endpoint  | Purpose |
|--------------|-----------|---------|
| `startupProbe`   | TCP `:5000`        | Wait until the listener is bound |
| `readinessProbe` | HTTP `/readyz`      | Checks configured PostgreSQL, nonce and rate-limit dependencies |
| `livenessProbe`  | HTTP `/health`    | Returns 200 while the tokio runtime is responsive |

Use the readiness probe — NOT the liveness probe — to gate rollouts.
A dependency outage should remove pods from rotation while preserving running workers and durable leases.

## Rolling restart

On SIGTERM or Ctrl-C, Floria stops accepting HTTP and metrics connections
and asks the retry worker to finish its current delivery. These tasks share
the configured http.notify_retry_queue.grace_period_secs deadline (30 seconds
by default). Set terminationGracePeriodSeconds above that deadline, including
time for any preStop hook. If the deadline expires, unfinished deliveries
remain subject to lease expiry and retry.

[Published images, tag selection and digest pinning](../container-images.md)
