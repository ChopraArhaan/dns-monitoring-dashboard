# Deployment Hardening, TLS, mTLS & Migration Guide

## 1. Fresh Install Bootstrap
1. Set `AUTH_JWT_SECRET` (32+ random bytes), `AUTH_BOOTSTRAP_TOKEN` (one-time random token), `NOTIFICATION_ENCRYPTION_KEY`, and `PSEUDONYMIZE_SECRET`.
2. Start the stack and call `POST /api/v1/auth/bootstrap` once to create the initial `admin` user. The endpoint permanently disables itself afterward.
3. Enable TOTP 2FA on admin accounts and create `analyst` / `viewer` accounts via `/api/v1/auth/users`.

## 2. Migrating Off Legacy `ADMIN_TOKEN`
`ADMIN_TOKEN` remains supported for **one release** as a deprecation shim returning `X-Auth-Deprecation`. Create local/OIDC admin accounts, update automation to use JWT/session tokens, then unset `ADMIN_TOKEN`.

## 3. Reverse Proxy & TLS (Caddy Example)
```caddyfile
dns.example.org {
    reverse_proxy api:8000 {
        header_up X-Forwarded-Proto https
    }
}
```
Set `AUTH_COOKIE_SECURE=true` behind HTTPS.

## 4. Multi-Sensor Enrollment & Optional mTLS
1. Set `SENSOR_ENROLLMENT_TOKEN` on the API.
2. Enroll each remote sensor via `POST /api/v1/sensors/enroll`; store the returned one-time `api_key` in the sensor's environment (`X-Sensor-Key`).
3. For mTLS, terminate client certificates at Caddy/nginx (`client_auth require_and_verify`) using your private CA and set `SENSOR_MTLS_ENABLED=true`.

## 5. Key Custody & Rotation
Rotate envelope encryption keys without downtime via `POST /api/v1/privacy/keys/rotate` with `old_key` and `new_key`, then update `NOTIFICATION_ENCRYPTION_KEY`.
