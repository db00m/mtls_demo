# mTLS Demo

Small local app for testing browser client-certificate enrollment and mTLS-bound sessions on `localhost`.

## Features

- Plain operational UI focused on mTLS state
- Built-in users for password login
- Automatic sign-in when a presented client certificate matches a known user
- Automatic enrollment hinting through the `Client-Cert-Enrollment` response header
- CSR completion endpoint at `/mtls/enroll/complete`
- Session cookie binding to the presented client certificate
- Optional HTTPS listener using local cert files

## Requirements

- Node.js 22+
- `mkcert` for locally trusted development certificates

## Run

```bash
npm start
```

The app starts an HTTP server on `http://127.0.0.1:3000` by default.

If these files exist, it also starts an HTTPS server on `https://localhost:3443`:

- `certs/localhost-key.pem`
- `certs/localhost-cert.pem`

If your machine prefers an explicit hostname bind, start it with:

```bash
HOST=localhost npm start
```

## Generate localhost certs

```bash
npm run certs
```

That uses `mkcert` to create a certificate signed by your local development CA for:

- `localhost`
- `127.0.0.1`
- `::1`

On first run, the script also calls `mkcert -install` so the local CA is trusted by your machine and browsers that use the system trust store.

Generated files:

- `certs/localhost-key.pem`
- `certs/localhost-cert.pem`
- `certs/ca-cert.pem`

If `mkcert` is not installed yet, install it first and rerun `npm run certs`.

## Client certificate mode

Have the app request or require a client certificate on the HTTPS listener:

```bash
REQUEST_CLIENT_CERT=true npm start
```

For stricter mTLS testing:

```bash
REQUEST_CLIENT_CERT=true REQUIRE_CLIENT_CERT=true npm start
```

If you want the server to validate the client certificate, place your CA certificate at `certs/ca-cert.pem`.
The `npm run certs` script copies the local `mkcert` CA there automatically.

## Enrollment flow

The app no longer exposes a manual enrollment page. The home page shows an `Enroll cert` button only for a user who is already logged in with username/password and is not using a client certificate. When that button is submitted over HTTPS and the signer is configured, that POST response includes:

```text
Client-Cert-Enrollment: https://localhost:3443/mtls/enroll/complete; token="..."
```

The normal `GET /` response does not include the header. The browser can use the one-time token from the button response to submit a CSR to the completion endpoint. The server signs the CSR, binds the issued certificate fingerprint to the user attached to the token, and returns the client certificate in JSON.

### Prerequisites

- Run `npm run certs`
- Start the server over HTTPS
- Ensure the server can find a CA private key for signing

By default, the app looks for the signer in this order:

1. `TLS_CA_KEY_FILE`
2. `certs/ca-key.pem`
3. `$(mkcert -CAROOT)/rootCA-key.pem`

Using the `mkcert` root CA key for issuance is acceptable for this local lab, but it is not a production pattern.

### Manual helper flow

If you want to test enrollment outside the browser automation, you can still use the helper script after clicking `Enroll cert` and extracting a token from that `Client-Cert-Enrollment` response header:

```bash
bash scripts/enroll-client-cert.sh \
  --server https://localhost:3443 \
  --token YOUR_ONE_TIME_TOKEN \
  --name "Browser Client" \
  --out client-certs/browser-client \
  --p12-password changeit
```

The CSR completion endpoint expects:

- `Authorization: Bearer YOUR_ONE_TIME_TOKEN`
- `Content-Type: application/pkcs10`
- the request body to be the PEM-encoded PKCS#10 CSR

Its JSON success response is:

```json
{
  "certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "encoding": "pem"
}
```

The helper will create:

- `client-certs/browser-client-key.pem`
- `client-certs/browser-client-request.csr.pem`
- `client-certs/browser-client-cert.pem`
- `client-certs/browser-client.p12`

Import the `.p12` file into your browser or OS certificate store, then reconnect to the HTTPS listener with `REQUEST_CLIENT_CERT=true`.

## Users

Use any of these logins on the main page:

- `alice@example.com` / `password123`
- `bob@example.com` / `hunter2`
- `demo` / `demo`

If an authorized client certificate is presented and its fingerprint is already bound to one of those users, the app creates the session automatically on page load. A manual `Sign in with certificate` button is also available if auto-login was previously suppressed by logout.

Once a user requests enrollment from a password-backed session and completes the CSR flow, the issued certificate fingerprint becomes bound to that user account. After that:

- The same certificate cannot be used to sign in as a different user
- The user cannot sign in while presenting a different certificate
- A login attempt also fails if the active session is already bound to a different presented certificate
- A presented but unbound certificate cannot be used for login
- The home page can explicitly end the current mTLS session and force a reconnect

## Session binding

The protected route treats the session cookie as application state only, not as the identity credential.

- Password login creates a session for a known user
- `POST /enroll-cert` is available only to a logged-in password session and creates a token bound to that user
- `GET /` auto-signs in when the presented client certificate fingerprint is already bound to a known user
- `POST /login/cert` creates a session from the presented certificate when manual cert sign-in is needed
- `POST /mtls/end` clears the app session, closes the current TLS connection, and reloads onto a fresh TLS session
- The session is bound to that certificate's `fingerprint256`
- `/app` requires the same authorized client certificate on every request
- A stolen cookie without the matching client certificate is rejected

That means the practical flow is:

1. Enroll and import the client certificate
2. Start the server with `REQUEST_CLIENT_CERT=true` or `REQUIRE_CLIENT_CERT=true`
3. Visit `https://localhost:3443`
4. If the cert matches a known user, the app signs that user in automatically
5. Otherwise, log in with password or use `Sign in with certificate`
6. Open `/app`

Use `/health` to confirm `sessionClientCertBound` and `sessionMatchesPresentedClientCert`.

## Notes

- Sessions and enrollment tokens are stored in memory and reset when the server restarts.
- This is intended as a local test harness, not a production auth implementation.
