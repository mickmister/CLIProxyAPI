# Provider access-token broker

The broker gives an authorized workflow a SIWC access token for direct OpenAI requests.
SIWC means Sign in with ChatGPT. Refresh tokens and ID tokens stay on the server.
The feature is disabled by default. It supports standalone servers with file-backed OAuth credentials.
Home mode and other storage backends are outside this contract.

## Configuration

Use an existing internal API key in `access.api-keys`.
Add a separate export grant for its lowercase SHA-256 fingerprint.
The default access provider is `config-inline`.
The fingerprint identifies a grant. It does not replace API-key authentication.

```yaml
config-version: 8
access:
  api-keys:
    - "replace-with-internal-key"
  token-broker:
    enabled: true
    connections:
      workflow-openai:
        auth-id: "codex-account.json"
        client-id: "oaiapp_replace-with-siwc-client-id"
        account-id: "replace-with-account-id"
    grants:
      - access-provider: "config-inline"
        key-sha256: "replace-with-64-lowercase-hex-characters"
        connections: ["workflow-openai"]
```

Use the manager's auth ID for `auth-id`, the nested `siwc.client_id` for `client-id`, and the credential's `account_id`.
The credential must have `use_siwc: true` and a known real SIWC expiry.
The connection pins these identifiers. A different account or client requires an explicit configuration change.
Legacy configuration uses the same `token-broker` object at the root.

## Acquisition and renewal

Send this request over HTTPS to the CLIProxyAPI server:

```http
POST /v1/provider-token
Authorization: Bearer <internal-api-key>
Content-Type: application/json

{"connection":"workflow-openai"}
```

The server accepts the internal key only through one `Authorization` header.
It rejects query parameters, alternate key headers, unknown request fields, and bodies over 4096 bytes.
The caller cannot choose a provider URL, auth-file path, or another account.

Example response, with illustrative timestamps and token:

```json
{
  "connection": "workflow-openai",
  "access_token": "provider-access-token",
  "token_type": "Bearer",
  "expires_at": "2026-12-18T21:00:00Z",
  "refresh_after": "2026-12-18T20:55:00Z",
  "credential_kind": "siwc",
  "api": "openai-responses",
  "api_base": "https://api.openai.com/v1"
}
```

Use `access_token` as the bearer for native OpenAI Responses requests at `api_base`.
For Pi, the integration direction is its native OpenAI provider with `openai-responses`.
This server change does not install a Pi client integration.
Direct requests do not use the proxy's Chat Completions translation.

At or after `refresh_after`, call the same endpoint with the same internal key and connection.
For a token with more than five minutes remaining, the server reuses the token.
Otherwise, it renews the SIWC grant through the existing serialized refresh path.
Concurrent requests reuse the replacement. The broker does not refresh the outer Codex grant.
Success requires a saved credential and more than five minutes of remaining validity.

A long-running client must replace its in-memory bearer for subsequent requests in the same session.
It must retain the internal key and connection for renewal.
It must not restart the workflow, replay completed work, or obtain the provider refresh token.
Keep all credentials out of client logs and durable job output.

## Errors and storage

All responses use `Cache-Control: no-store` and `Pragma: no-cache`.
Errors contain a stable code in `error.code`, without upstream diagnostic text.

| Status | Meaning |
| --- | --- |
| 400 | The request body is invalid. |
| 401 | The internal key or its header is invalid. |
| 403 | The caller lacks a grant for this connection, or its grant changed during acquisition. |
| 404 | The broker is disabled. |
| 503 | The connection, renewal, validity, or persistence requirement cannot be satisfied. |

For `refresh_deferred`, honor the `Retry-After` header.
For `reconnect_required` or `refresh_recovery_required`, restore the server credential through the existing sign-in or recovery process.
Do not assume that a failed renewal produced a new usable token.
An already issued bearer remains a provider credential until expiry or provider revocation.
Removing a broker grant prevents future exports. It does not revoke a bearer already issued by OpenAI.

The request logger excludes this endpoint before it attaches body capture.
Access logs omit its query parameters. Local panic recovery prevents request or credential dumps from this handler.
The manager checks the fixed binding before refresh and again after persistence.
The API checks current grants and authentication again before returning the token.
