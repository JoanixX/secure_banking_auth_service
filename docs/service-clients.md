# OAuth client credentials

A confidential backend can read aggregate reports for one application using
its own service identity. This flow runs on the private API. It has no user
session, redirect, password, consent page, ID token or refresh token. Browser
clients continue to use [authorization codes with PKCE](oidc.md).

## Register and manage a service

Use a first-party `super_admin` bearer with MFA. The paths below are relative
to `/api/v1/admin/applications/{application_id}/service-clients`. Register a
separate identity for each workload and application.

| Method and path | Body | Result |
| --- | --- | --- |
| `POST` collection | `{"name":"ledger-reader","scopes":["reports:access"]}` | 201 with the client ID, one-time secret, version, audience, scopes, grant and auth method |
| `GET` collection | None | 200 with IDs, names, scopes, credential versions and disabled flags |
| `POST /{client_id}/rotate` | `{"credential_version":1}` | 200 with a replacement secret and the next version |
| `POST /{client_id}/disable` | None | 204 with permanent withdrawal of the registration |

A name must be unique within the application. The initial credential version
is 1. Registration and rotation generate a 256-bit random secret. Store the
returned secret immediately in a backend secret manager. The service retains
its SHA-256 digest and compares it in constant time. Listing never returns
credentials or digests. The admin endpoints reject user or payment scopes.

Rotation uses the expected version so a stale request cannot replace a newer
secret. A stale version produces 422. If a rotation response is lost, list the
registration, read the current version and rotate again. Rotation has no grace
period. It invalidates outstanding tokens on the next online check. Coordinate
the cutover with the caller. For a policy change, issue a separate registration
and disable the old one. Disabling clears the stored digest.

## Request a token

Send `POST /oauth/token` over TLS with HTTP Basic authentication. The username
is the client UUID and the password is its secret. Use
`application/x-www-form-urlencoded` with `grant_type=client_credentials` and
an explicit `scope`. Multiple scopes use a single space. Request only a subset
of the registered scopes. Missing, duplicate or unknown scopes fail with
`invalid_scope`. User grants, code exchange parameters and credentials in the
body are unsupported for this flow.

The example below uses the Python standard library. It expects a trusted
`ISSUER` origin and the registration values in environment variables. Run
only in a confidential backend. It prints the aggregate report alone.

```python
import base64
import json
import os
from urllib.parse import urlencode
from urllib.request import Request, urlopen

issuer = os.environ["ISSUER"]
app = os.environ["APPLICATION_ID"]
pair = os.environ["CLIENT_ID"] + ":" + os.environ["CLIENT_SECRET"]
auth = "Basic " + base64.b64encode(pair.encode()).decode()
form = urlencode({"grant_type": "client_credentials", "scope": "reports:access"})
request = Request(issuer + "/oauth/token", data=form.encode())
request.add_unredirected_header("Authorization", auth)
with urlopen(request, timeout=5) as response:
    token = json.load(response)["access_token"]

report = Request(f"{issuer}/oauth/applications/{app}/reports/access")
report.add_unredirected_header("Authorization", "Bearer " + token)
with urlopen(report, timeout=5) as response:
    print(json.dumps(json.load(response)))
```

The token response contains `access_token`, `token_type=Bearer`,
`expires_in=300` and the requested `scope`. Reuse the access token within its
lifetime. Obtain another with the same grant when needed. Never put secrets or
bearers in URLs or logs.

## Read reports and revoke access

| GET path under `/oauth/applications/{application_id}` | Scope | Fields alongside `application_id` |
| --- | --- | --- |
| `/reports/access` | `reports:access` | `teams`, `viewer_grants` and `approver_grants` |
| `/reports/incidents` | `reports:incidents` | `pending`, `voting` and `suspended` case counts |

Access counts represent stored assignments, including multiple assignments
for one person across teams. They are unsuitable for deciding whether an
individual may perform a payment. Neither report exposes account identifiers,
email addresses or incident evidence.

To withdraw one bearer, send `POST /oauth/revoke` with the service's Basic
credentials and form fields `token=<access token>` and
`token_type_hint=access_token`. The hint may be omitted. The endpoint returns
an empty 200 for revoked, unknown and foreign tokens. Only a matching client
can withdraw its own token. Use rotation or disablement if the secret leaked.

## Verification and trade-offs

The issuer signs service tokens with the existing RS256 key set and
`typ=at+jwt`. Verify the signature, pinned issuer, expiry and exact audience
`urn:bank:reports:{application_id}`. Require `grant_type=client_credentials`,
`sub=service:{client_id}`, the expected scope and a matching credential
version. Service subjects cannot be interpreted as user UUIDs. The provider
publishes its grant types and scopes through discovery.

The report handlers require a live Redis token marker, a current PostgreSQL
registration, an issuance record and no revocation record. They bound
authorization and the aggregate read together to three seconds. Missing
markers deny access. Offline signature verification alone cannot observe
revocations or rotation. Stolen bearers remain usable until expiry or withdrawal.
Mutual TLS, sender binding and zero-downtime rotation remain future work.

- Expect 401 for bad credentials or invalid bearers, 403 for insufficient
  report scope, 429 for a spent budget and 503 on dependency failure.
- Issuance permits 120 attempts per socket peer and 30 per registered service
  per 60-second window. Wrong secrets count. A separate 30-attempt client
  budget protects revocation. A shared reverse proxy can combine peer budgets.
- The append-only service audit records registration, rotation, disablement,
  issuance and explicit revocation. It stores identifiers, versions and issued
  scopes. Plan retention and independent export before production. The service
  depends on PostgreSQL and Redis availability for the online checks.

Run `cargo test --locked --test oidc services::` in `backend/` with
[integration services](../README.md#testing) enabled.
