# Incident response API

The private API uses `/api/v1`. Start the development Compose stack and
open the isolated inbox at `http://127.0.0.1:8025`. This deployment uses
Mailpit only. Recipients are synthetic UUIDs at `demo.invalid` and a
`security@demo.invalid` review queue. A message identifies a case without
including credentials, evidence contents or an actionable link.

## Workflow

Use [team assignments](scoped-access.http) to link a manager and a member.
Each authenticated action below uses a bearer token. For reports and
decisions submit fresh `proof` containing the caller's password and, for
administrators, a fresh six-digit `totp`. These attempts share the login
budgets. Time steps already used to sign in cannot be reused.

| Method and path | Input and authority | Result |
| --- | --- | --- |
| `POST /incidents` | `team_id`, `subject_id`, `evidence_id` (UUIDs) and `proof`. A different active member of the affected team reports an assigned user. | 201 with `id`. A duplicate live case returns 422. |
| `GET /incidents/{id}` | A current reporter, assigned manager, eligible voter, subject or super administrator, subject to active session checks. | 200 with status, scope, deadline, window and aggregate counts. Reads are audited. |
| `POST /incidents/{id}/decisions` | `action` of `suspend` or `dismiss` plus `proof`. The original manager must still hold the assignment and act before the deadline. A super administrator can also decide during voting. | 200. Suspension revokes every refresh family for the subject. |
| `POST /incidents/{id}/decisions` | `action` of `vote` plus `proof`. Only eligible current members during voting. | 200 once per voter. At quorum the same transaction suspends the subject. |
| `POST /incidents/{id}/decisions` | `action` of `authorize_recovery`, `review_id` referencing an independent identity review and `proof`. Super administrator only. | 200 with a one-time `recovery_code` and `Cache-Control: no-store`. Reissue replaces the previous digest. |
| `POST /auth/recover` | No bearer required. Present the 64-character `recovery_code` and a different `new_password` of 12–1024 characters. | 204. The user must sign in again. Expired or consumed codes return 401. |

Example decision body with placeholders only

```json
{
  "action": "vote",
  "proof": {"password": "<current password>"}
}
```

Invalid authority, duplicate votes and unavailable transitions return 403.
Do not send real secrets to a public demo. Verify identity outside the
service before authorizing recovery. The reviewer must transfer the code
privately and it expires in ten minutes. A review UUID records the operator's
attestation. The service cannot independently verify external evidence.
Recovery is restricted to suspended ordinary users. It does not reset an
administrator's TOTP or restore previously revoked sessions.

## Timing and storage

- Reuse of a spent refresh credential revokes its family immediately.
  First-party reuse opens a review only with exactly one team assignment.
  [OAuth refresh](oidc.md#optional-offline-access) uses the client's registered
  team and requires a current assignment there. Each path preserves a live
  case and records the revocation even if no manager can be identified.
  Login bursts and invalid codes remain warning signals.
- The manager has ten minutes. A worker checks for due cases every second.
  Authenticated case operations also advance timers transactionally. The
  voting period ends 24 hours after the original deadline. Late processing
  never extends that window. No votes can suspend an empty electorate.
- At escalation, freeze active non-subject members who joined before the
  report and still have a live first-party refresh family established before it. Rotation
  preserves family age. Leaving and rejoining invalidates eligibility.
  Each accepted vote remains counted. Suspension requires strictly more than
  25 percent. For four eligible people this requires two votes, for 17 it
  requires five. The reporter can vote separately if eligible.
- The subject lock serializes suspension with refresh issuance. Suspensions
  and recoveries advance the durable `security_epoch`. Authenticated requests
  check current PostgreSQL account state as well as Redis. The integration
  test measures two routers against shared stores. It cannot guarantee a
  ten-second bound for partitions, queued requests or independent services.
- `security_audit` records incident transitions and reads, delivery, votes,
  evidence references and family revocations. The database trigger rejects
  edits and truncation. Database owners can alter triggers. Independent
  immutable export, retention, broader authentication and policy audits,
  and automatic review of ambiguous team assignments remain open.
- The transactional outbox prioritizes manager messages. A lease and exponential
  retry delay protect failed deliveries. Delivery is at least once with a stable
  Message-ID. A crash after SMTP acceptance may cause a duplicate. Check
  unsent rows and worker health. Without `AUTH_TEST_MAILBOX` the service queues
  messages without sending. The only accepted sinks are `mailpit` and
  `127.0.0.1` on port 1025. Never point either name at an external relay.

Run `cargo test --locked --test incidents -- --nocapture` from `backend`
with both test service URLs and `REQUIRE_INTEGRATION_TESTS=1`. Use an
isolated database and Redis for each environment.
