# Incident response and audit design

The [implemented API](../incident-api.md) covers the single-region demo.
The requirements below also describe production targets. The demo uses
Mailpit, a PostgreSQL audit table and manual review references. The test
inbox cannot contact real managers.

## Containment

A bearer access token alone cannot identify which presenter stole it. Open an
incident from a verified user report, a confirmed operator decision, or a
high-confidence signal such as repeated use of a spent refresh token. Treat weak
signals as evidence for review or step-up authentication. Immediately contain a
compromised session when there is sufficient evidence. Use the team quorum for
a separate account suspension decision when the assigned manager is unavailable.

Target enforcement in **less than 10 seconds from an accepted containment
decision** at every sensitive resource, including other service instances. Do
not claim a bound from the time of theft. Atomically persist the decision,
revocation or suspension, updated version, and an audit and outbox entry in
PostgreSQL. Recheck at the authorization point before any sensitive write
commits. Require a current session or account version for every sensitive
decision. Use strongly consistent reads of the durable authority for sensitive
operations until a cache design can prove bounded freshness during partition,
failover and eviction. Missing Redis revocation state is unknown, and an
unavailable mandatory check blocks the operation with a retryable service error.
Allow public health and isolated recovery intake only where they cannot read
protected data, restore access or mint credentials.

Measure propagation from the durable commit to denial on each instance. Test
delayed events, missing keys, failover, in-flight requests and attempts to
refresh during suspension. If the time budget cannot be enforced, deny
sensitive traffic while consistency is uncertain. JWT expiry limits residual
exposure but does not provide the containment guarantee by itself.

## Escalation and quorum

1. Persist one incident per case with subject, affected team, evidence
   references, severity and timestamps. Notify the assigned manager by priority
   email via a durable outbox. Put only a case reference in email and require
   authenticated review in the application. Retry delivery with deduplication.
2. Record manager unavailability through an explicit delegation schedule or an
   expired acknowledgment deadline. Use a proposed ten-minute deadline and a
   proposed 24-hour vote window, both subject to operational review. Route
   urgent containment to the security on-call independently. A mail delivery
   receipt does not count as an acknowledgment.
3. Snapshot eligible team members when voting opens. Count active non-subject
   members with an authenticated session established before the incident was
   opened. Require an active membership and recent step-up authentication at
   vote time. Keep the snapshot denominator fixed and allow one vote per
   eligible identity per incident. Freeze voting if membership or eligibility
   integrity cannot be established.
4. Require strictly more than 25% of eligible members:
   `floor(eligible_count / 4) + 1` distinct votes with a nonempty electorate.
   For 17 eligible members the threshold is five. A manager's five assigned
   subjects are unrelated to this denominator. Serialize or lock the decision
   and tally transaction so concurrent requests suspend the subject at most
   once. Capture authorization, tally, suspension and notification intent
   durably. At threshold, temporarily block the affected account, retire its
   sessions and notify the subject and security on-call.
5. A security reviewer with step-up authentication and separate authority
   investigates and may lift the suspension after verified recovery. Require
   proof through a previously enrolled factor or an approved assisted review.
   Rotate compromised credentials and recovery factors, retain the previous
   revocation state and issue new sessions only after recovery approval.
   Quorum cannot restore access or change roles. Apply authenticated reporting,
   vote limits and review to contain coordinated false reports and suspension
   abuse.

## Audit and privacy

Use an append-only audit record for invitation issuance and use, sensitive
authentication outcomes, policy changes, refresh reuse, session and account
revocation, escalation, votes, delivery and recovery decisions. Use UTC time,
actor and subject identifiers, client and team, action, outcome, correlation ID,
policy version and evidence references. Record service actions with a service
identity. Restrict access, separate write and review roles, and export to
immutable storage through a monitored pipeline. Keep evidence in a restricted
store and audit reads too. Never record raw credentials, JWTs, invitation
codes, recovery codes or unredacted request bodies. Propose a 90-day searchable
window with approved, bounded retention for archived incidents and documented
legal holds. Final retention and disclosure policy require organizational
approval.

Remaining work includes separating database ownership, reviewing every
sensitive write during concurrent recovery, validating independent evidence,
and testing containment under failover and partial network outages.
