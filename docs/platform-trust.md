# Platform trust

## Scope

`platformd-trustd` collects local evidence about the current boot, logind
sessions, user records, and authentication events. It evaluates named policies
over this state and can produce TPM attestation.

The service does not authenticate users, verify PAM responses, release secrets,
or authorize operations. Callers remain responsible for enforcing a policy
result.

## Interface

The system service listens on
`/run/platformd-trustd/io.platformd.Trust`. The socket implements the
[`io.platformd.Trust`](../src/trust/io.platformd.Trust.varlink) Varlink interface.

The service obtains the caller's UID from the Varlink connection. UID 0
may read all records. The following rules apply to other callers:

* `GetBootEvidence` returns boot and operating system information.
  `GetMeasuredBoot` returns PCR values and the availability of the boot
  log, not the log itself. Neither method returns user records.
* `ListSessions` and `ListAuthEvents` return only the caller's records.
* `GetSessionTrust` returns `NoSuchSession` for a session of another user.
  `EvaluatePolicy` treats such a session as absent. The `verified-boot`
  policy evaluates boot evidence independently of the session.
* `GetUserIdentity` returns `PermissionDenied` for any other UID.
* `GetRuntimeLog` returns `PermissionDenied`. The log contains records for
  all users. Omitting or redacting individual records would prevent replay.

`SubmitAuthEvent` records an authentication event.
`SubmitVerificationEvent` records successful verification
for an application context. Both submission methods require user ID 0, as do
`Attest`, `GetAttestationToken`, `GetEnrollment`, and `ActivateCredential`.

`BeginLoginAuthentication` and `CompleteLoginAuthentication` accept an optional
completed-login declaration from a PAM application running as UID 0.

The interface does not carry application secrets or PAM responses.

## Evidence

Boot identity and operating system metadata are observed from local system
interfaces. Secure Boot state is observed from EFI variables. The measured boot
record contains the TPM SHA-256 PCR bank and indicates whether the TCG event log
is present.

The boot quality is `verified-local` when PCR 11 matches a reference in
`/var/lib/platformd-trustd/boot-references/*.json` or the legacy file
`/var/lib/platformd-trustd/boot-reference.json`. Hidden files are ignored.
These references are generated from installed unified kernel images by
`systemd-measure`. They do not establish an external trust root.

User information is resolved through the User/Group Record Lookup API. A
systemd-homed record is reported as `verified` only after an Ed25519 signature
has been checked and the record's UID and name match the requested identity.
Any applicable signature may satisfy this check. The root-owned homed endpoint
is the identity authority; a key embedded in an arbitrary record is not an
independent trust root. Other user records are reported as `declared`.

Identity lookups run in bounded workers with a two-second overall deadline.
Policy results are evaluated against current session state after lookup completes.

Authentication events are declared evidence. Restricting submission to user ID
0 and measuring events into a TPM NV index protects the local collection and
attestation path. It does not turn a declared authentication method into
cryptographically verified evidence.

## Session state

Each session record corresponds to a current logind session. Only the following
classes are eligible for verification freshness:

* `user`
* `user-early`
* `user-light`
* `user-early-light`

Lock state and verification freshness have separate sources and update rules.

The `lockState` field is read from the logind `LockedHint` property. Its value is
`locked`, `unlocked`, or `unknown`. Locking or losing authoritative lock state
invalidates verification freshness. Unlocking never establishes freshness.
Subscriptions precede enumeration. Failed, missing, malformed, or obsolete
enumeration replies are retried asynchronously after two seconds. Only one
enumeration request or retry is pending at a time. A logind owner change discards
cached session state; a system-bus disconnect terminates the service for automatic
restart.

A new session has no verification timestamp. Creating or unlocking a session
does not establish freshness. A `SubmitAuthEvent` record establishes freshness
only when all of these fields match:

| Field | Required value |
| --- | --- |
| `pamService` | `platformd-verify` |
| `phase` | `verify` |
| `declaredMethod` | `platformd-verify` |
| `result` | `success` |

The event must name an existing eligible session owned by the declared user ID.
The declared user name must match logind's name for that session. To qualify,
the session must be known to be unlocked and the receipt time must be later
than the last invalidation of the manager and the session. Verification events
do not change lock state.

Freshness is measured with `CLOCK_BOOTTIME`. Sleep preparation and its completion
both clear freshness, including canceled sleep attempts. Authentication events
received while preparation is active or its state is unavailable do not establish
freshness. The preparation state is queried at startup and after logind owner
changes; unavailable state is retried.
The default freshness window is 300 seconds. It may be changed with
`$PLATFORMD_TRUST_FRESH_WINDOW_SEC` in the service environment, from 1 to 86400.

The session record exposes the suspend-aware age and the realtime timestamp of
the last qualifying event. `verificationSource` is `platformd-verifyd` for a
verification event or `pam-login` for a qualifying completed-login declaration.
`verificationQuality` is `declared` in both cases.

## Authentication events

`SubmitAuthEvent` validates the peer, field types, field lengths, control
characters, user identity, session existence, and session ownership. The
accepted phases are `session` and `verify`. The accepted results are `success`
and `failure`.

Session records submitted by `pam_platformd.so` use the `session` phase. They
are retained for audit and runtime measurement but never establish
verification freshness.

Accepted events are kept in a bounded in-memory list and are submitted to the
runtime measurement log. The event list is lost when the daemon exits.
Acknowledgement records the event and freshness state; it does not wait for TPM
measurement. TPM work is serialized in a bounded queue with a twenty-second
overall deadline. Of 64 requests, 16 are reserved for recording events.
One lock measurement may be outstanding separately. No lock measurement
is admitted when 48 or more other requests are outstanding. Failure to
record an authentication event or to complete an admitted measurement
marks the runtime log incomplete.

## Lock observations

Lock changes affect policy and invalidate freshness immediately. Only
recording is deferred. The first change starts a one-second timer.
Further changes do not extend the interval. The service selects the
earliest due session first, at most once per minute overall and once
per five minutes per tracked session. The deadlines use `CLOCK_BOOTTIME`.
Once a summary is due, each session ahead of it adds at most one minute
to the wait. The backend deadline applies separately.

`GetRuntimeLog` returns the last 64 local `lockSummaries`, oldest first.
Each summary records the session ID, number of transitions, final state
and recording time. `freshnessInvalidated` indicates whether any transition
invalidated freshness, even if the session is now unlocked. An unchanged
hint does not count as a transition. Removing a session closes any pending
summary without queuing a measurement.

`measurementQueued` indicates that the final observation was submitted
for measurement, not that the extension succeeded. The measured record
describes the sampled state only. Its `freshnessInvalidated` field applies
to that state, not to the preceding interval. Neither the summary nor the
count is included in the attestation token. Before producing and returning
a token, the service rejects a challenge that matches a retained contextual
verification invalidated by a lock, session removal or sleep. An intervening
unlock does not restore the verification.

## Completed login declarations

An integrated PAM application may declare completed interactive login through
two calls on one Varlink connection. This interface is optional; failure or
unavailability must not deny an otherwise valid login. No display manager is a
package dependency, and installation does not change PAM or login configuration.

By default, completed logins are recorded for audit only. To accept login
evidence for session freshness, set `PLATFORMD_TRUST_LOGIN_SERVICES` in the
service environment. For example, a drop-in for `platformd-trustd.service`
may contain:

```ini
[Service]
Environment="PLATFORMD_TRUST_LOGIN_SERVICES=example-login example-greeter"
```

The list is empty by default. Entries are separated by spaces or tabs and
matched exactly, including case, against the declared `pamService`. There
is no pattern matching. List only services whose PAM policy requires the
intended authentication. A successful PAM result alone does not identify
the factor used. Other services produce records with
`qualifiesForFreshness=false` and leave prior verification evidence unchanged.

Update attestation verifiers before enabling login reporting on a host.
The 0.1.8 verifier rejects the entire token if it contains a login record
with `qualifiesForFreshness=false`. This affects tokens from the host for
as long as the record is retained in the runtime log.

Immediately after `pam_authenticate()` succeeds, the application records
`PAM_USER`, `CLOCK_BOOTTIME`, and `CLOCK_REALTIME`. It retains the timestamps and
the unchanged account name through account checks and credential establishment.
Before session creation, `BeginLoginAuthentication` supplies `user`, the
resolved `uid`, `pamService`, `authenticationBoottimeUSec`, and
`authenticationRealtimeUSec`. Timestamps are unsigned microseconds. The daemon
supplies the current boot ID. Both timestamps must be nonzero, not in the
future, and less than 120 seconds old. Begin may follow account checks and an
application's normal UID resolution; it must not replace the original
authentication timestamps with its receipt time.

After successful account checks, credential establishment, and
`pam_open_session()`, the application calls `CompleteLoginAuthentication` with
the same account name and UID on the same connection. This declares success of
the configured PAM policy for the unchanged account, bound to the final session
UID. It does not independently establish the account's UID at authentication
time or identify a factor. Automatic and preauthenticated login paths must not
submit these calls. A failed authentication, changed account, failed account or
session setup, or cancellation must close the connection without completing.

The peer must have user ID 0. Its PID file descriptor pins the process identity.
An unavailable peer PID file descriptor causes rejection.
Begin accepts a process outside logind sessions or in an inherited `greeter`
session. Complete derives the session from the pinned peer, without accepting a
session identifier from the caller. The process must be the session leader;
the session user name and UID must match the declaration. Only eligible user
classes in `active` or `online` state are accepted. If logind reports a remote
session or cannot determine its locality, Complete rejects the declaration
without recording a login or establishing freshness.

Each connection permits one declaration. Repeating Begin cancels it. Complete
consumes it even when rejected. Disconnect, the 120-second deadline, sleep
state changes, and logind loss cancel pending declarations. At most 64
declarations or consumed connection records are retained. Restart discards
them. A session accepts only one completed login, including an audit-only
login. Both calls reject an authentication time at or before the last
manager invalidation, including sleep transitions and loss of logind.
Complete also checks the session invalidation time. Locking or losing lock state
prevents a delayed declaration from restoring earlier freshness. Initial lock
state may still be unknown when a declaration is accepted; policies remain
denied until logind reports it unlocked. An unsuccessful lock-state query
invalidates the declaration's freshness. Unlocking alone never restores it.

Accepted records use phase `login`, declared method `pam-policy`, and result
`success`. For a qualifying login, the original authentication time is used
for freshness. Completion does not reset age or replace newer verification
evidence. The measured record binds that time, boot ID, declared account
and service, eligibility for freshness, observed peer PID and
session leader, and receipt and completion times. Its source is
`io.platformd.Trust.CompleteLoginAuthentication` and its quality is `declared`.
The privileged application remains the trust root for PAM completion. The
daemon cannot independently distinguish a false root declaration from a valid
one. `pam_platformd.so` session callbacks are not completed-login reports.

## Policies

`verified-boot` succeeds when the current PCR 11 value matches a provisioned
local reference. It does not require a session.

`fresh-user-verification` requires an existing eligible session, an available
active state, an active session, an available lock state, an unlocked session,
and a qualifying verification within the freshness window. Freshness applies
to the session, not an individual operation. An audit-only login does not
satisfy this policy. In the absence of other qualifying evidence the result
is `denied` with reason code `verification-missing`.

`local-trusted-session` adds a local session, a verified user record, and a
`verified-local` boot to the requirements of
`fresh-user-verification`.

Every result contains `policyId`, `sessionId`, `result`, `reasonCode`, `reason`,
`windowSec`, and `verificationSource`. The source identifies the last qualifying
session evidence (`platformd-verifyd` or `pam-login`), even if stale. It is
empty for `verified-boot` and when no qualifying evidence is recorded. An
older service may omit this field. The source does not indicate whether
the policy was satisfied.

`result` is `policy-satisfied` or `denied`. `reasonCode` is a
stable machine-readable value. The currently returned reason codes are:

* `boot-verified`
* `boot-not-verified`
* `session-not-found`
* `session-class-unknown`
* `session-class-ineligible`
* `session-state-unknown`
* `session-inactive`
* `lock-state-unknown`
* `session-locked`
* `verification-missing`
* `verification-stale`
* `verification-fresh`
* `session-locality-unknown`
* `session-remote`
* `identity-not-verified`
* `local-trusted-session`

Unknown policy names return `io.platformd.Trust.UnknownPolicy`.

## PAM policy enforcement

`pam_platformd.so` accepts policy replies only from the fixed system-service
endpoint with peer user ID 0. A successful reply must contain the requested
policy and session identifiers, a complete typed result, and the corresponding
positive reason code.

For session policies, `PAM_USER` must resolve to the owner of the calling
process's logind session. Environment-supplied session identifiers are not
used. A missing session or a different target account denies the gate. The
`verified-boot` gate evaluates the boot without selecting a user session.
These rules also prevent session records from naming another account's session.

## Attestation

When TPM2-TSS and a usable TPM are available, `Attest` returns a nonce-bound
TPM quote over the boot PCRs. Runtime events are extended into an NV index and
certified with the same attestation key. `GetAttestationToken` combines the
quote, measurements, and runtime log in an unsigned, platformd-specific JSON
envelope. Its media type is `application/vnd.platformd.attestation+json` and
its profile is `io.platformd.Trust.Attestation.v2`. The legacy Varlink output
field `eat` contains this envelope for interface compatibility. This is not an
RFC 9711 Entity Attestation Token.

TPM signatures protect only the embedded quote and NV certification structures.
`localAssertions`, including machine ID, time, and Secure Boot observation, are
unsigned. Secure Boot state is not evidence about debug facilities. A verifier
must compare the signed nonce, quoted PCR digest, NV name and value against the
returned data. `nvPublicHex` contains the marshaled `TPM2B_NV_PUBLIC` needed to
validate the index name and attributes.

The runtime log uses NV index `0x01800001`, with SHA-256, the extend type, a
32-byte value, and the fixed attributes checked by the implementation. Reads
never create an index. The administrative command
`platformd-trustd --initialize-runtime-log` creates a missing index and rejects
a conflicting definition. It does not replace or delete an existing index.
Restart the service after initializing the index.

At startup, the service prepares an existing index whose `TPMA_NV_WRITTEN` bit
is clear. It extends `SHA256("io.platformd.Trust.RuntimeLog.v2:initial")`, using
the ASCII string without a terminating NUL. The initial baseline is
`SHA256(32 zero bytes || seedDigest)`, where `seedDigest` is that string's
SHA-256 digest. Explicit initialization uses the same baseline. A written index
retains its current value. Startup preparation does not create an index, record
authentication, or establish freshness. Runtime-log queries and certification
remain read-only.

The runtime log format is `io.platformd.Trust.RuntimeLog.v2`. Each event's
`description` contains the exact compact JSON record measured by the service.
Its `format` is `io.platformd.Trust.RuntimeEvent.v2`. The record includes the
boot ID, `CLOCK_BOOTTIME` and `CLOCK_REALTIME` timestamps in microseconds, event
type, source, evidence quality, and typed payload. Authentication payloads
include all accepted event fields and the peer UID. The source identifies the
submission interface, not an independently authenticated executable. Lock and
sleep records identify the corresponding logind interface. Each event's clocks
are sampled once. For `SubmitAuthEvent`, freshness uses the receipt time.
For `SubmitVerificationEvent`, it uses the declared verification time.
Completed-login records retain the privileged application's original sample
and bind the daemon's receipt and completion samples in their payload.
Records are ordered by acceptance, not by the original authentication time.
For completed-login records, `completedBoottimeUSec` identifies their position
in the observed event sequence. Receipt and completion must not precede the
original sample; completion must not precede receipt.

Replay starts at `baseline`. For each event, compute `eventDigest =
SHA256(description)` over the UTF-8 bytes of the returned JSON string, without a
terminating NUL, then `next = SHA256(previous || eventDigest)`. Do not parse and
reserialize the record before hashing. Records are limited to 8192 bytes; each
NV extension contains the 32-byte event digest. A verifier must check the
record and log versions. The outer `realtimeUSec` is a convenience copy, not
independent evidence; the timestamp inside the measured record is authoritative
and a verifier must reject a mismatch. Version 1 extended the description bytes directly and
did not bind event timestamps. Its replay rule must not be used for version 2.

The retained log is a window of at most 1024 events from the current service
instance. At most 256 are lock observations. Eviction advances `baseline`
to the digest of the oldest event. At either limit, a new lock observation
may replace only a lock observation at the head of the log, with no earlier
extension pending. Otherwise the service retains only the local summary.
The same applies when the queue has no capacity for lock observations.
Completeness describes the measured sequence, not every change of lock state. A
restart establishes a new baseline from the existing NV value and does not
recover earlier records. This also applies when upgrading from version 1; the
index is neither replaced nor cleared. Completeness applies to the retained
window, not the entire boot. It requires a matching live NV value and no
measurement failure during the service instance.

The measured timestamps and boot ID remain host assertions. Their integrity
does not establish an independently trusted clock or prove that authentication
was recent. A fresh quote proves possession of the attestation key when the
challenge was answered, not the age or method of an authentication event.

`GetEnrollment` returns the Endorsement Key and Attestation Key public data.
`ActivateCredential` completes a TPM credential activation exchange. A remote
verifier must validate the Endorsement Key certificate when present, bind the
Attestation Key with credential activation, verify the quote, check the nonce,
and appraise the supplied measurements.

Attestation methods return `io.platformd.Trust.AttestationUnsupported` when
TPM support was not built or no TPM device is available. TPM command, authorization,
or malformed-evidence failures return `AttestationFailed`. An incomplete runtime
measurement log is not emitted as complete attestation evidence.

## Remote verification

The verifier operates independently of the attester. `trustctl verify-endorsement`
checks the Endorsement Key certificate in supplied `GetEnrollment` evidence
against an explicit self-signed root, optional intermediate certificates, and
CRLs selected by their certificate distribution-point URIs. The certificate
public key must match the submitted Endorsement Key; only the platformd ECC
P-256 storage-key template is supported. Chain and revocation checks use the
verifier's current wall clock. No system trust store or network retrieval is
used. No local TPM or running daemon is required. The result establishes
validity under the selected root, not key possession, account ownership,
approved boot state, or authentication.

Each non-root certificate requires a current CRL selected by an exact HTTP or
HTTPS distribution-point URI. Indirect CRLs require a signer on the validated
certificate chain. Separate signer paths, relative names, reason partitions,
and delta CRLs are not supported. CRL signatures require SHA-256, SHA-384, or
SHA-512; RSA-PSS CRL signatures are not supported. The manual defines the input
formats and size limits.

`trustctl enrollment-begin` accepts either an independently provisioned
Endorsement Key pin or the certificate-verification inputs. Certificate mode
verifies the same parsed evidence before creating state or invoking
`tpm2_makecredential`; it does not accept a verification report as authority.
The accepted key becomes the enrollment pin. A bounded credential-activation
challenge binds the Attestation Key. The initial challenge output includes
`endorsementVerification` in certificate mode. The command does not select a
manufacturer root or account association.

The verifier owns the private enrollment directory, expiry, and revocation.
Enrollment retains key pins, not ongoing certificate status. Certificate expiry
or revocation does not automatically revoke an active enrollment; the verifier
owns revalidation and revocation policy. A revoked key remains revoked; key
replacement requires a new enrollment. `tpm2_makecredential` is required only
for enrollment.

`trustctl appraise-attestation` compares verified SHA-256 PCR 11 against an
explicitly approved `systemd-measure` JSON reference and phase. It does not read
the attester's local reference directory. Approval of PCR 11 is not approval of
firmware, Secure Boot policy, or every component of the running system.

`trustctl request-begin` creates a verifier-owned challenge for an enrolled key,
UID, session, audience, and operation digest. `VerifyUserWithContext` in verifyd
performs PAM verification with that immutable context. Successful completion
submits `SubmitVerificationEvent` as root. The receiver checks session ownership,
activity, locality, lock state, and invalidation ordering. Completion timestamps
follow worker cleanup and final session validation, not the PAM return instant.
The record timestamps identify receipt; the payload retains
`verificationBoottimeUSec` and `verificationRealtimeUSec`.

The submission reply precedes the asynchronous NV extension. PAM success is not
proof of measurement or remote acceptance. The token remains restricted to root
and contains the global retained history. No unprivileged export permission is
implied by a contextual verification request. A version 2 verifier that does not
recognize `SubmitVerificationEvent` rejects that record; it must not ignore it.

`trustctl request-cancel` removes the matching request without appraising
evidence. It succeeds if the active enrollment has no pending request.
If a different request is pending, cancellation fails and leaves it intact.

`trustctl request-complete` consumes the matching request before appraisal and
holds the enrollment lock through verification. It requires the exact context
in the certified retained history, with no later session lock or sleep
invalidation. The application must explicitly accept root-declared PAM evidence.
The unpredictable challenge and verifier-owned expiry establish the request
window; device clocks do not. A failed appraisal consumes the request as well.
Restarting the verifier's process retains state; rebooting invalidates pending
requests. Revocation invalidates outstanding requests. The verifier checks the
request deadline again after appraisal and report formatting, before emitting
success. Expiry during processing consumes the request without producing a
successful result. This check is a snapshot, not a guarantee of delivery time.

The result is not a bearer credential or an authorization decision. The remote
service owns authenticated transport, account-to-device mapping, approved
references, operation encoding, and authorization. The measured declaration
does not prove user consent or a particular factor. Root can submit declarations
and controls the runtime NV index; measurement does not remove that trust boundary.

## Limitations

`trustctl verify-attestation` verifies an evidence envelope offline against an
independently supplied Attestation Key and expected challenge. Its JSON result
reports cryptographic consistency, not enrollment, accepted boot state, or
authentication freshness. The requester owns challenge expiry and single-use
enforcement. See `trustctl(1)` for the input format and verification limits.

Policy evaluation is local and reflects the evidence sources described above.
A `verified-local` boot uses references stored on the same host. Session lock
state depends on the desktop or locker maintaining logind `LockedHint`.
Authentication method fields are declarations from privileged local
components. The service does not provide a policy administration interface.
