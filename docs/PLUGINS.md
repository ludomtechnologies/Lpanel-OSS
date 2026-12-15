# LUDOM PANEL plugin system

This design covers optional, plugins maintained by LUDOM PANEL on the panel server. A first
release would support post-commit events, presentation filters, and declarative
cards in the admin and client panels. The plugin API is a small, versioned
contract independent of LUDOM PANEL's internal Python, Rust, database, and Vue APIs.
Plugin execution is disabled by default on new and upgraded panels. An admin
installs and enables each plugin explicitly. Support for independently published
plugins would require a separate trust and distribution review.

## Trust boundaries

The FastAPI service owns plugin registration, grants, dispatch, and the results
it displays. SQLite remains the source of truth for enablement and account
grants. The root agent owns publication of verified, immutable artifacts through
fixed operations and paths derived from validated plugin IDs and digests. The
agent uses built-in worker launch policy with fixed sandbox settings and
agent-derived artifact paths. Each worker executes one invocation as a dedicated
unprivileged identity. The browser renders declarations and validated results
with LUDOM PANEL components.

Treat a valid signature as evidence of publisher and package integrity. Assume
the signed module may still be hostile or compromised, its inputs may be chosen
by a tenant, and its output may target another tenant or the admin browser. A
panel admin is authorized to manage plugins under these controls. Host root and
the signed LUDOM PANEL release remain part of the trusted computing base. A plugin
compromise should be limited to computation and the explicitly shared fields
for that invocation, plus the plugin's own contribution to the allowed UI slot.

## Hooks and filters

Core publishes a registry of named, versioned extension points. Each entry
defines the input and output schemas, required capability, allowed resource and
audience, budgets, and failure behavior. Registration rejects unknown points,
unsupported schema versions, and mismatched capabilities. An incompatible
schema change adds a new version of the point. Core controls when calls occur
and which resources they refer to.

| Proposed point | Invocation | Effect |
| --- | --- | --- |
| `site.provisioned.v1` | Background delivery from a committed site provisioning event, after checking the account grant and site ownership | The worker may return a bounded annotation for its own site card. Core stores it within that account, resource, and plugin generation. |
| `site.detail.card.v1` | Optional presentation filter on an authorized site details view | The worker may format its own card fields from an approved site projection. Core keeps the site's fields and other plugins' cards independent. |

Event payloads carry a stable delivery ID and only the fields declared for the
point. The queue reads committed records so an aborted provisioning operation
emits no event. Delivery may repeat within a bounded retry window. Deduplicate
results by plugin generation and delivery ID, and prevent an older event from
replacing a newer annotation for the same resource and audience. Bound the queue
per plugin and account, and record why expired or over-budget work was dropped.
Core operations complete independently of queue capacity or worker availability.

Filters receive a read-only projection for the requested resource and viewer
audience. Each operates independently against the core projection. Core displays
validated results in stable order by plugin ID and card ID, within an overall
view budget. Skip a card on timeout, invalid output, or worker unavailability.
Authorization, provisioning decisions, config generation, and readiness checks
remain core functions outside the hook registry.

## UI extension points

Begin with named card slots on the admin site details and client site details
pages. A manifest declares a card ID, supported slot, label, and bounded set of
fields using built-in text, number, or status components. A dynamic card displays
only fields from the result schema of its declared point. The panel applies the
existing design system, identifies the contributing plugin, and keys cards by
plugin ID and card ID.

LUDOM PANEL renders labels and returned strings as text and restricts status values to
a fixed enum. A declarative-only card supplies fixed values in the same schema.
The schema accepts only supported display components. Scripts, HTML, CSS,
iframes, links, and remote assets are outside that schema. Core owns
navigation and routing. The landing page and login screens have no plugin slots.

Use separate admin and client views of each resource. The API applies the
existing admin host and role checks and client ownership checks before it
returns card declarations or results. Recheck the active grant when serving any
stored result. Cache results only under the plugin generation, account, resource,
audience, and any viewer identity that affects the projection.

## Package and signing

Use a fixed three-file format for packages with executable code. It contains
`manifest.json`, `manifest.sig`, and `plugin.wasm`. A declarative-only
package omits the module. This format requires no archive extraction or
installation script. The manifest declares the following fields.

- Manifest format version, namespaced plugin ID, display name, plugin version,
  and a monotonically increasing release sequence for that plugin ID.
- Publisher key ID, supported plugin API versions, minimum and maximum
  supported panel release, and the exact hook, filter, and UI slot versions.
- Requested capabilities and audiences, card declarations, and the byte length
  and SHA-256 digest of the optional module.

The Ed25519 signature covers a fixed domain separator, `LPANEL-PLUGIN-MANIFEST-v1`
followed by a NUL byte, then the exact UTF-8 manifest bytes. The signature file
supplies a bounded key ID selector that must match the signed key ID. Resolve it
in a release-bundled map authorizing specific publisher keys for specific plugin
IDs or namespaces. Plugin keys are separate from release, license, and node
keys. Trust changes ship through signed LUDOM PANEL releases. An unsigned
development release leaves plugin execution disabled. See
[release signing](RELEASING.md#release-signing-setup).

Verify the signature, strict schema, compatibility, module size and digest, and
publisher authorization before publication. Reject duplicate manifest keys,
unknown fields, unexpected files, and oversized input. Stage uploads in
quarantine with aggregate limits. The agent verifies a bounded copy and
publishes the verified bytes under a protected plugin ID and digest. Open
staging and storage objects by descriptor, reject symlinks and special files,
and verify the bytes used by the worker against the activation record. An
artifact can enter only through an administrator-initiated install or update.

## Permissions and isolation

Grant nothing by default. An admin sees the exact requested capabilities,
audiences, and account scope before enabling a plugin. Compute effective access
as the intersection of the signed request, the admin's recorded grant, the
extension point's allowlist, and the current resource authorization. For the
initial site points, the grant names the eligible accounts and audiences.
Client access also requires ownership of the site on every request. Core derives
the account and site from its records. Treat any identifiers sent back by the
worker as data. Core binds results to the original resource and audience
regardless of fields in the output.

Start with a capability to receive the approved site event fields and a separate
capability to contribute to a named site card. Use explicit schemas containing
only fields necessary for the point, such as site status and an opaque subject.
Credentials, file paths, raw request data, and other tenants' objects are
excluded. Admin install, enable, grant, update, disable, and remove actions use
the existing admin host, role, session, and CSRF checks and write audit rows.

Run each WebAssembly invocation in a fresh worker process that exits after one
call. Give it a dedicated OS identity distinct from `lpanel`, root, hosting
accounts, and concurrent workers. The module ABI exposes only bounded input
and output and grants zero WASI capabilities. The worker has a read-only view
of its own artifact, private temporary space discarded after the call, a
minimal environment, and a dedicated framed IPC channel to its supervisor. Use
OS-enforced restrictions on filesystem visibility, network, process creation,
privilege escalation, and inherited descriptors. The worker cannot reach the
agent socket, panel API, SQLite files, other tenants' homes, panel secrets, or
node channels. The module has no interface for commands, arbitrary paths,
configuration, service control, or database writes.

Enforce deadlines, instruction and memory budgets in the runtime, and process,
CPU, and memory limits outside it. Bound request and response bytes, queue depth,
worker count, and concurrent calls both globally and per account and plugin.
Reserve core API and job capacity independently of plugins. Terminate a
timed-out worker and discard its result. Throttle repeated invocation failures
within the affected account. Pause the whole generation for failed health
checks that use fixed inputs, or for loss of a required isolation control.
Expose plugin health in the admin panel. Record lifecycle decisions, publisher
and artifact identity, and outcomes without copying raw plugin input or output
into logs. Expire annotations on resource deletion and remove them from views
on revocation.

## Install, update, and recovery

1. Stage and verify the candidate while the current generation serves. Check
   panel and extension-point compatibility, publish the verified artifact as
   inactive, and test it with synthetic data under production-equivalent limits.
   Reuse only grants already approved for the requested capabilities and scopes.
   A new capability, audience, or scope requires explicit approval before
   activation.
2. Switch the active digest, grants, and generation in a single registry
   transaction. Every grant change advances the generation. Bind each
   invocation and queued delivery to the active generation. Recheck the
   generation and grants when accepting results so a worker finishing after
   an update or grant revocation cannot publish stale data. Stop workers and
   discard undelivered work from superseded generations.
3. Keep the previous verified artifact for recovery. If the candidate fails
   before activation, discard it and keep the active version. If it fails after
   activation, pause it. Allow an audited admin rollback to the retained
   artifact only after rechecking signature, revocation, compatibility, and
   current grants. A rollback creates a fresh activation generation and cannot
   revive previously revoked grants. The agent records each accepted sequence
   with its artifact digest. Reject older sequences during normal installation,
   even after a rollback. A retry at the highest accepted sequence must use the
   same digest.
4. On disable or revocation, fence dispatch and result acceptance first, then
   stop workers, clear pending work, and hide their results. Installed artifacts
   can be removed once no activation or worker references them. At startup,
   reconcile the registry against verified artifacts and disable entries with
   missing data, invalid grants, or an incomplete activation. Orphaned staged
   artifacts are inert and can be collected.

Publisher rotation ships overlapping trusted keys in a panel release, switches
the publisher, then removes the retired key after supported installations have
updated. For compromise, ship a signed release carrying the revocation, disable
affected generations on startup, and preserve revocation and accepted sequence
high-water marks in agent-protected state across core and database rollback.
Operators can disable an affected plugin before applying that release.

Before a panel upgrade or database restore, stop dispatch and workers. Resume
compatible, verified plugins after a successful core upgrade and policy check.
After a core rollback or database restore, keep plugin execution fenced until
an admin reviews the restored enablement and grants against current trust
state. Resume under fresh generations so old work stays fenced. A core release
without the plugin API starts without any plugin workers. A core upgrade must
remain healthy with all plugins disabled. Plugin state and artifacts live
outside the core release directory. Publication and cleanup use the agent's
`FsRoot` and transaction/recovery rules where they change privileged state.

## Threat review and acceptance checks

| Threat | Required control and acceptance check |
| --- | --- |
| Tampered package, compromised key, or replayed release | Reject altered bytes, unknown or wrong-scope keys, revoked artifacts, unsupported contracts, and stale sequences. Verify revocation and sequence state survive a core rollback and DB restore. |
| Filesystem or process escape, including a runtime compromise | Verify confinement with hostile fixture modules. Check that the worker cannot read secrets or tenant files, reach network or Unix services, launch processes, or inherit sensitive descriptors. Test artifact swaps and unsafe staging entries. |
| Cross-tenant access or stale authorization | Exercise cross-account IDs, wrong admin host, missing CSRF, audience mismatch, deleted resources, and revocation or disable during an active invocation. Verify that stored and cached results become inaccessible. |
| Browser code injection | Send markup and unexpected component fields through declarations and results. Verify that core rejects them or displays them as literal text, and that core routes and session handling stay in control. |
| Resource exhaustion or plugin crash | Test loops, oversized messages, worker crashes, and event bursts from one account. Verify limits and fair dispatch, successful unrelated requests, and a healthy core after disabling every plugin. |
| Interrupted activation and invalid recovery | Interrupt each stage of install, update, and rollback. Verify that only a verified, compatible generation with current grants is callable, and that recovery does not restart revoked workers or replay stale jobs. |

The implementation should prove these boundaries on the supported Debian and
Ubuntu releases before enabling executable plugins. Runtime choice and exact
capacity limits are implementation decisions gated on those tests.
