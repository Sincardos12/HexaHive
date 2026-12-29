# etcd client compatibility review

Status: research only; no client dependency selected or installed.
Review date: 2026-12-29.
Server pilot baseline: etcd v3.7.5, subject to patch/security recheck before execution.

The v3.7.5 patch release notes list fixes including an RBAC authorization range bypass and premature expiry of short-TTL leases, alongside other security and operational fixes. This reinforces the requirement to use a current supported patch, enable RBAC explicitly, and test lease behavior rather than relying on a version label alone.

## Candidate A — Python etcd3gw 2.8.0

Evidence:
- etcd's v3.7 integrations list includes `openstack/etcd3gw` as a Python client for the v3 gRPC-gateway API.
- PyPI lists version 2.8.0, released 2026-11-23, with Python >=3.11; this matches the repository's Python 3.11 baseline.
- OpenStack's current documentation describes transaction support and lease creation/refresh.
- The client API documentation exposes CA certificate and client certificate/key parameters.

Advantages:
- Keeps the HexaHive coordinator implementation in Python.
- Uses the etcd v3 gateway API and has documented transaction and lease helpers.
- Avoids introducing a separate Go service and an additional internal RPC boundary.

Unverified / blocking:
- Confirm that v2.8.0 supports the exact compare/then transaction body required for leader-fenced append, including comparisons on leader value/mod_revision and a command-id uniqueness key.
- Confirm bearer-token / etcd RBAC authentication support. Do not assume TLS client certificates alone are equivalent to etcd RBAC.
- Confirm client mTLS behavior, CA verification, certificate rotation, timeouts, retries, and response parsing against etcd v3.7.5.
- Confirm lease refresh behavior under long-running process, HTTP gateway disconnect, server failover, and quorum loss. A one-shot refresh loop is acceptable only if loss of confirmed renewal immediately stops protected work.
- Review dependency provenance, OpenStack maintenance, transitive dependencies, and pin the wheel hash before adding it to a runtime environment.
- Do not use watch delivery as the source of truth; recover with linearizable range reads and durable revisions.

## Candidate B — official Go clientv3 v3.7.5

Evidence:
- etcd identifies `go.etcd.io/etcd/client/v3` as its officially maintained v3 client.
- The official client exposes transaction and lease keepalive APIs.

Advantages:
- Closest alignment with etcd's own supported client semantics.
- Native gRPC and lease keepalive stream.
- Lower uncertainty around API version matching.

Costs:
- Introduces a Go component into a Python repository.
- Requires a narrow, authenticated internal RPC boundary or a separately deployed adapter process.
- Adds another component to package, test, deploy, monitor, and secure.

## Decision and next gate

1. Run a small, isolated compatibility spike with etcd3gw 2.8.0 first. Do not add it to production dependencies yet.
2. The spike must demonstrate: v3.7.5 compatibility; atomic compare-and-append; lease grant/refresh/expiry; RBAC-denied requests; client and peer mTLS; timeout-after-commit idempotent retry; and fail-closed behavior on quorum loss.
3. If any security-critical capability is missing or ambiguous, use the official Go clientv3 in a thin adapter rather than writing custom authentication or lease-stream code.
4. No cloud resources, paid services, or production deployment are authorized by this review.

## References

- etcd v3.7 integrations: https://etcd.io/docs/v3.7/integrations/
- etcd3gw 2.8.0 package metadata: https://pypi.org/project/etcd3gw/2.8.0/
- etcd3gw usage guide: https://docs.openstack.org/etcd3gw/latest/usage.html
- etcd3gw API reference: https://docs.openstack.org/etcd3gw/latest/api/etcd3gw.client.html
- official etcd Go client: https://go.etcd.io/etcd/client/v3
- etcd v3.7 transactions: https://etcd.io/docs/v3.7/learning/api/
- etcd v3.7 API guarantees: https://etcd.io/docs/v3.7/learning/api_guarantees/
- etcd v3.7 transport security: https://etcd.io/docs/v3.7/op-guide/security/
- etcd v3.7 RBAC: https://etcd.io/docs/v3.7/op-guide/authentication/rbac/
- etcd v3.7.5 patch release notes: https://etcd.io/blog/2026/dec-15-patch-release/
