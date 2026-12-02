# tech: Kamaji-hosted managed Kubernetes (customer control planes in a shared management cluster)

Learned 2026-11-28 while modelling Infomaniak Managed Kubernetes (YWH). Reusable for any provider that runs
Kamaji (clastix/kamaji) or another hosted-control-plane design. Program-specific state lives in the workspace.

## How to recognise it
- The provider forks `clastix/kamaji` (and often `gardener/etcd-druid`, `cluster-api-provider-*`) on GitHub.
- Each customer cluster = a `TenantControlPlane` (TCP): the kube-apiserver, controller-manager and scheduler run
  as a Deployment INSIDE the provider's management cluster; the datastore (etcd, or SQL via kine) can be SHARED
  between tenants with per-tenant prefixes/schemas. Workers are customer VMs joined over konnectivity.
- Provider APIs that let the customer set apiserver flags (OIDC, audit webhook/policy, extra args) are writing
  into the TCP spec (`spec.controlPlane.deployment.extraArgs.apiServer`).

## Trust boundaries worth testing (own clusters only, two owned accounts)
1. Datastore isolation. CVE-2024-42480 (GHSA-6r4j-4rjc-8vw5): etcd RBAC roles used "open at the top" key ranges,
   so one tenant could reach another's keys (fixed edge-24.8.2). CVE-2026-62246: two TCPs whose names collide
   after normalization share the same SQL schema and DB user = read/modify/destroy each other's cluster state
   (fixed 26.7.4-edge). Test: learn how the provider derives the TCP name from customer input; two clusters
   (one per owned account) with colliding names; check whether objects created in one appear in the other.
2. Customer-controlled apiserver flags. If the provider passes flag names through (not an allowlist), file-path
   flags and kubeconfig fields (audit webhook config `certificate-authority`/`client-certificate`/`client-key`,
   `--oidc-ca-file`, tracing/egress/admission config files) make the apiserver read files from the management
   pod; URL flags (OIDC issuer, audit webhook server) make it fetch from the management network. Prove with a
   canary only.
3. Readable SSRF from the control plane. With cluster-admin on your own cluster, a Service + hand-made
   Endpoints/EndpointSlice pointing at a private IP, then `kubectl get --raw
   /api/v1/namespaces/<ns>/services/<svc>:<port>/proxy/` makes the APISERVER connect and return the body.
   Kubernetes rejects loopback/link-local endpoint IPs but not RFC1918, and CVE-2020-8562 (DNS-rebinding TOCTOU,
   never patched) bypasses the check. In a hosted control plane the apiserver sits in the provider network
   unless egress is forced through konnectivity to the customer's nodes, so check where the proxied connection
   originates (canary on your own worker vs a public canary vs an RFC1918 target). nodes/proxy is the same family.
4. Admission/webhook callbacks the provider installs in tenant clusters, and any credentials in the kubeconfig
   the provider hands out (cluster-admin client cert signed by a CA that may be shared across tenants).

## Sources
- osv.dev CVE-2026-62246; osv.dev GHSA-6r4j-4rjc-8vw5 / NVD CVE-2024-42480 (Kamaji).
- Datadog Security Labs, "Unpatchable Kubernetes vulnerabilities: CVE-2020-8562" (apiserver proxy reaching
  control-plane localhost/metadata on managed services).
- Unit 42 Azurescape / GKE Autopilot research (managed-K8s cross-tenant escapes).
- github.com/Infomaniak/terraform-provider-infomaniak internal/apis/kaas/models.go (apiserver_params map,
  audit-webhook-config, oidc_ca).

## Additions (2026-11-28, from the Claude-BugHunter `hunt-k8s` skill, read as reference only)
- CVE-2022-3294: kube-apiserver node-address validation; an authenticated user could make the apiserver proxy
  connect to an arbitrary host/IP. Version-gate first; in a hosted control plane this is the same customer ->
  provider network question as the service-proxy path.
- `nodes/proxy` = node-wide exec through the apiserver (`/api/v1/nodes/<node>/proxy/run/...`). On your own cluster
  you hold it anyway; the question is only where the connection originates.
- Admission webhooks the PROVIDER installs in tenant clusters: list validating/mutating webhook configurations;
  a `clientConfig.url` pointing into provider infrastructure is a lead (what it accepts, whether you can edit it).
- Honest privilege check: SelfSubjectRulesReview / SelfSubjectAccessReview, never a bare 200 on a list.
- Projected service-account tokens: decode `aud` and `exp` before claiming reuse.
