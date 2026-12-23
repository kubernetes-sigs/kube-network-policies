---
title: "Cluster Network Policy (CNP)"
weight: 3
---

Standard Kubernetes `NetworkPolicies` are namespace-scoped, which allows developers and namespace owners to control traffic inside their applications. However, cluster administrators often need cluster-wide rules to:
- Secure cluster endpoints (e.g., blocking traffic to metadata servers or internal cloud APIs).
- Enforce developer isolation by default.
- Set global baseline defaults that developers can override.

To solve this, `kube-network-policies` integrates with the official [Kubernetes Network Policy API](https://network-policy-api.sigs.k8s.io/) `ClusterNetworkPolicy` (CNP) resource, which expresses these cluster-wide rules at an `Admin` tier and a `Baseline` tier.

---

## API Versions Supported

### v1beta1
- **CRD:** `ClusterNetworkPolicy` (`policy.networking.k8s.io/v1beta1`) — storage version
- **Plugin:** `plugins/npa-v1beta1`
- **Binary Variant:** `kube-network-policies-npa-v1beta1` (default in `install-cnp.yaml` starting with `v1.2.0`)

### v1alpha2
- **CRD:** `ClusterNetworkPolicy` (`policy.networking.k8s.io/v1alpha2`) — serving version
- **Plugin:** `plugins/npa-v1alpha2`
- **Binary Variant:** `kube-network-policies-npa-v1alpha2` (backward-compatibility serving version)

Both versions share an identical schema and are evaluated the same way in the policy pipeline, using a unified `ClusterNetworkPolicy` resource to represent rules at different **Tiers**.

---

## Policy Pipeline Order

When a network packet enters the userspace policy engine, it is processed sequentially by a pipeline of `PolicyEvaluator` plugins. Evaluator priorities determine how rules are enforced:

```mermaid
graph TD
    Packet[Packet Intercepted] --> Logging[1. Logging Evaluator]
    Logging -->|Next| CNPAdmin["2. Cluster Network Policy (AdminTier)"]
    CNPAdmin -->|Verdict: Accept/Deny| Action1[Enforce & Exit]
    CNPAdmin -->|Next/Pass| NP[3. Standard Network Policy]
    NP -->|Verdict: Accept/Deny| Action2[Enforce & Exit]
    NP -->|Next/Pass| CNPBaseline["4. Cluster Network Policy (BaselineTier)"]
    CNPBaseline -->|Verdict: Accept/Deny| Action3[Enforce & Exit]
    CNPBaseline -->|Next/Pass| Default[5. Cluster Default: Allow]
```

1. **Logging Evaluator:** If `-v=4` is enabled, this logs the packet details first.
2. **Cluster Network Policy (`AdminTier`):** Administrator-defined guardrails. If a rule matches and its action is `Accept` or `Deny`, the packet is immediately resolved and no further policies are checked. If the action is `Pass` (or no rule matches), it goes to the next stage.
3. **Standard Network Policy:** Developer-defined namespace rules. If a policy selects the pod, the standard `NetworkPolicy` logic evaluates it (allowing or denying). If no policy selects the pod, it behaves as `Pass`.
4. **Cluster Network Policy (`BaselineTier`):** Default security postures defined by administrators. These rules are only evaluated if all preceding stages passed.

---

## Traffic Diversion (`divertAll = true`)

In standard mode, `kube-network-policies` optimizes performance by only intercepting packets for pods that are explicitly targeted by at least one active standard `NetworkPolicy` (the agent programs an optimized IP set in `nftables`).

However, when **Cluster Network Policies** (`AdminTier` and `BaselineTier`) are enabled, this optimization is disabled, and **all traffic** on the node is diverted to userspace (`divertAll = true`). This is because:
1. Admin-tier policies can target namespaces or pod groups dynamically across the entire cluster.
2. Baseline-tier policies must apply to *all* pods that don't have standard network policies targeting them.

To guarantee correctness, every packet must be evaluated by the userspace agent to check if an `AdminTier` or `BaselineTier` policy should accept or drop it.

---

## DNS & Domain Name Resolution

CNP allows creating rules that match against external **Domain Names** (e.g. `*.google.com`) instead of hardcoded IP addresses. Since the packet filtering engine works at the IP layers (IPv4/IPv6), the agent needs a way to match IPs to their domain names.

`kube-network-policies` implements this with an in-memory **DNS Domain Cache**:

```mermaid
sequenceDiagram
    participant Pod
    participant DNS as DNS Server (CoreDNS)
    participant Agent as KNP DNS Cache
    participant Kernel as Linux Kernel (nftables)

    Pod->>DNS: DNS Query (A / AAAA)
    DNS->>Pod: DNS Answer (IP resolved)
    Note over Kernel: nftables redirects DNS Answer to Agent
    Kernel->>Agent: Capture DNS UDP Port 53 Answer
    Agent->>Agent: Parse DNS Payload & cache Domain <-> IPs
    Agent->>Kernel: Release packet back to Pod
```

1. **Packet Redirection:** The agent sets up an `nftables` rule to capture all DNS UDP responses (source port 53) and redirects them to a secondary `nfqueue` (specifically, `nfqueue-id + 1`).
2. **Parsing DNS Answers:** The background `DomainCache` controller parses the captured DNS answer packet, reads the A and AAAA resource records, and stores the resolved IPs and the associated domain name in a radix tree.
3. **TTL Handling:** Cached IP-to-domain associations expire based on the TTL in the DNS answer (subject to a minimum timeout of 30 seconds and a maximum timeout of 300 seconds). The expiry only stops new connections to the IP: connections established while the answer was valid stay allowed, also when the strict mode re-evaluates them after a policy change, and the cache keeps an expired association while established connections use it.
4. **Policy Evaluation:** When a pod attempts to send traffic to an IP, the CNP egress evaluator queries the `DomainCache` to see if the destination IP matches any allowed domain names before making a verdict.
5. **Node Scope:** The cache is local to each node and only has the DNS answers that cross that node. For that reason the egress policies of a pod are evaluated only on the node of the pod. The node of the destination pod evaluates the ingress policies of the destination, not the egress policies of the source.
