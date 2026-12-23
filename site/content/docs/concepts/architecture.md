---
title: "Architecture Overview"
weight: 1
---

The `kube-network-policies` project is designed to enforce Kubernetes network policies by intercepting and evaluating network packets in userspace. This is achieved by using `NFQUEUE` to redirect packets to the controller, which then decides whether to allow or deny them based on a pipeline of policy evaluators.

## Packet Flow

The following diagram illustrates the flow of a network packet from the Linux kernel to the userspace controller and back:

```mermaid
graph TD
    Packet[Incoming/Outgoing Packet] --> Kernel[Linux Kernel]
    Kernel -->|nftables rule matches| NFQ[NFQUEUE]
    NFQ -->|Intercepted| Controller[Dataplane Controller]
    Controller -->|Evaluate packet| Engine[Policy Engine]
    Engine -->|Query Pod Info| PIP[Pod Info Provider]
    Engine -->|Process through| Pipeline[Policy Evaluators Pipeline]
    Pipeline -->|Verdict: Accept/Deny| Engine
    Engine -->|Send Verdict| Controller
    Controller -->|Set NFQ verdict| Kernel
    Kernel -->|Allow/Drop packet| Done[Done]
```

To avoid the performance penalty of sending all packets to userspace, the controller includes logic to only capture packets for pods that are targeted by at least one network policy.

## Key Components

The architecture consists of several key components working together:

```mermaid
graph LR
    Controller[Dataplane Controller] -->|Sends packets to| Engine[Policy Engine]
    Engine -->|Resolves IPs using| PIP[Pod Info Provider]
    Engine -->|Evaluates policies using| Evaluators[Policy Evaluators]
    Evaluators --> CNPAdmin["Cluster Network Policy (Admin Tier)"]
    Evaluators --> CNPBaseline["Cluster Network Policy (Baseline Tier)"]
    Evaluators --> NP[K8s Network Policy]
```

* **Dataplane Controller** (`dataplane/controller.go`): The main controller that sets up NFQUEUE, intercepts packets, and orchestrates the policy evaluation process. It creates the necessary nftables rules to redirect traffic.
* **Policy Engine** (`networkpolicy/engine.go`): Manages a pipeline of `PolicyEvaluator` plugins. The engine runs each packet through the egress and ingress pipelines and makes a final decision based on the verdicts returned by the evaluators. For cross-node pod-to-pod traffic, the egress policies of a pod are evaluated only on the node of the source pod, while the ingress policies of the destination pod are evaluated on the destination node (and also on the source node when the packet is queued there, dropping denied traffic before it leaves the node).
* **Pod Info Provider** (`podinfo/podinfo.go`): Provides an interface for retrieving pod information. It resolves a packet's IP address to a `PodInfo` object containing all necessary labels, namespaces, and node info.
* **Policy Evaluators**: Plugins implementing the `PolicyEvaluator` interface that contain the logic for a specific type of network policy.
