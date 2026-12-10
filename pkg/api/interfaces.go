package api

import (
	"context"
	"net"
	"net/netip"

	"sigs.k8s.io/kube-network-policies/pkg/network"
)

// PodInfoProvider defines an interface for components that can provide PodInfo.
type PodInfoProvider interface {
	GetPodInfoByIP(podIP string) (*PodInfo, bool)
}

// DomainResolver provides an interface for resolving domain names to IP addresses.
type DomainResolver interface {
	// ContainsIP reports whether a DNS answer resolved domain to ip. A new
	// connection matches while the TTL of the answer has not expired. An
	// established connection also matches an expired answer: the expiry of a
	// DNS record stops new connections to the IP and keeps the existing ones,
	// as NPEP-133 requires.
	ContainsIP(domain string, ip net.IP, established bool) bool
}

// SyncFunc is a callback function that an evaluator can invoke to trigger
// a dataplane reconciliation.
type SyncFunc func()

// Verdict represents the outcome of a packet evaluation.
type Verdict int

const (
	// VerdictAccept allows the packet. In a directional pipeline, this means
	// the packet is allowed for that stage.
	VerdictAccept Verdict = iota
	// VerdictDeny denies the packet. This is a final decision for that direction.
	VerdictDeny
	// VerdictNext continues to the next evaluator in the pipeline.
	VerdictNext
)

// String returns the verdict as a single lowercase word.
func (v Verdict) String() string {
	switch v {
	case VerdictAccept:
		return "accept"
	case VerdictDeny:
		return "deny"
	case VerdictNext:
		return "next"
	}
	return "unknown"
}

// PolicyEvaluator is the complete interface for a policy plugin.
// It is responsible for both evaluating packets against its policies and
// providing the necessary configuration to the dataplane.
type PolicyEvaluator interface {
	// Name returns the identifier for this evaluator.
	Name() string
	// Ready returns true if the evaluator is initialized and ready to work.
	Ready() bool

	// EvaluateIngress performs runtime packet evaluation on the path into the
	// Pod.
	//
	// srcPod can be nil if the source of the network traffic is not a
	// Kubernetes pod (e.g. external traffic).
	EvaluateIngress(ctx context.Context, p *network.Packet, srcPod, dstPod *PodInfo) (Verdict, error)

	// EvaluateEgress  performs runtime packet evaluation on the path coming out
	// from the Pod.
	//
	// dstPod can be nil if the destination of the network traffic is not a
	// Kubernetes pod (e.g., external traffic).
	EvaluateEgress(ctx context.Context, p *network.Packet, srcPod, dstPod *PodInfo) (Verdict, error)

	// SetDataplaneSyncCallback allows the dataplane to provide a callback function.
	// The evaluator MUST call this function whenever its state changes in a way
	// that requires the dataplane rules to be re-synced.
	SetDataplaneSyncCallback(syncFn SyncFunc)

	// ManagedIPs returns the set of Pod IPs that this policy evaluator manages.
	// The dataplane uses this to build optimized nftables sets.
	// It can also return 'divertAll = true' to signal that all traffic
	// must be sent to the nfqueue, disabling the IP set optimization.
	ManagedIPs(ctx context.Context) (ips []netip.Addr, divertAll bool, err error)
}

// AddIPsFunc adds IPs to the dataplane right away, without waiting for a
// sync.
type AddIPsFunc func(ctx context.Context, ips []netip.Addr)

// DataplaneIPsAdder is implemented by the evaluators that learn about the IPs
// of new Pods before their containers start, and need them in the dataplane
// before the next sync. It is optional, the dataplane registers its callback
// with the evaluators that implement it.
type DataplaneIPsAdder interface {
	// SetDataplaneAddIPsCallback allows the dataplane to provide a callback
	// function. The evaluator calls it synchronously with the IPs it starts
	// managing, and must return them from ManagedIPs before calling it.
	SetDataplaneAddIPsCallback(addFn AddIPsFunc)
}
