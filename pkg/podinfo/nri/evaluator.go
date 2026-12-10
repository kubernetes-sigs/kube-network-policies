package nri

import (
	"context"

	"sigs.k8s.io/kube-network-policies/pkg/api"
	"sigs.k8s.io/kube-network-policies/pkg/network"
)

// The resolver is a policy evaluator only to tell the dataplane which IPs to
// process, see ManagedIPs, it never decides about a packet.

// Name implements api.PolicyEvaluator.
func (p *NRIResolver) Name() string {
	return "NRIResolver"
}

// Ready implements api.PolicyEvaluator.
func (p *NRIResolver) Ready() bool {
	return true
}

// EvaluateIngress implements api.PolicyEvaluator.
func (p *NRIResolver) EvaluateIngress(context.Context, *network.Packet, *api.PodInfo, *api.PodInfo) (api.Verdict, error) {
	return api.VerdictNext, nil
}

// EvaluateEgress implements api.PolicyEvaluator.
func (p *NRIResolver) EvaluateEgress(context.Context, *network.Packet, *api.PodInfo, *api.PodInfo) (api.Verdict, error) {
	return api.VerdictNext, nil
}

// SetDataplaneSyncCallback implements api.PolicyEvaluator. The IPs of a new
// sandbox are added with the callback of api.DataplaneIPsAdder instead, the
// IPs that are not pending any more are removed by the next sync.
func (p *NRIResolver) SetDataplaneSyncCallback(api.SyncFunc) {}
