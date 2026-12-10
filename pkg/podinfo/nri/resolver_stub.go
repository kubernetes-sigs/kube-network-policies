//go:build !linux

package nri

import (
	"context"
	"errors"
	"net/netip"

	coreinformers "k8s.io/client-go/informers/core/v1"
	"sigs.k8s.io/kube-network-policies/pkg/api"
	"sigs.k8s.io/kube-network-policies/pkg/podinfo"
)

var _ podinfo.IPResolver = &NRIResolver{}
var _ api.PodInfoProvider = &NRIResolver{}
var _ api.PolicyEvaluator = &NRIResolver{}

// NRIResolver is a stub implementation of the NRI-based resolver for non-Linux platforms.
type NRIResolver struct{}

// NewNRIResolver returns an error on non-Linux platforms.
func NewNRIResolver(ctx context.Context, nodeName string, namespaceInformer coreinformers.NamespaceInformer, apiResolver podinfo.IPResolver) (*NRIResolver, error) {
	return nil, errors.New("NRI resolver is only supported on Linux")
}

// LookupPod always returns false on non-Linux platforms.
func (p *NRIResolver) LookupPod(ip string) (string, bool) {
	return "", false
}

// GetPodInfoByIP always returns false on non-Linux platforms.
func (p *NRIResolver) GetPodInfoByIP(ip string) (*api.PodInfo, bool) {
	return nil, false
}

// ManagedIPs returns no IPs on non-Linux platforms.
func (p *NRIResolver) ManagedIPs(ctx context.Context) ([]netip.Addr, bool, error) {
	return nil, false, nil
}
