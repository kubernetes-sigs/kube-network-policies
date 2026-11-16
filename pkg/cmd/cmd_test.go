package cmd

import (
	"context"
	"net"
	"net/netip"
	"testing"

	nodeutil "k8s.io/component-helpers/node/util"

	"sigs.k8s.io/kube-network-policies/pkg/api"
	"sigs.k8s.io/kube-network-policies/pkg/network"
	"sigs.k8s.io/kube-network-policies/pkg/networkpolicy"
)

type stubPodInfoProvider struct {
	pods map[string]*api.PodInfo
}

func (s *stubPodInfoProvider) GetPodInfoByIP(ip string) (*api.PodInfo, bool) {
	pod, ok := s.pods[ip]
	return pod, ok
}

type stubPolicyEvaluator struct {
	egressRuns int
}

func (s *stubPolicyEvaluator) Name() string                          { return "stub" }
func (s *stubPolicyEvaluator) Ready() bool                           { return true }
func (s *stubPolicyEvaluator) SetDataplaneSyncCallback(api.SyncFunc) {}
func (s *stubPolicyEvaluator) ManagedIPs(context.Context) ([]netip.Addr, bool, error) {
	return nil, false, nil
}
func (s *stubPolicyEvaluator) EvaluateIngress(context.Context, *network.Packet, *api.PodInfo, *api.PodInfo) (api.Verdict, error) {
	return api.VerdictNext, nil
}
func (s *stubPolicyEvaluator) EvaluateEgress(context.Context, *network.Packet, *api.PodInfo, *api.PodInfo) (api.Verdict, error) {
	s.egressRuns++
	return api.VerdictDeny, nil
}

func TestConfigurePolicyEngine_SetNodeName(t *testing.T) {
	const (
		srcIP = "10.244.1.2"
		dstIP = "10.244.2.2"
	)

	localHost, err := nodeutil.GetHostname("")
	if err != nil {
		t.Fatalf("GetHostname(\"\") error = %v", err)
	}

	tests := []struct {
		name             string
		hostnameOverride string
		srcNode          string
		wantEgress       bool
		wantAllow        bool
	}{
		{
			name:             "override matches source pod node",
			hostnameOverride: "worker-1",
			srcNode:          "worker-1",
			wantEgress:       true,
			wantAllow:        false,
		},
		{
			name:             "override is normalized to lowercase",
			hostnameOverride: "Worker-1",
			srcNode:          "worker-1",
			wantEgress:       true,
			wantAllow:        false,
		},
		{
			name:             "override skips egress for pod on another node",
			hostnameOverride: "worker-1",
			srcNode:          "worker-2",
			wantEgress:       false,
			wantAllow:        true,
		},
		{
			name:             "default hostname evaluates egress for local pod",
			hostnameOverride: "",
			srcNode:          localHost,
			wantEgress:       true,
			wantAllow:        false,
		},
		{
			name:             "default hostname skips egress for remote pod",
			hostnameOverride: "",
			srcNode:          localHost + "-other",
			wantEgress:       false,
			wantAllow:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			eval := &stubPolicyEvaluator{}
			provider := &stubPodInfoProvider{
				pods: map[string]*api.PodInfo{
					srcIP: {
						Name:      "client",
						Namespace: &api.Namespace{Name: "dev"},
						Node:      &api.Node{Name: tt.srcNode},
					},
					dstIP: {
						Name:      "server",
						Namespace: &api.Namespace{Name: "prod"},
						Node:      &api.Node{Name: "worker-1"},
					},
				},
			}
			engine := networkpolicy.NewPolicyEngine(provider, []api.PolicyEvaluator{eval})

			opts := NewOptions()
			opts.HostnameOverride = tt.hostnameOverride
			opts.LogVerdicts = networkpolicy.VerdictLogNone
			configurePolicyEngine(ctx, engine, opts)

			packet := &network.Packet{SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP)}
			gotAllow, err := engine.EvaluatePacket(ctx, packet)
			if err != nil {
				t.Fatalf("EvaluatePacket() error = %v", err)
			}
			if gotAllow != tt.wantAllow {
				t.Errorf("EvaluatePacket() = %v, want %v", gotAllow, tt.wantAllow)
			}
			if got := eval.egressRuns > 0; got != tt.wantEgress {
				t.Errorf("egress pipeline ran = %v, want %v", got, tt.wantEgress)
			}
		})
	}
}
