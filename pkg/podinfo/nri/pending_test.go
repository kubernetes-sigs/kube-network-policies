//go:build linux

package nri

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	nriapi "github.com/containerd/nri/pkg/api"
)

// fakeAPIResolver is the apiserver view of the pod IPs, it maps IPs to pod UIDs.
type fakeAPIResolver map[string]string

func (f fakeAPIResolver) LookupPod(ip string) (string, bool) {
	uid, ok := f[ip]
	return uid, ok
}

func sortedStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	slices.Sort(out)
	return out
}

func expectManagedIPs(t *testing.T, resolver *NRIResolver, want ...string) {
	t.Helper()
	ips, divertAll, err := resolver.ManagedIPs(context.Background())
	if err != nil || divertAll {
		t.Fatalf("ManagedIPs() divertAll=%v err=%v", divertAll, err)
	}
	if got := sortedStrings(ips); !slices.Equal(got, want) {
		t.Errorf("ManagedIPs() = %v, want %v", got, want)
	}
}

// The IPs of a new sandbox are added to the dataplane while RunPodSandbox
// runs, before the runtime starts its containers, and they are managed until
// the apiserver reports them for the pod.
func TestNRIResolver_PendingIPs(t *testing.T) {
	ctx := context.Background()
	apiResolver := fakeAPIResolver{}
	resolver := newTestResolver()
	resolver.apiResolver = apiResolver
	var added []netip.Addr
	resolver.SetDataplaneAddIPsCallback(func(ctx context.Context, ips []netip.Addr) {
		// The dataplane can read the managed IPs, the resolver lock is not held.
		_, _, _ = resolver.ManagedIPs(ctx)
		added = append(added, ips...)
	})

	pod := makeNRIPod("ns1", "pod1", []string{"10.0.0.1", "fd00::1"})
	if err := resolver.RunPodSandbox(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if got := sortedStrings(added); !slices.Equal(got, []string{"10.0.0.1", "fd00::1"}) {
		t.Errorf("added %v, want the IPs of the sandbox", got)
	}
	expectManagedIPs(t, resolver, "10.0.0.1", "fd00::1")

	// An IP reported for another pod, e.g. a previous one, is still pending.
	apiResolver["10.0.0.1"] = "other-uid"
	expectManagedIPs(t, resolver, "10.0.0.1", "fd00::1")

	// The apiserver reports one family first.
	apiResolver["10.0.0.1"] = pod.GetUid()
	expectManagedIPs(t, resolver, "fd00::1")

	apiResolver["fd00::1"] = pod.GetUid()
	expectManagedIPs(t, resolver)

	// A stopped sandbox is not pending any more.
	pod2 := makeNRIPod("ns1", "pod2", []string{"10.0.0.2"})
	if err := resolver.RunPodSandbox(ctx, pod2); err != nil {
		t.Fatal(err)
	}
	expectManagedIPs(t, resolver, "10.0.0.2")
	if err := resolver.StopPodSandbox(ctx, pod2); err != nil {
		t.Fatal(err)
	}
	expectManagedIPs(t, resolver)

	// Host network sandboxes have no network namespace of their own, the
	// node traffic must not be added.
	added = nil
	hostPod := makeNRISandbox("host", "kube-system", "host", "", []string{"192.168.0.10"})
	if err := resolver.RunPodSandbox(ctx, hostPod); err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 {
		t.Errorf("added %v for a host network sandbox", added)
	}
}

// Sandboxes that started while the plugin was disconnected are added when it
// synchronizes.
func TestNRIResolver_PendingIPsSynchronize(t *testing.T) {
	ctx := context.Background()
	pod := makeNRIPod("ns1", "pod1", []string{"10.0.0.1"})
	reported := makeNRIPod("ns1", "pod2", []string{"10.0.0.2"})
	resolver := newTestResolver()
	resolver.apiResolver = fakeAPIResolver{"10.0.0.2": reported.GetUid()}
	var added []netip.Addr
	resolver.SetDataplaneAddIPsCallback(func(_ context.Context, ips []netip.Addr) { added = append(added, ips...) })

	if _, err := resolver.Synchronize(ctx, []*nriapi.PodSandbox{pod, reported}, nil); err != nil {
		t.Fatal(err)
	}
	if got := sortedStrings(added); !slices.Equal(got, []string{"10.0.0.1"}) {
		t.Errorf("added %v, want [10.0.0.1]", got)
	}
}

// Without the apiserver view the resolver manages no IPs.
func TestNRIResolver_PendingIPsDisabled(t *testing.T) {
	ctx := context.Background()
	resolver := newTestResolver()
	called := false
	resolver.SetDataplaneAddIPsCallback(func(context.Context, []netip.Addr) { called = true })
	if err := resolver.RunPodSandbox(ctx, makeNRIPod("ns1", "pod1", []string{"10.0.0.1"})); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("IPs added without the apiserver view")
	}
	expectManagedIPs(t, resolver)
}
