package dataplane

import (
	"context"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"github.com/google/nftables"

	"sigs.k8s.io/kube-network-policies/pkg/api"
)

// fakeAdder is an evaluator that adds the IPs of new pods to the dataplane
// right away, like the NRI resolver.
type fakeAdder struct {
	mockPolicyEvaluator
	add api.AddIPsFunc
}

func (f *fakeAdder) SetDataplaneAddIPsCallback(addFn api.AddIPsFunc) {
	f.add = addFn
}

// start simulates the runtime starting a sandbox with the IPs.
func (f *fakeAdder) start(ctx context.Context, ips ...string) {
	var addrs []netip.Addr
	for _, ip := range ips {
		addrs = append(addrs, netip.MustParseAddr(ip))
	}
	f.ips = append(f.ips, addrs...)
	f.add(ctx, addrs)
}

// setElements returns the sorted elements of a set of the table, or false if
// the set does not exist.
func setElements(t *testing.T, tableName, setName string) ([]string, bool) {
	t.Helper()
	nft, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Name: tableName, Family: nftables.TableFamilyINet}
	set, err := nft.GetSetByName(table, setName)
	if err != nil {
		return nil, false
	}
	elements, err := nft.GetSetElements(set)
	if err != nil {
		t.Fatalf("listing set %s: %v", setName, err)
	}
	var out []string
	for _, e := range elements {
		addr, ok := netip.AddrFromSlice(e.Key)
		if !ok {
			t.Fatalf("invalid element %v in set %s", e.Key, setName)
		}
		out = append(out, addr.String())
	}
	slices.Sort(out)
	return out, true
}

func TestNetworkPolicies_AddPodIPs(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testNetworkPolicies_AddPodIPs, syscall.CLONE_NEWNET)
}

// The IPs an evaluator adds are in the pod IP sets right away, without
// waiting for a sync, and syncs keep them while it manages them.
func testNetworkPolicies_AddPodIPs(t *testing.T) {
	config := Config{
		QueueID:     102,
		FailOpen:    true,
		NFTableName: "test-pending",
	}
	if err := config.Defaults(); err != nil {
		t.Fatal(err)
	}
	evaluator := &mockPolicyEvaluator{
		name:    "test-evaluator",
		ips:     []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		isReady: true,
	}
	source := &fakeAdder{mockPolicyEvaluator: mockPolicyEvaluator{name: "test-adder", isReady: true}}
	c := newTestController(config, []api.PolicyEvaluator{evaluator, source})
	ctx := context.Background()
	defer c.cleanNFTablesRules(ctx)

	expect := func(set string, want ...string) {
		t.Helper()
		got, ok := setElements(t, config.NFTableName, set)
		if !ok {
			t.Fatalf("set %s does not exist", set)
		}
		if !slices.Equal(got, want) {
			t.Errorf("set %s = %v, want %v", set, got, want)
		}
	}
	sync := func() {
		t.Helper()
		if err := c.syncNFTablesRules(ctx); err != nil {
			t.Fatalf("syncNFTablesRules() error = %v", err)
		}
	}

	// Before the first sync there are no sets, the first sync picks it up.
	source.start(ctx, "10.0.0.2")
	sync()
	expect(podV4IPsSet, "10.0.0.1", "10.0.0.2")
	expect(podV6IPsSet)

	// A new pod is added right away, without a sync.
	source.start(ctx, "10.0.0.3", "fd00::3")
	expect(podV4IPsSet, "10.0.0.1", "10.0.0.2", "10.0.0.3")
	expect(podV6IPsSet, "fd00::3")

	// An IP that is already in the set, pending and managed by an evaluator.
	source.start(ctx, "10.0.0.1")
	expect(podV4IPsSet, "10.0.0.1", "10.0.0.2", "10.0.0.3")
	sync()
	expect(podV4IPsSet, "10.0.0.1", "10.0.0.2", "10.0.0.3")
	expect(podV6IPsSet, "fd00::3")

	// Once the evaluator does not manage them any more the sync removes them.
	source.ips = nil
	sync()
	expect(podV4IPsSet, "10.0.0.1")
	expect(podV6IPsSet)

	// With all the traffic diverted there are no sets to add to.
	evaluator.divertAll = true
	sync()
	source.start(ctx, "10.0.0.4")
	if got, ok := setElements(t, config.NFTableName, podV4IPsSet); ok {
		t.Errorf("set %s exists with all the traffic diverted: %v", podV4IPsSet, got)
	}

	// And back, the pending IP is picked up by the sync.
	evaluator.divertAll = false
	sync()
	expect(podV4IPsSet, "10.0.0.1", "10.0.0.4")
}
