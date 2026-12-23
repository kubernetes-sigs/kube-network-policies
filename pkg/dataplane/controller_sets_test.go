package dataplane

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/nftables"
	"golang.org/x/sys/unix"
	v1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"

	"sigs.k8s.io/kube-network-policies/pkg/api"
	"sigs.k8s.io/kube-network-policies/pkg/network"
	"sigs.k8s.io/kube-network-policies/pkg/networkpolicy"
	"sigs.k8s.io/kube-network-policies/pkg/podinfo"
	"sigs.k8s.io/kube-network-policies/pkg/runner"
)

type dynamicIPEvaluator struct {
	mu            sync.Mutex
	ips           []netip.Addr
	divertAll     bool
	failRemaining int
	calls         int
}

func (e *dynamicIPEvaluator) Name() string { return "dynamic" }
func (e *dynamicIPEvaluator) EvaluateIngress(context.Context, *network.Packet, *api.PodInfo, *api.PodInfo) (api.Verdict, error) {
	return api.VerdictNext, nil
}
func (e *dynamicIPEvaluator) EvaluateEgress(context.Context, *network.Packet, *api.PodInfo, *api.PodInfo) (api.Verdict, error) {
	return api.VerdictNext, nil
}
func (e *dynamicIPEvaluator) SetDataplaneSyncCallback(api.SyncFunc) {}
func (e *dynamicIPEvaluator) Ready() bool                           { return true }
func (e *dynamicIPEvaluator) ManagedIPs(context.Context) ([]netip.Addr, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls++
	if e.failRemaining > 0 {
		e.failRemaining--
		return nil, false, errors.New("transient managed IPs error")
	}
	return append([]netip.Addr(nil), e.ips...), e.divertAll, nil
}

func (e *dynamicIPEvaluator) setIPs(addrs ...string) {
	ips := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, netip.MustParseAddr(a))
	}
	e.mu.Lock()
	e.ips = ips
	e.mu.Unlock()
}

func (e *dynamicIPEvaluator) setDivertAll(v bool) {
	e.mu.Lock()
	e.divertAll = v
	e.mu.Unlock()
}

func (e *dynamicIPEvaluator) callCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

func setElements(t *testing.T, tableName, setName string) ([]string, bool) {
	t.Helper()
	nft, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Name: tableName, Family: nftables.TableFamilyINet}
	set, err := nft.GetSetByName(table, setName)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, false
		}
		t.Fatalf("getting set %s: %v", setName, err)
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

func expectSetElements(t *testing.T, tableName, setName string, want ...string) {
	t.Helper()
	got, ok := setElements(t, tableName, setName)
	if !ok {
		t.Fatalf("set %s does not exist", setName)
	}
	if !slices.Equal(got, want) {
		t.Errorf("set %s = %v, want %v", setName, got, want)
	}
}

func hasPostroutingChain(t *testing.T, tableName string) bool {
	t.Helper()
	nft, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	chains, err := nft.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		t.Fatalf("listing chains: %v", err)
	}
	for _, ch := range chains {
		if ch.Table != nil && ch.Table.Name == tableName && ch.Name == "postrouting" {
			return true
		}
	}
	return false
}

func TestController_RunRetriesInitialSync(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testController_RunRetriesInitialSync, syscall.CLONE_NEWNET)
}

func testController_RunRetriesInitialSync(t *testing.T) {
	factory := informers.NewSharedInformerFactory(fake.NewSimpleClientset(), 0)
	provider, err := podinfo.NewInformerProvider(factory.Core().V1().Pods(), factory.Core().V1().Namespaces(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// dynamicIPEvaluator never invokes syncCallback, so recovery proves
	// Controller.Run itself triggers syncRunner.Run() instead of waiting 1h.
	eval := &dynamicIPEvaluator{divertAll: true, failRemaining: 2}
	engine := networkpolicy.NewPolicyEngine(provider, []api.PolicyEvaluator{eval})
	cfg := Config{QueueID: 103, FailOpen: true, NFTableName: "test-retry-initial-sync"}
	c, err := NewController(engine, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.cleanNFTablesRules(context.Background())

	c.syncRunner = runner.NewBoundedFrequencyRunner(
		controllerName,
		func() error { return c.syncNFTablesRules(context.Background()) },
		10*time.Millisecond,
		10*time.Millisecond,
		time.Hour,
	)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.Run(ctx)
	}()
	exited := false
	defer func() {
		cancel()
		if !exited {
			if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Controller.Run() error = %v", err)
			}
		}
	}()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(2 * time.Second)
	for !hasPostroutingChain(t, cfg.NFTableName) {
		select {
		case err := <-errCh:
			exited = true
			t.Fatalf("Controller.Run() exited before initial sync succeeded: %v", err)
		case <-deadline:
			t.Fatalf("initial nftables rules were not written within timeout after transient failures")
		case <-ticker.C:
		}
	}

	c.syncMu.Lock()
	rulesSynced, divertAll := c.rulesSynced, c.divertAll
	c.syncMu.Unlock()
	if !rulesSynced || !divertAll {
		t.Errorf("got rulesSynced=%v divertAll=%v, want true, true", rulesSynced, divertAll)
	}
	if calls := eval.callCount(); calls < 3 {
		t.Errorf("ManagedIPs calls = %d, want >= 3", calls)
	}
}

func TestController_SyncPodIPSets(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testController_SyncPodIPSets, syscall.CLONE_NEWNET)
}

func testController_SyncPodIPSets(t *testing.T) {
	factory := informers.NewSharedInformerFactory(fake.NewSimpleClientset(), 0)
	provider, err := podinfo.NewInformerProvider(factory.Core().V1().Pods(), factory.Core().V1().Namespaces(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	eval := &dynamicIPEvaluator{ips: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}
	engine := networkpolicy.NewPolicyEngine(provider, []api.PolicyEvaluator{eval})
	cfg := Config{QueueID: 102, FailOpen: true, NFTableName: "test-sync-pod-ip-sets"}
	c, err := NewController(engine, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	defer c.cleanNFTablesRules(ctx)

	// 1. Before initial rule sync, SyncPodIPSets is a no-op and does not query ManagedIPs.
	if err := c.SyncPodIPSets(ctx); err != nil {
		t.Fatalf("SyncPodIPSets before initial sync error = %v", err)
	}
	if hasPostroutingChain(t, cfg.NFTableName) {
		t.Fatalf("table %s created before initial rule sync", cfg.NFTableName)
	}
	if calls := eval.callCount(); calls != 0 {
		t.Fatalf("ManagedIPs called %d times before initial sync, want 0", calls)
	}

	// 2. Initial rule sync creates sets and populates them atomically.
	if err := c.syncNFTablesRules(ctx); err != nil {
		t.Fatalf("syncNFTablesRules() error = %v", err)
	}
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.1")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet)
	handlesBefore := chainHandles(t, cfg.NFTableName)

	// 3. SyncPodIPSets replaces set elements without recreating chains and unmaps IPv4-mapped IPv6.
	eval.setIPs("10.0.0.1", "::ffff:10.0.0.2", "fd00::2")
	if err := c.SyncPodIPSets(ctx); err != nil {
		t.Fatalf("SyncPodIPSets() error = %v", err)
	}
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.1", "10.0.0.2")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet, "fd00::2")

	eval.setIPs("10.0.0.2", "fd00::3")
	if err := c.SyncPodIPSets(ctx); err != nil {
		t.Fatalf("SyncPodIPSets() error = %v", err)
	}
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.2")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet, "fd00::3")

	if diff := cmp.Diff(handlesBefore, chainHandles(t, cfg.NFTableName)); diff != "" {
		t.Errorf("SyncPodIPSets altered table or chain handles (-before +after):\n%s", diff)
	}

	// 4. External set drift (missing or stale elements) is healed with unchanged desired IPs.
	nft, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	v4Set, v6Set := c.podIPSets()
	nft.FlushSet(v4Set)
	if err := nft.SetAddElements(v6Set, []nftables.SetElement{{Key: netip.MustParseAddr("fd00::99").AsSlice()}}); err != nil {
		t.Fatalf("adding stale element: %v", err)
	}
	if err := nft.Flush(); err != nil {
		t.Fatalf("injecting set drift: %v", err)
	}
	if err := c.SyncPodIPSets(ctx); err != nil {
		t.Fatalf("SyncPodIPSets() after drift error = %v", err)
	}
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.2")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet, "fd00::3")

	// 5. External table wipe triggers full atomic recovery of sets and chains.
	c.cleanNFTablesRules(ctx)
	eval.setIPs("10.0.0.4")
	if err := c.SyncPodIPSets(ctx); err != nil {
		t.Fatalf("SyncPodIPSets() after table wipe error = %v", err)
	}
	if !hasPostroutingChain(t, cfg.NFTableName) {
		t.Fatalf("postrouting chain not restored after table wipe")
	}
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.4")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet)

	// 6. Switching to divertAll removes both sets; subsequent SyncPodIPSets is a no-op.
	eval.setDivertAll(true)
	if err := c.SyncPodIPSets(ctx); err != nil {
		t.Fatalf("SyncPodIPSets(divertAll=true) error = %v", err)
	}
	for _, setName := range []string{podV4IPsSet, podV6IPsSet} {
		if got, ok := setElements(t, cfg.NFTableName, setName); ok {
			t.Errorf("set %s still exists with divertAll=true: %v", setName, got)
		}
	}
	eval.setIPs("10.0.0.5")
	if err := c.SyncPodIPSets(ctx); err != nil {
		t.Fatalf("SyncPodIPSets while divertAll=true error = %v", err)
	}
	for _, setName := range []string{podV4IPsSet, podV6IPsSet} {
		if got, ok := setElements(t, cfg.NFTableName, setName); ok {
			t.Errorf("set %s recreated while divertAll=true: %v", setName, got)
		}
	}

	// 7. Shutdown with FailOpen=false deletes the table and blocks subsequent syncs from recreating it.
	eval.setDivertAll(false)
	if err := c.syncNFTablesRules(ctx); err != nil {
		t.Fatalf("syncNFTablesRules(divertAll=false) error = %v", err)
	}
	c.config.FailOpen = false
	c.Shutdown(ctx)
	if hasPostroutingChain(t, cfg.NFTableName) {
		t.Fatalf("table %s still exists after FailOpen=false Shutdown", cfg.NFTableName)
	}
	if err := c.SyncPodIPSets(ctx); err != nil {
		t.Fatalf("SyncPodIPSets after Shutdown error = %v", err)
	}
	if err := c.syncNFTablesRules(ctx); err != nil {
		t.Fatalf("syncNFTablesRules after Shutdown error = %v", err)
	}
	if hasPostroutingChain(t, cfg.NFTableName) {
		t.Fatalf("table %s recreated after Shutdown", cfg.NFTableName)
	}
}

type fakeLocalResolver struct {
	mu       sync.Mutex
	pods     []*api.PodInfo
	onChange func(context.Context)
}

func (f *fakeLocalResolver) LookupPod(ip string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.pods {
		if slices.Contains(p.IPs, ip) {
			return p.UID, true
		}
	}
	return "", false
}

func (f *fakeLocalResolver) GetPodInfoByIP(ip string) (*api.PodInfo, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.pods {
		if slices.Contains(p.IPs, ip) {
			return p, true
		}
	}
	return nil, false
}

func (f *fakeLocalResolver) ListPods() []*api.PodInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*api.PodInfo(nil), f.pods...)
}

func (f *fakeLocalResolver) SetOnChange(fn func(context.Context)) {
	f.mu.Lock()
	f.onChange = fn
	f.mu.Unlock()
}

func (f *fakeLocalResolver) startPod(ctx context.Context, name, uid string, labels map[string]string, ips ...string) {
	pod := &api.PodInfo{
		Name:      name,
		Namespace: &api.Namespace{Name: "default"},
		Node:      &api.Node{Name: "testnode"},
		UID:       uid,
		Labels:    labels,
		IPs:       ips,
	}
	f.mu.Lock()
	f.pods = append(f.pods, pod)
	cb := f.onChange
	f.mu.Unlock()
	if cb != nil {
		cb(ctx)
	}
}

func (f *fakeLocalResolver) stopPod(ctx context.Context, uid string) {
	f.mu.Lock()
	var removed bool
	f.pods = slices.DeleteFunc(f.pods, func(p *api.PodInfo) bool {
		if p.UID == uid {
			removed = true
			return true
		}
		return false
	})
	cb := f.onChange
	f.mu.Unlock()
	if removed && cb != nil {
		cb(ctx)
	}
}

func TestController_LocalPodInformer(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testController_LocalPodInformer, syscall.CLONE_NEWNET)
}

func testController_LocalPodInformer(t *testing.T) {
	factory := informers.NewSharedInformerFactory(fake.NewSimpleClientset(), 0)
	basePodInformer := factory.Core().V1().Pods()
	nsInformer := factory.Core().V1().Namespaces()
	npInformer := factory.Networking().V1().NetworkPolicies()

	if err := npInformer.Informer().GetStore().Add(&networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "select-managed", Namespace: "default"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "managed"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}); err != nil {
		t.Fatal(err)
	}

	managed := map[string]string{"app": "managed"}
	unmanaged := map[string]string{"app": "other"}

	pendingPod := &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pending", Namespace: "default", UID: types.UID("uid-pending"), Labels: managed},
		Spec:       v1.PodSpec{NodeName: "testnode"},
		Status:     v1.PodStatus{Phase: v1.PodPending},
	}
	staleManaged := &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "stale-managed", Namespace: "default", UID: types.UID("uid-stale-managed"), Labels: managed},
		Spec:       v1.PodSpec{NodeName: "testnode"},
		Status:     v1.PodStatus{Phase: v1.PodRunning, PodIP: "10.0.0.50", PodIPs: []v1.PodIP{{IP: "10.0.0.50"}}},
	}
	for _, p := range []*v1.Pod{pendingPod, staleManaged} {
		if err := basePodInformer.Informer().GetIndexer().Add(p); err != nil {
			t.Fatal(err)
		}
	}

	local := &fakeLocalResolver{}
	localPodInformer, err := podinfo.NewLocalPodInformer(basePodInformer, local)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := podinfo.NewInformerProvider(basePodInformer, nsInformer, nil, local, nil)
	if err != nil {
		t.Fatal(err)
	}
	eval := networkpolicy.NewStandardNetworkPolicy("testnode", nsInformer, localPodInformer, npInformer)
	engine := networkpolicy.NewPolicyEngine(provider, []api.PolicyEvaluator{eval})
	cfg := Config{QueueID: 102, FailOpen: true, NFTableName: "test-local-pod-informer"}
	c, err := NewController(engine, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	defer c.cleanNFTablesRules(ctx)

	local.SetOnChange(func(syncCtx context.Context) {
		if err := c.SyncPodIPSets(syncCtx); err != nil {
			t.Errorf("SyncPodIPSets() error = %v", err)
		}
	})

	// 1. Pre-existing local sandbox and cached managed pod are picked up on initial sync.
	local.startPod(ctx, "pre", "uid-pre", managed, "10.0.0.1")
	if err := c.syncNFTablesRules(ctx); err != nil {
		t.Fatalf("syncNFTablesRules() error = %v", err)
	}
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.1", "10.0.0.50")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet)
	handlesBefore := chainHandles(t, cfg.NFTableName)

	// 2. Pending informer pod and brand-new dual-stack pod enter sets immediately without mutating cache.
	local.startPod(ctx, "pending", "uid-pending", managed, "10.0.0.2")
	local.startPod(ctx, "brandnew", "uid-new", managed, "10.0.0.3", "fd00::3")
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.50")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet, "fd00::3")
	if len(pendingPod.Status.PodIPs) != 0 {
		t.Errorf("cached pendingPod was mutated: %v", pendingPod.Status.PodIPs)
	}
	if diff := cmp.Diff(handlesBefore, chainHandles(t, cfg.NFTableName)); diff != "" {
		t.Errorf("set update altered table or chain handles (-before +after):\n%s", diff)
	}

	// 3. Unmanaged pod never enters sets, and taking over a stale managed pod's IP removes it immediately.
	local.startPod(ctx, "other", "uid-other", unmanaged, "10.0.0.50", "10.0.0.99", "fd00::99")
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.1", "10.0.0.2", "10.0.0.3")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet, "fd00::3")

	// 4. Stopping sandboxes removes their IPs immediately.
	local.stopPod(ctx, "uid-pre")
	local.stopPod(ctx, "uid-pending")
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.3")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet, "fd00::3")

	// 5. External table wipe recovers both sets and postrouting chain synchronously on next start.
	c.cleanNFTablesRules(ctx)
	local.startPod(ctx, "recover", "uid-recover", managed, "10.0.0.4")
	if !hasPostroutingChain(t, cfg.NFTableName) {
		t.Fatalf("postrouting chain not restored after table wipe")
	}
	expectSetElements(t, cfg.NFTableName, podV4IPsSet, "10.0.0.3", "10.0.0.4")
	expectSetElements(t, cfg.NFTableName, podV6IPsSet, "fd00::3")
}
