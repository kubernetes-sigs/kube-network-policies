package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/kube-network-policies/pkg/api"
	"sigs.k8s.io/kube-network-policies/pkg/network"
	"sigs.k8s.io/kube-network-policies/pkg/networkpolicy"
	"sigs.k8s.io/kube-network-policies/pkg/podinfo"
	"sigs.k8s.io/kube-network-policies/pkg/runner"
)

var (
	usernsEnabled bool
	checkUserns   sync.Once
)

// mockPolicyEvaluator is a mock implementation of the PolicyEvaluator interface for testing.
type mockPolicyEvaluator struct {
	name           string
	ips            []netip.Addr
	divertAll      bool
	isReady        bool
	readyFunc      func() bool
	sync           api.SyncFunc
	evaluateEgress func(context.Context, *network.Packet, *api.PodInfo, *api.PodInfo) (api.Verdict, error)
}

func (m *mockPolicyEvaluator) Name() string { return m.name }
func (m *mockPolicyEvaluator) EvaluateIngress(context.Context, *network.Packet, *api.PodInfo, *api.PodInfo) (api.Verdict, error) {
	return api.VerdictNext, nil
}
func (m *mockPolicyEvaluator) EvaluateEgress(ctx context.Context, p *network.Packet, src, dst *api.PodInfo) (api.Verdict, error) {
	if m.evaluateEgress != nil {
		return m.evaluateEgress(ctx, p, src, dst)
	}
	return api.VerdictNext, nil
}
func (m *mockPolicyEvaluator) SetDataplaneSyncCallback(syncFn api.SyncFunc) {
	m.sync = syncFn
}
func (m *mockPolicyEvaluator) Ready() bool {
	if m.readyFunc != nil {
		return m.readyFunc()
	}
	return m.isReady
}
func (m *mockPolicyEvaluator) ManagedIPs(context.Context) ([]netip.Addr, bool, error) {
	return m.ips, m.divertAll, nil
}

// newTestController creates a controller instance for testing with mock evaluators.
func newTestController(config Config, evaluators []api.PolicyEvaluator) *Controller {
	client := fake.NewSimpleClientset()
	informersFactory := informers.NewSharedInformerFactory(client, 0)
	podInformer := informersFactory.Core().V1().Pods()
	nsInfomer := informersFactory.Core().V1().Namespaces()

	// PodInfoProvider is needed by the engine, but our mock evaluators don't use it.
	podInfoProvider, err := podinfo.NewInformerProvider(podInformer, nsInfomer, nil, nil, nil)
	if err != nil {
		panic(err)
	}
	engine := networkpolicy.NewPolicyEngine(podInfoProvider, evaluators)

	// We can't use the real NewController because it creates a real BoundedFrequencyRunner
	// which we can't easily control in a test. We create the controller directly and
	// set a mock runner.
	controller := &Controller{
		config:       config,
		policyEngine: engine,
	}
	// The sync function for the mock runner just calls the sync function directly.
	controller.syncRunner = runner.NewBoundedFrequencyRunner(
		"test-runner",
		func() error { return controller.syncNFTablesRules(context.Background()) },
		1*time.Millisecond, 1*time.Millisecond, 10*time.Second)
	engine.SetDataplaneSyncCallbacks(controller.syncRunner.Run)

	return controller
}

func TestConfig_Defaults(t *testing.T) {
	tests := []struct {
		name     string
		config   Config
		expected Config
	}{
		{
			name:   "empty",
			config: Config{},
			expected: Config{
				FailOpen:            false,
				QueueID:             100,
				NetfilterBug1766Fix: false,
				NFTableName:         "kube-network-policies",
				CTLabelAccept:       100,
			},
		}, {
			name: "queue id",
			config: Config{
				QueueID: 99,
			},
			expected: Config{
				FailOpen:            false,
				QueueID:             99,
				NetfilterBug1766Fix: false,
				NFTableName:         "kube-network-policies",
				CTLabelAccept:       100,
			},
		}, {
			name: "table name",
			config: Config{
				QueueID:     99,
				NFTableName: "kindnet-network-policies",
			},
			expected: Config{
				FailOpen:            false,
				QueueID:             99,
				NetfilterBug1766Fix: false,
				NFTableName:         "kindnet-network-policies",
				CTLabelAccept:       100,
			},
		}, {
			name: "ct label",
			config: Config{
				QueueID:       99,
				NFTableName:   "kindnet-network-policies",
				CTLabelAccept: 101,
			},
			expected: Config{
				FailOpen:            false,
				QueueID:             99,
				NetfilterBug1766Fix: false,
				NFTableName:         "kindnet-network-policies",
				CTLabelAccept:       101,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := tt.config
			if err := c.Defaults(); err != nil {
				t.Errorf("Config.Defaults() error = %v", err)
			}

			if diff := cmp.Diff(tt.expected, c, cmpopts.EquateComparable(Config{})); diff != "" {
				t.Errorf("Config.Defaults() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// execInUserns calls the go test binary again for the same test inside a user namespace where the
// current user is the only one mapped, and it is mapped to root inside the userns. This gives us
// permissions to create network namespaces and iptables rules without running as root on the host.
// This must be only top-level statement in the test function. Do not nest this.
// It will slightly defect the test log output as the test is entered twice
//
// extraCloneflags can be used to request additional namespace types, e.g.
// syscall.CLONE_NEWNET to also create a network namespace in the same clone.
func execInUserns(t *testing.T, f func(t *testing.T), extraCloneflags ...uintptr) {
	const subprocessEnvKey = `GO_SUBPROCESS_KEY`
	if testIDString, ok := os.LookupEnv(subprocessEnvKey); ok && testIDString == "1" {
		t.Run(`subprocess`, f)
		return
	}

	cmd := exec.Command(os.Args[0])
	cmd.Args = []string{os.Args[0], "-test.run=" + t.Name() + "$", "-test.v=true"}
	for _, arg := range os.Args {
		if strings.HasPrefix(arg, `-test.testlogfile=`) {
			cmd.Args = append(cmd.Args, arg)
		}
	}
	cmd.Env = append(os.Environ(),
		subprocessEnvKey+"=1",
	)
	// Include sbin in PATH, as some commands are not found otherwise.
	cmd.Env = append(cmd.Env, "PATH=/usr/local/sbin:/usr/sbin::/sbin:"+os.Getenv("PATH"))
	cmd.Stdin = os.Stdin

	cloneflags := uintptr(syscall.CLONE_NEWUSER)
	for _, f := range extraCloneflags {
		cloneflags |= f
	}
	// Map ourselves to root inside the userns.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  cloneflags,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}

	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
}

func unpriviledUserns() bool {
	checkUserns.Do(func() {
		cmd := exec.Command("sleep", "1")

		// Map ourselves to root inside the userns.
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		if err := cmd.Start(); err != nil {
			// TODO: we can think userns is not supported if the "sleep" binary is not
			// present. This is unlikely, we can do tricks like use /proc/self/exe as
			// the binary to execute and ptrace, so it is never executed, but this seems
			// good enough for the tests.
			return
		}
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()

		usernsEnabled = true
		return
	})

	return usernsEnabled
}

func TestNetworkPolicies_SyncRules(t *testing.T) {
	if unpriviledUserns() {
		execInUserns(t, testNetworkPolicies_SyncRules)
		return
	}
	if os.Getuid() != 0 {
		t.Skip("Test requires root privileges or unprivileged user namespaces")
	}
	testNetworkPolicies_SyncRules(t)
}

func testNetworkPolicies_SyncRules(t *testing.T) {
	tests := []struct {
		name             string
		config           Config
		evaluators       []api.PolicyEvaluator
		expectedNftables string
	}{
		{
			name: "default with pod IPs",
			config: Config{
				NetfilterBug1766Fix: true,
				QueueID:             102,
				FailOpen:            true,
				NFTableName:         "kube-network-policies",
			},
			evaluators: []api.PolicyEvaluator{
				&mockPolicyEvaluator{
					name: "test-evaluator",
					ips: []netip.Addr{
						netip.MustParseAddr("10.0.0.1"),
						netip.MustParseAddr("fd00::1"),
					},
					isReady: true,
				},
			},
			expectedNftables: `
table inet kube-network-policies {
	set podips-v4 {
		type ipv4_addr
		elements = { 10.0.0.1 }
	}

	set podips-v6 {
		type ipv6_addr
		elements = { fd00::1 }
	}

	chain postrouting {
		type filter hook postrouting priority srcnat - 5; policy accept;
		udp dport 53 accept
		icmpv6 type nd-router-solicit accept
		icmpv6 type nd-router-advert accept
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		icmpv6 type nd-redirect accept
		meta skuid 0 ct direction original ct label set 28 counter packets 0 bytes 0 accept
		meta skuid 0 counter packets 0 bytes 0 accept
		ct state related ct direction reply counter packets 0 bytes 0 accept
		ct label 28 ct state established,related counter packets 0 bytes 0 accept
		ip saddr @podips-v4 queue flags bypass to 102
		ip daddr @podips-v4 queue flags bypass to 102
		ip6 saddr @podips-v6 queue flags bypass to 102
		ip6 daddr @podips-v6 queue flags bypass to 102
	}

	chain input {
		type filter hook input priority srcnat + 1; policy accept;
		iifname "lo" accept
		ip saddr @podips-v4 ct state new queue flags bypass to 102
		ip6 saddr @podips-v6 ct state new queue flags bypass to 102
	}

	chain prerouting {
		type filter hook prerouting priority dstnat + 5; policy accept;
		meta l4proto != udp accept
		udp dport != 53 accept
		ip saddr @podips-v4 queue flags bypass to 102
		ip daddr @podips-v4 queue flags bypass to 102
		ip6 saddr @podips-v6 queue flags bypass to 102
		ip6 daddr @podips-v6 queue flags bypass to 102
	}

	chain ct-labels {
		ct label set 28
	}
}
`,
		},
		{
			name: "divert all traffic",
			config: Config{
				NetfilterBug1766Fix: true,
				QueueID:             102,
				NFTableName:         "kube-network-policies",
				FailOpen:            false,
			},
			evaluators: []api.PolicyEvaluator{
				&mockPolicyEvaluator{
					name:      "divert-all-evaluator",
					divertAll: true,
					isReady:   true,
				},
			},
			expectedNftables: `
table inet kube-network-policies {
	chain postrouting {
		type filter hook postrouting priority srcnat - 5; policy accept;
		udp dport 53 accept
		icmpv6 type nd-router-solicit accept
		icmpv6 type nd-router-advert accept
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		icmpv6 type nd-redirect accept
		meta skuid 0 ct direction original ct label set 28 counter packets 0 bytes 0 accept
		meta skuid 0 counter packets 0 bytes 0 accept
		ct state related ct direction reply counter packets 0 bytes 0 accept
		ct label 28 ct state established,related counter packets 0 bytes 0 accept
		queue to 102
	}
	chain input {
		type filter hook input priority srcnat + 1; policy accept;
		iifname "lo" accept
		ct state new queue to 102
	}
	chain prerouting {
		type filter hook prerouting priority dstnat + 5; policy accept;
		meta l4proto != udp accept
		udp dport != 53 accept
		queue to 102
	}
	chain ct-labels {
		ct label set 28
	}
}
`,
		},
		{
			name: "mixed evaluators where one requests divert all",
			config: Config{
				QueueID:     102,
				NFTableName: "kube-network-policies",
			},
			evaluators: []api.PolicyEvaluator{
				&mockPolicyEvaluator{
					name:    "ip-evaluator",
					ips:     []netip.Addr{netip.MustParseAddr("10.0.0.1")},
					isReady: true,
				},
				&mockPolicyEvaluator{
					name:      "divert-all-evaluator",
					divertAll: true,
					isReady:   true,
				},
			},
			expectedNftables: `
table inet kube-network-policies {
	chain postrouting {
		type filter hook postrouting priority srcnat - 5; policy accept;
		icmpv6 type nd-router-solicit accept
		icmpv6 type nd-router-advert accept
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		icmpv6 type nd-redirect accept
		meta skuid 0 ct direction original ct label set 28 counter packets 0 bytes 0 accept
		meta skuid 0 counter packets 0 bytes 0 accept
		ct state related ct direction reply counter packets 0 bytes 0 accept
		ct label 28 ct state established,related counter packets 0 bytes 0 accept
		queue to 102
	}
	chain input {
		type filter hook input priority srcnat + 1; policy accept;
		iifname "lo" accept
		ct state new queue to 102
	}
	chain ct-labels {
		ct label set 28
	}
}
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			origns, err := netns.Get()
			if err != nil {
				t.Fatal(err)
			}
			defer origns.Close()

			newns, err := netns.New()
			if err != nil {
				t.Fatal(err)
			}
			defer newns.Close()

			if err := tt.config.Defaults(); err != nil {
				t.Fatalf("Defaults() error = %v", err)
			}

			ma := newTestController(tt.config, tt.evaluators)
			if !ma.policyEngine.Ready() {
				t.Fatalf("Policy engine is not ready")
			}

			if err := ma.syncNFTablesRules(context.Background()); err != nil {
				t.Fatalf("SyncRules() error = %v", err)
			}

			cmd := exec.Command("nft", "list", "table", "inet", ma.config.NFTableName)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("nft list table error = %v, output: %s", err, string(out))
			}
			got := string(out)
			if !compareMultilineStringsIgnoreIndentation(got, tt.expectedNftables) {
				t.Errorf("nftables rules mismatch (-got +want):\n%s", cmp.Diff(strings.TrimSpace(tt.expectedNftables), strings.TrimSpace(got)))
			}
			ma.cleanNFTablesRules(context.Background())
			netns.Set(origns)
		})
	}
}

func compareMultilineStringsIgnoreIndentation(str1, str2 string) bool {
	// Remove all indentation from both strings
	re := regexp.MustCompile(`(?m)^\s+`)
	str1 = re.ReplaceAllString(str1, "")
	str2 = re.ReplaceAllString(str2, "")

	return str1 == str2
}

// waitForController blocks until the controller is actively intercepting
// packets. It repeatedly tries to connect to a port. Before nftables rules are
// in place, the kernel immediately replies with RST. Once nfqueue intercepts
// the SYN and the evaluator denies it, the packet is dropped and Dial times out
// instead. That signals readiness.
func waitForController(t *testing.T, probeAddr string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		_, err := net.DialTimeout("tcp", probeAddr, 100*time.Millisecond)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return // SYN was dropped. Controller is ready.
		}
	}
	t.Fatal("controller is not ready")
}

// tcpServer starts a TCP server on loopback that sends each received message
// on the returned channel. The listener is closed when the test ends.
func tcpServer(t *testing.T, address string) (received <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	ch := make(chan string, 256)
	go func() {
		<-t.Context().Done()
		ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 256)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				ch <- string(buf[:n])
			}()
		}
	}()
	return ch
}

// tcpSend connects to addr over TCP, writes msg, and closes the connection.
func tcpSend(t *testing.T, addr, msg string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", addr, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("failed to write %q: %v", msg, err)
	}
}

// TestController_Run exercises the full dataplane path: nftables rule sync,
// nfqueue packet interception, verdict processing, and packet delivery.
// It verifies that Controller.Run correctly receives and processes packets
// through the nfqueue netlink socket.
func TestController_Run(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testController_Run, syscall.CLONE_NEWNET)
}

func testController_Run(t *testing.T) {
	// lo starts DOWN in a new netns (created via CLONE_NEWNET).
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("failed to bring lo up: %v: %s", err, out)
	}

	// probePort is denied by the evaluator so we can detect when the controller
	// is active: Dial to this port times out once SYNs are being dropped.
	const probePort = 54321

	evaluators := []api.PolicyEvaluator{
		&mockPolicyEvaluator{
			name:      "test-policy-evaluator",
			divertAll: true,
			isReady:   true,
			evaluateEgress: func(_ context.Context, p *network.Packet, _, _ *api.PodInfo) (api.Verdict, error) {
				if p.DstPort == probePort {
					return api.VerdictDeny, nil
				}
				return api.VerdictAccept, nil
			},
		},
	}

	config := Config{
		QueueID:     200,
		FailOpen:    false,
		NFTableName: "test-controller-run",
		// With skipSkuidBypass the "meta skuid 0 accept" rule is absent,
		// so all new traffic enters the nfqueue.
		skipSkuidBypass: true,
	}

	controller := newTestController(config, evaluators)

	errCh := make(chan error, 1)
	go func() {
		errCh <- controller.Run(t.Context())
	}()

	// Wait for nftables/nfqueue to be active by probing a denied port.
	waitForController(t, fmt.Sprintf("127.0.0.1:%d", probePort))

	testAddr := fmt.Sprintf("127.0.0.1:%d", 12345)
	received := tcpServer(t, testAddr)

	const want = "test-message"
	tcpSend(t, testAddr, want)

	select {
	case got := <-received:
		if diff := cmp.Diff(want, got); diff != "" {
			t.Fatalf("received message mismatch (-want +got):\n%s", diff)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for message from TCP server")
	}
}

// TestController_ResyncKeepsQueuedPackets holds a packet in the nfqueue while
// the nftables rules are resynced and checks that it is still delivered once
// the verdict is emitted. Deleting a base chain unregisters its netfilter hook
// and the kernel then drops every packet waiting in any nfqueue of the network
// namespace, so a resync must not recreate the table or its base chains.
// Regression test for https://github.com/kubernetes-sigs/kube-network-policies/issues/402
func TestController_ResyncKeepsQueuedPackets(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testController_ResyncKeepsQueuedPackets, syscall.CLONE_NEWNET)
}

func testController_ResyncKeepsQueuedPackets(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("failed to bring lo up: %v: %s", err, out)
	}

	const (
		probePort = 54321
		udpPort   = 12346
	)

	// The evaluator signals on queued when the UDP packet reaches it and then
	// blocks until release is closed, so the packet waits in the queue for its
	// verdict while the test resyncs the rules.
	queued := make(chan struct{}, 1)
	release := make(chan struct{})
	evaluators := []api.PolicyEvaluator{
		&mockPolicyEvaluator{
			name:      "test-policy-evaluator",
			divertAll: true,
			isReady:   true,
			evaluateEgress: func(_ context.Context, p *network.Packet, _, _ *api.PodInfo) (api.Verdict, error) {
				switch p.DstPort {
				case probePort:
					return api.VerdictDeny, nil
				case udpPort:
					select {
					case queued <- struct{}{}:
					default:
					}
					<-release
				}
				return api.VerdictAccept, nil
			},
		},
	}

	config := Config{
		QueueID:         201,
		FailOpen:        false,
		NFTableName:     "test-controller-resync",
		skipSkuidBypass: true,
	}
	controller := newTestController(config, evaluators)
	go func() { _ = controller.Run(t.Context()) }()
	waitForController(t, fmt.Sprintf("127.0.0.1:%d", probePort))

	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}

	select {
	case <-queued:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the packet to reach the nfqueue")
	}

	// The packet is waiting for its verdict. Resync the rules over the existing table.
	if err := controller.syncNFTablesRules(context.Background()); err != nil {
		t.Fatalf("syncNFTablesRules() error = %v", err)
	}
	close(release)

	buf := make([]byte, 64)
	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.ReadFrom(buf); err != nil {
		t.Fatalf("the packet queued during the resync was not delivered: %v", err)
	}
}

// chainHandles maps the table and each of its chains to their kernel handle as
// printed by "nft -a". Chain handles are a per table counter, so a recreated
// table gets the same chain handles again and the table handle is needed too.
func chainHandles(t *testing.T, table string) map[string]string {
	t.Helper()
	out, err := exec.Command("nft", "-a", "list", "table", "inet", table).CombinedOutput()
	if err != nil {
		t.Fatalf("nft -a list table error = %v, output: %s", err, string(out))
	}
	handles := map[string]string{}
	for _, m := range chainHandleRE.FindAllStringSubmatch(string(out), -1) {
		handles[m[1]+" "+m[2]] = m[3]
	}
	return handles
}

var chainHandleRE = regexp.MustCompile(`(table inet|chain) (\S+) \{ # handle (\d+)`)

// TestNetworkPolicies_Resync checks that syncing over an existing table keeps
// its base chains, so their netfilter hooks stay registered, and still ends in
// the same ruleset as a sync on a clean table when the configuration changes.
func TestNetworkPolicies_Resync(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testNetworkPolicies_Resync, syscall.CLONE_NEWNET)
}

func testNetworkPolicies_Resync(t *testing.T) {
	config := Config{
		NetfilterBug1766Fix: true,
		QueueID:             102,
		FailOpen:            true,
		NFTableName:         "test-resync",
	}
	if err := config.Defaults(); err != nil {
		t.Fatalf("Defaults() error = %v", err)
	}
	evaluator := &mockPolicyEvaluator{
		name:    "test-evaluator",
		ips:     []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")},
		isReady: true,
	}
	c := newTestController(config, []api.PolicyEvaluator{evaluator})
	ctx := context.Background()

	sync := func() string {
		t.Helper()
		if err := c.syncNFTablesRules(ctx); err != nil {
			t.Fatalf("syncNFTablesRules() error = %v", err)
		}
		out, err := exec.Command("nft", "list", "table", "inet", config.NFTableName).CombinedOutput()
		if err != nil {
			t.Fatalf("nft list table error = %v, output: %s", err, string(out))
		}
		return string(out)
	}

	sync()
	before := chainHandles(t, config.NFTableName)
	if len(before) != 5 {
		t.Fatalf("expected the table and the postrouting, input, prerouting and ct-labels chains, got %v", before)
	}

	steps := []struct {
		name   string
		change func()
	}{
		{name: "same configuration", change: func() {}},
		{name: "new pod IPs", change: func() {
			evaluator.ips = []netip.Addr{netip.MustParseAddr("10.0.0.2")}
		}},
		{name: "divert all traffic", change: func() { evaluator.divertAll = true }},
		{name: "pod IPs again", change: func() {
			evaluator.divertAll = false
			evaluator.ips = []netip.Addr{netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("fd00::3")}
		}},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			step.change()
			got := sync()

			after := chainHandles(t, config.NFTableName)
			if diff := cmp.Diff(before, after); diff != "" {
				t.Errorf("base chains were recreated, which unregisters their hooks (-before +after):\n%s", diff)
			}

			// A sync on a clean table is the reference for this configuration.
			c.cleanNFTablesRules(ctx)
			want := sync()
			if !compareMultilineStringsIgnoreIndentation(got, want) {
				t.Errorf("resync differs from a clean sync (-resync +clean):\n%s", cmp.Diff(strings.TrimSpace(got), strings.TrimSpace(want)))
			}
			before = chainHandles(t, config.NFTableName)
		})
	}
	c.cleanNFTablesRules(ctx)
}

// TestNetworkPolicies_RecreateOnlyWhenRejected checks when a sync over a table
// left by a previous version recreates it: only when the kernel rejects the
// in-place update because a base chain or a set has another definition. A
// table that matches, or differs in what the kernel updates in place, is kept.
func TestNetworkPolicies_RecreateOnlyWhenRejected(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testNetworkPolicies_RecreateOnlyWhenRejected, syscall.CLONE_NEWNET)
}

func testNetworkPolicies_RecreateOnlyWhenRejected(t *testing.T) {
	config := Config{
		NetfilterBug1766Fix: true,
		QueueID:             102,
		NFTableName:         "test-recreate",
	}
	if err := config.Defaults(); err != nil {
		t.Fatalf("Defaults() error = %v", err)
	}
	evaluator := &mockPolicyEvaluator{
		name:    "test-evaluator",
		ips:     []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		isReady: true,
	}
	c := newTestController(config, []api.PolicyEvaluator{evaluator})
	ctx := context.Background()
	defer c.cleanNFTablesRules(ctx)

	// leftover writes the table as a previous version could have left it. The
	// objects in override replace the ones with the same name, or are added.
	leftover := func(t *testing.T, override map[string]string) {
		t.Helper()
		objects := []struct{ name, definition string }{
			{"postrouting", `chain postrouting { type filter hook postrouting priority srcnat - 5; policy accept; counter; }`},
			{"input", `chain input { type filter hook input priority srcnat + 1; policy accept; }`},
			{"prerouting", `chain prerouting { type filter hook prerouting priority dstnat + 5; policy accept; }`},
			{podV4IPsSet, `set podips-v4 { type ipv4_addr; elements = { 192.0.2.1 } }`},
			{podV6IPsSet, `set podips-v6 { type ipv6_addr; }`},
		}
		var b strings.Builder
		fmt.Fprintf(&b, "flush ruleset\ntable inet %s {\n", config.NFTableName)
		for _, o := range objects {
			if definition, ok := override[o.name]; ok {
				b.WriteString(definition)
				delete(override, o.name)
			} else {
				b.WriteString(o.definition)
			}
			b.WriteString("\n")
		}
		for _, definition := range override {
			b.WriteString(definition + "\n")
		}
		b.WriteString("}\n")
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(b.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -f: %v: %s\n%s", err, out, b.String())
		}
	}

	tests := []struct {
		name      string
		override  map[string]string
		recreate  bool
		divertAll bool
	}{
		{name: "same layout"},
		{name: "divert all deletes the leftover sets in place", divertAll: true},
		{name: "divert all over a base chain that has to be recreated", recreate: true, divertAll: true, override: map[string]string{
			"postrouting": `chain postrouting { type filter hook postrouting priority filter; }`}},
		{name: "chain policy differs, updated in place", override: map[string]string{
			"input": `chain input { type filter hook input priority srcnat + 1; policy drop; }`}},
		{name: "stale regular chain and set are kept", override: map[string]string{
			"old": `chain old { }`, "oldset": `set oldset { type ipv4_addr; }`}},
		{name: "base chain priority differs", recreate: true, override: map[string]string{
			"postrouting": `chain postrouting { type filter hook postrouting priority filter; }`}},
		{name: "base chain hook differs", recreate: true, override: map[string]string{
			"postrouting": `chain postrouting { type filter hook output priority 95; }`}},
		{name: "base chain type differs", recreate: true, override: map[string]string{
			"postrouting": `chain postrouting { type nat hook postrouting priority srcnat - 5; }`}},
		{name: "base chain exists as regular chain", recreate: true, override: map[string]string{
			"postrouting": `chain postrouting { }`}},
		{name: "set key type differs", recreate: true, override: map[string]string{
			podV4IPsSet: `set podips-v4 { type ipv6_addr; }`}},
		{name: "set flags differ", recreate: true, override: map[string]string{
			podV4IPsSet: `set podips-v4 { type ipv4_addr; flags interval; }`}},
		{name: "set exists as map", recreate: true, override: map[string]string{
			podV4IPsSet: `map podips-v4 { type ipv4_addr : verdict; }`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			evaluator.divertAll = tt.divertAll
			leftover(t, tt.override)
			before := chainHandles(t, config.NFTableName)

			if err := c.syncNFTablesRules(ctx); err != nil {
				t.Fatalf("syncNFTablesRules() error = %v", err)
			}
			after := chainHandles(t, config.NFTableName)
			table := "table inet " + config.NFTableName
			if recreated := before[table] != after[table]; recreated != tt.recreate {
				t.Errorf("table recreated = %v, want %v (handles before %v, after %v)", recreated, tt.recreate, before, after)
			}
			if !tt.recreate {
				for _, chain := range []string{"chain postrouting", "chain input", "chain prerouting"} {
					if before[chain] != after[chain] {
						t.Errorf("%s was recreated (handle %s, then %s)", chain, before[chain], after[chain])
					}
				}
			}

			// Whatever the path, the result is the ruleset of a clean sync,
			// except for stale objects the in-place sync does not remove.
			got := listTable(t, config.NFTableName)
			c.cleanNFTablesRules(ctx)
			if err := c.syncNFTablesRules(ctx); err != nil {
				t.Fatalf("clean syncNFTablesRules() error = %v", err)
			}
			want := listTable(t, config.NFTableName)
			if !strings.Contains(tt.name, "stale") && !compareMultilineStringsIgnoreIndentation(got, want) {
				t.Errorf("sync over the leftover table differs from a clean sync (-clean +leftover):\n%s", cmp.Diff(want, got))
			}
			if strings.Contains(got, "192.0.2.1") {
				t.Errorf("set elements of the leftover table were kept:\n%s", got)
			}

			// The next sync is in place again.
			before = chainHandles(t, config.NFTableName)
			if err := c.syncNFTablesRules(ctx); err != nil {
				t.Fatalf("second syncNFTablesRules() error = %v", err)
			}
			if diff := cmp.Diff(before, chainHandles(t, config.NFTableName)); diff != "" {
				t.Errorf("second sync recreated the table or its chains (-first +second):\n%s", diff)
			}
		})
	}
}

// listTable returns the table as nft prints it.
func listTable(t *testing.T, table string) string {
	t.Helper()
	out, err := exec.Command("nft", "list", "table", "inet", table).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list table error = %v, output: %s", err, string(out))
	}
	return string(out)
}

// TestNetworkPolicies_RejectedSyncKeepsTable checks the safety net of the
// retry: when the kernel rejects a sync for a reason a recreate does not fix,
// the recreate is rejected as well and nothing is applied. The table keeps its
// base chains and their hooks, and the packets waiting in the queue are not
// dropped, however many times the sync is retried.
//
// Another process owns a table with our name: the kernel returns EPERM to
// every operation on it from another socket, in place or recreate.
func TestNetworkPolicies_RejectedSyncKeepsTable(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testNetworkPolicies_RejectedSyncKeepsTable, syscall.CLONE_NEWNET)
}

func testNetworkPolicies_RejectedSyncKeepsTable(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("failed to bring lo up: %v: %s", err, out)
	}
	const (
		probePort = 54321
		udpPort   = 12346
		queueID   = 201
		tableName = "test-rejected"
	)

	// An owner table lives as long as the netlink socket that created it, so
	// keep an nft process running with its stdin open. Its postrouting chain
	// sends the packets to the queue the controller is going to open.
	owner := exec.Command("nft", "-i")
	stdin, err := owner.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	owner.Stderr = os.Stderr
	if err := owner.Start(); err != nil {
		t.Fatalf("nft -i: %v", err)
	}
	t.Cleanup(func() {
		stdin.Close()
		_ = owner.Wait()
	})
	_, err = fmt.Fprintf(stdin, "add table inet %[1]s { flags owner; }\n"+
		"add chain inet %[1]s postrouting { type filter hook postrouting priority srcnat - 5; }\n"+
		"add rule inet %[1]s postrouting queue num %[2]d\n", tableName, queueID)
	if err != nil {
		t.Fatal(err)
	}
	var owned map[string]string
	for deadline := time.Now().Add(5 * time.Second); len(owned) != 2 && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		out, err := exec.Command("nft", "-a", "list", "table", "inet", tableName).Output()
		if err != nil {
			continue
		}
		owned = map[string]string{}
		for _, m := range chainHandleRE.FindAllStringSubmatch(string(out), -1) {
			owned[m[1]+" "+m[2]] = m[3]
		}
	}
	if len(owned) != 2 {
		t.Fatalf("the owner table was not created: %v", owned)
	}

	var probes atomic.Int32
	queued := make(chan struct{}, 1)
	release := make(chan struct{})
	evaluator := &mockPolicyEvaluator{
		name:      "test-policy-evaluator",
		divertAll: true,
		isReady:   true,
		evaluateEgress: func(_ context.Context, p *network.Packet, _, _ *api.PodInfo) (api.Verdict, error) {
			switch p.DstPort {
			case probePort:
				probes.Add(1)
				return api.VerdictDeny, nil
			case udpPort:
				select {
				case queued <- struct{}{}:
				default:
				}
				<-release
			}
			return api.VerdictAccept, nil
		},
	}
	config := Config{
		QueueID:         queueID,
		FailOpen:        false,
		NFTableName:     tableName,
		skipSkuidBypass: true,
	}
	controller := newTestController(config, []api.PolicyEvaluator{evaluator})
	// The initial sync fails, Run logs it and opens the queue anyway.
	go func() { _ = controller.Run(t.Context()) }()
	// The owner's queue rule has no bypass flag, so packets time out even before
	// the controller binds the queue. Wait until a probe packet actually reaches
	// the evaluator so we know the queue is open.
	for deadline := time.Now().Add(5 * time.Second); probes.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("controller is not ready: no probe packet reached the evaluator")
		}
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", probePort), 100*time.Millisecond); err == nil {
			c.Close()
		}
	}

	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-queued:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the packet to reach the nfqueue")
	}

	// The packet is waiting for its verdict. Every sync is rejected twice, in
	// place and recreating the table, and must leave the table untouched.
	for i := 0; i < 3; i++ {
		err := controller.syncNFTablesRules(context.Background())
		if !errors.Is(err, unix.EPERM) {
			t.Fatalf("syncNFTablesRules() %d error = %v, want EPERM", i, err)
		}
	}
	if diff := cmp.Diff(owned, chainHandles(t, tableName)); diff != "" {
		t.Errorf("rejected syncs changed the table or its chains (-before +after):\n%s", diff)
	}

	close(release)
	buf := make([]byte, 64)
	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.ReadFrom(buf); err != nil {
		t.Fatalf("the packet queued during the rejected syncs was not delivered: %v", err)
	}
}

func TestController_ExistingConnections(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testController_ExistingConnections, syscall.CLONE_NEWNET)
}

func testController_ExistingConnections(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("failed to bring lo up: %v: %s", err, out)
	}

	// Ensure conntrack is active in the netns before our agent starts, just like
	// on a Kubernetes node where kube-proxy/CNI already uses conntrack (without ct labels).
	if out, err := exec.Command("nft", "add table inet pre_existing; add chain inet pre_existing c { type filter hook output priority 0; ct state new counter; }").CombinedOutput(); err != nil {
		t.Fatalf("failed to enable conntrack in netns: %v: %s", err, out)
	}

	const (
		probePort   = 54321
		allowedPort = 12345
		deniedPort  = 12346
	)

	listenOnPort := func(t *testing.T, port int) net.Listener {
		t.Helper()
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("failed to listen on %s: %v", addr, err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}

	startConn := func(t *testing.T, ln net.Listener) (net.Conn, net.Conn) {
		t.Helper()
		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}()

		clientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("failed to dial %s: %v", ln.Addr(), err)
		}
		t.Cleanup(func() { clientConn.Close() })

		select {
		case serverConn := <-accepted:
			t.Cleanup(func() { serverConn.Close() })
			return clientConn, serverConn
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for server accept on %s", ln.Addr())
			return nil, nil
		}
	}

	allowedLn := listenOnPort(t, allowedPort)
	deniedLn := listenOnPort(t, deniedPort)

	// Establish connections BEFORE the controller starts and before its nftables rules exist:
	// 1. connServerFirst: server will push data first after controller starts (e.g. API server watch).
	// 2. connClientFirst: client will send request and read reply after controller starts (e.g. DB pool).
	// 3. connLateIsolated: pod is initially not in @podips-v4, then becomes isolated later.
	// 4. connDenied: connection whose original direction is denied by policy.
	clientServerFirst, serverServerFirst := startConn(t, allowedLn)
	clientClientFirst, serverClientFirst := startConn(t, allowedLn)
	clientLateIsolated, serverLateIsolated := startConn(t, allowedLn)
	clientDenied, serverDenied := startConn(t, deniedLn)

	// The evaluator sees every queued packet in the original direction of
	// its connection, record them by the client port with the connection
	// state the dataplane attached to them.
	type evaluation struct {
		dstPort     int
		established bool
	}
	var evaluatedMu sync.Mutex
	evaluated := map[int][]evaluation{}
	evaluationsOf := func(conn net.Conn) []evaluation {
		evaluatedMu.Lock()
		defer evaluatedMu.Unlock()
		return append([]evaluation(nil), evaluated[conn.LocalAddr().(*net.TCPAddr).Port]...)
	}

	// Policy allows connections initiated toward allowedPort (client -> server:12345),
	// and denies everything else (including replies server:12345 -> client:ephemeral
	// if they were mistakenly evaluated in the reply packet's direction, as well as
	// connections initiated toward deniedPort).
	var denyAll atomic.Bool
	var isolatePod atomic.Bool
	evaluator := &mockPolicyEvaluator{
		name:      "test-policy-evaluator",
		divertAll: false,
		// Initially only 127.0.0.2 is in @podips-v4 so we can probe controller
		// readiness while 127.0.0.1 remains unisolated.
		ips:     []netip.Addr{netip.MustParseAddr("127.0.0.2")},
		isReady: true,
		evaluateEgress: func(_ context.Context, p *network.Packet, _, _ *api.PodInfo) (api.Verdict, error) {
			evaluatedMu.Lock()
			evaluated[p.SrcPort] = append(evaluated[p.SrcPort], evaluation{dstPort: p.DstPort, established: p.Established})
			evaluatedMu.Unlock()
			if denyAll.Load() {
				return api.VerdictDeny, nil
			}
			if p.DstPort == allowedPort {
				return api.VerdictAccept, nil
			}
			return api.VerdictDeny, nil
		},
	}

	config := Config{
		QueueID:         202,
		FailOpen:        false,
		StrictMode:      true,
		NFTableName:     "test-existing-conns",
		skipSkuidBypass: true,
	}
	if err := config.Defaults(); err != nil {
		t.Fatalf("Defaults() error = %v", err)
	}

	controller := newTestController(config, []api.PolicyEvaluator{evaluator})
	controller.connRunner = runner.NewBoundedFrequencyRunner(
		"test-conn-runner",
		func() error {
			if isolatePod.Load() {
				return controller.firewallEnforcer(context.Background())
			}
			return nil
		},
		1*time.Millisecond, 1*time.Millisecond, 10*time.Second)

	go func() {
		_ = controller.Run(t.Context())
	}()

	waitForController(t, fmt.Sprintf("127.0.0.2:%d", probePort))

	// While 127.0.0.1 is not yet isolated, traffic on connLateIsolated flows
	// through the active nftables table without matching @podips-v4.
	if err := clientLateIsolated.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := serverLateIsolated.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := serverLateIsolated.Write([]byte("before-isolation")); err != nil {
		t.Fatalf("serverLateIsolated write failed: %v", err)
	}
	buf := make([]byte, 64)
	n, err := clientLateIsolated.Read(buf)
	if err != nil || string(buf[:n]) != "before-isolation" {
		t.Fatalf("clientLateIsolated read = %q, %v; want %q", string(buf[:n]), err, "before-isolation")
	}

	// Now isolate 127.0.0.1 and resync rules + run firewallEnforcer.
	evaluator.ips = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}
	isolatePod.Store(true)
	if err := controller.syncNFTablesRules(context.Background()); err != nil {
		t.Fatalf("syncNFTablesRules() error = %v", err)
	}
	waitForController(t, fmt.Sprintf("127.0.0.1:%d", probePort))

	// firewallEnforcer must not fail with ENOSPC on pre-existing connections.
	if err := controller.firewallEnforcer(context.Background()); err != nil {
		t.Fatalf("firewallEnforcer() error = %v", err)
	}

	// 1. Server sends data first on a pre-existing connection (watch event in reply direction).
	if err := clientServerFirst.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := serverServerFirst.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := serverServerFirst.Write([]byte("watch-event")); err != nil {
		t.Fatalf("serverServerFirst write failed: %v", err)
	}
	n, err = clientServerFirst.Read(buf)
	if err != nil || string(buf[:n]) != "watch-event" {
		t.Fatalf("clientServerFirst read reply = %q, %v; want %q", string(buf[:n]), err, "watch-event")
	}

	// 2. Client sends request on a pre-existing connection, then server replies.
	if err := clientClientFirst.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := serverClientFirst.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := clientClientFirst.Write([]byte("ping")); err != nil {
		t.Fatalf("clientClientFirst write failed: %v", err)
	}
	n, err = serverClientFirst.Read(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("serverClientFirst read = %q, %v; want %q", string(buf[:n]), err, "ping")
	}
	if _, err := serverClientFirst.Write([]byte("pong")); err != nil {
		t.Fatalf("serverClientFirst write failed: %v", err)
	}
	n, err = clientClientFirst.Read(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("clientClientFirst read reply = %q, %v; want %q", string(buf[:n]), err, "pong")
	}

	// 3. Connection on pod that became isolated after startup keeps receiving replies.
	if _, err := serverLateIsolated.Write([]byte("after-isolation")); err != nil {
		t.Fatalf("serverLateIsolated write after isolation failed: %v", err)
	}
	n, err = clientLateIsolated.Read(buf)
	if err != nil || string(buf[:n]) != "after-isolation" {
		t.Fatalf("clientLateIsolated read after isolation = %q, %v; want %q", string(buf[:n]), err, "after-isolation")
	}

	// 4. Disallowed pre-existing connection is blocked in both original and reply directions.
	if err := clientDenied.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := serverDenied.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := serverDenied.Write([]byte("denied-reply")); err != nil {
		t.Fatalf("serverDenied write failed: %v", err)
	}
	if _, err := clientDenied.Read(buf); err == nil {
		t.Fatalf("expected read on denied pre-existing connection (reply direction) to time out, but succeeded")
	}
	if err := clientDenied.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := serverDenied.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := clientDenied.Write([]byte("denied-orig")); err != nil {
		t.Fatalf("clientDenied write failed: %v", err)
	}
	if _, err := serverDenied.Read(buf); err == nil {
		t.Fatalf("expected read on denied pre-existing connection (original direction) to time out, but succeeded")
	}

	// The packets of the pre-existing connections belong to established
	// connections, the dataplane tells the policy engine so a domainNames
	// peer can keep matching them after the DNS answer expired.
	// https://github.com/kubernetes-sigs/kube-network-policies/issues/439
	for name, conn := range map[string]net.Conn{"clientServerFirst": clientServerFirst, "clientClientFirst": clientClientFirst, "clientDenied": clientDenied} {
		evaluations := evaluationsOf(conn)
		if len(evaluations) == 0 {
			t.Fatalf("no packet of the pre-existing connection %s was evaluated", name)
		}
		for _, e := range evaluations {
			if !e.established {
				t.Errorf("packet of the pre-existing connection %s evaluated with Established=false, want true", name)
			}
		}
	}

	// 5. Connections created once the ct label extension is active have their
	// accept label cleared by firewallEnforcer when denied and re-evaluated by nfqueue when allowed.
	clientPost, serverPost := startConn(t, allowedLn)
	if err := clientPost.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := serverPost.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := clientPost.Write([]byte("hello")); err != nil {
		t.Fatalf("clientPost write failed: %v", err)
	}
	n, err = serverPost.Read(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("serverPost read = %q, %v; want %q", string(buf[:n]), err, "hello")
	}

	// Deny all ports, run firewallEnforcer to clear the accept label, then re-allow
	// allowedPort so the next reply packet is re-evaluated in nfqueue using the original direction.
	denyAll.Store(true)
	if err := controller.firewallEnforcer(context.Background()); err != nil {
		t.Fatalf("firewallEnforcer() on deny error = %v", err)
	}

	denyAll.Store(false)

	if _, err := serverPost.Write([]byte("world")); err != nil {
		t.Fatalf("serverPost write failed: %v", err)
	}
	n, err = clientPost.Read(buf)
	if err != nil || string(buf[:n]) != "world" {
		t.Fatalf("clientPost read after re-allow = %q, %v; want %q", string(buf[:n]), err, "world")
	}

	// The SYN opened the connection and the reply after the label was cleared
	// belongs to the established connection.
	evaluations := evaluationsOf(clientPost)
	if len(evaluations) < 2 {
		t.Fatalf("clientPost evaluations = %+v, want the SYN and the re-evaluated reply", evaluations)
	}
	if evaluations[0].established {
		t.Errorf("the SYN of clientPost was evaluated with Established=true, want false")
	}
	if last := evaluations[len(evaluations)-1]; !last.established {
		t.Errorf("the reply of clientPost after the label was cleared was evaluated with Established=false, want true")
	}
}

func TestController_NodeInitiatedConnectionClose(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testController_NodeInitiatedConnectionClose, syscall.CLONE_NEWNET)
}

func testController_NodeInitiatedConnectionClose(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("failed to bring lo up: %v: %s", err, out)
	}

	var queuedPackets atomic.Int32
	evaluator := &mockPolicyEvaluator{
		name:      "deny-all-evaluator",
		divertAll: true,
		isReady:   true,
		evaluateEgress: func(_ context.Context, _ *network.Packet, _, _ *api.PodInfo) (api.Verdict, error) {
			queuedPackets.Add(1)
			return api.VerdictDeny, nil
		},
	}

	config := Config{
		QueueID:     203,
		FailOpen:    false,
		StrictMode:  true,
		NFTableName: "test-node-close",
		// Keep default skipSkuidBypass: false so node-initiated traffic is allowed and labelled.
	}
	if err := config.Defaults(); err != nil {
		t.Fatalf("Defaults() error = %v", err)
	}

	controller := newTestController(config, []api.PolicyEvaluator{evaluator})
	controller.connRunner = runner.NewBoundedFrequencyRunner(
		"test-conn-runner",
		func() error { return nil },
		1*time.Millisecond, 1*time.Millisecond, 10*time.Second)
	go func() {
		_ = controller.Run(t.Context())
	}()

	// Wait until the nftables rules are synced in the namespace.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if out, err := exec.Command("nft", "list", "table", "inet", config.NFTableName).Output(); err == nil && strings.Contains(string(out), "chain postrouting") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	serverDone := make(chan error, 1)
	go func() {
		srvConn, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer srvConn.Close()
		_ = srvConn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		if _, err := srvConn.Read(buf); err != nil {
			serverDone <- fmt.Errorf("server read request: %w", err)
			return
		}
		if _, err := srvConn.Write([]byte("ok")); err != nil {
			serverDone <- fmt.Errorf("server write response: %w", err)
			return
		}
		// Wait for client's FIN (client closes first, putting client in FIN_WAIT_2 / TIME_WAIT).
		if _, err := srvConn.Read(buf); err == nil {
			serverDone <- fmt.Errorf("expected EOF after client close")
			return
		}
		serverDone <- nil
	}()

	clientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("client dial failed: %v", err)
	}
	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := clientConn.Write([]byte("probe")); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	buf := make([]byte, 16)
	if _, err := clientConn.Read(buf); err != nil {
		t.Fatalf("client read reply failed: %v", err)
	}
	// Client closes first (simulating kubelet closing a probe connection first).
	if err := clientConn.Close(); err != nil {
		t.Fatalf("client close failed: %v", err)
	}

	if err := <-serverDone; err != nil {
		t.Fatalf("server failed: %v", err)
	}
	// Give any trailing TIME_WAIT ACK time to traverse postrouting.
	time.Sleep(50 * time.Millisecond)
	if got := queuedPackets.Load(); got != 0 {
		t.Fatalf("expected 0 packets queued to nfqueue for node-initiated connection, got %d", got)
	}
}

// TestController_ConntrackLabelsBeforeReady verifies that Controller.Run
// enables the kernel conntrack labels extension before waiting for
// policyEngine.Ready(). Connections opened during the readiness wait must be
// labelled on their first queued packet after the full ruleset loads instead
// of being sent to userspace for their entire lifetime.
// Ref: https://github.com/kubernetes-sigs/kube-network-policies/issues/447
func TestController_ConntrackLabelsBeforeReady(t *testing.T) {
	if !unpriviledUserns() {
		t.Skip("Test requires unprivileged user namespaces")
	}
	execInUserns(t, testController_ConntrackLabelsBeforeReady, syscall.CLONE_NEWNET)
}

func testController_ConntrackLabelsBeforeReady(t *testing.T) {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("failed to bring lo up: %v: %s", err, out)
	}
	// Enable conntrack in the netns without ct labels, as kube-proxy or a CNI
	// does on a fresh node before kube-network-policies starts.
	if out, err := exec.Command("nft", "add table inet pre_existing; add chain inet pre_existing c { type filter hook output priority 0; ct state new counter; }").CombinedOutput(); err != nil {
		t.Fatalf("failed to enable conntrack in netns: %v: %s", err, out)
	}

	const (
		probePort   = 54322
		allowedPort = 12347
	)

	ln := listenTCP(t, fmt.Sprintf("127.0.0.1:%d", allowedPort))

	var (
		ready       atomic.Bool
		evaluatedMu sync.Mutex
		evaluated   = map[int]int{}
	)
	evaluationsOf := func(conn net.Conn) int {
		evaluatedMu.Lock()
		defer evaluatedMu.Unlock()
		return evaluated[conn.LocalAddr().(*net.TCPAddr).Port]
	}

	evaluator := &mockPolicyEvaluator{
		name:      "readiness-window-evaluator",
		divertAll: true,
		readyFunc: ready.Load,
		evaluateEgress: func(_ context.Context, p *network.Packet, _, _ *api.PodInfo) (api.Verdict, error) {
			if p.DstPort == probePort {
				return api.VerdictDeny, nil
			}
			evaluatedMu.Lock()
			evaluated[p.SrcPort]++
			evaluatedMu.Unlock()
			if p.DstPort == allowedPort {
				return api.VerdictAccept, nil
			}
			return api.VerdictDeny, nil
		},
	}

	config := Config{
		QueueID:         205,
		FailOpen:        false,
		StrictMode:      false,
		NFTableName:     "test-ct-labels-early",
		skipSkuidBypass: true,
	}
	if err := config.Defaults(); err != nil {
		t.Fatalf("Defaults() error = %v", err)
	}

	controller := newTestController(config, []api.PolicyEvaluator{evaluator})
	go func() {
		_ = controller.Run(t.Context())
	}()

	// Wait until Controller.Run installs the hookless ct-labels chain while
	// policyEngine.Ready() is still false.
	var tableOut string
	for deadline := time.Now().Add(5 * time.Second); ; {
		out, err := exec.Command("nft", "list", "table", "inet", config.NFTableName).Output()
		if err == nil && strings.Contains(string(out), "chain "+ctLabelsChain) {
			tableOut = string(out)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s chain before readiness; last output: %s", ctLabelsChain, string(out))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if strings.Contains(tableOut, "chain postrouting") {
		t.Fatalf("postrouting chain must not exist while policyEngine.Ready() is false:\n%s", tableOut)
	}

	// Open a long-lived connection during the readiness wait and complete a
	// round trip so the kernel confirms the conntrack entry in ESTABLISHED state.
	clientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("failed to dial %s: %v", ln.Addr(), err)
	}
	t.Cleanup(func() { clientConn.Close() })
	serverConn := acceptTCP(t, ln)
	roundTrip(t, clientConn, serverConn)
	time.Sleep(50 * time.Millisecond)

	// Mark the policy engine ready and wait for the full ruleset and nfqueue.
	ready.Store(true)
	waitForController(t, fmt.Sprintf("127.0.0.1:%d", probePort))

	// Send several round trips over the connection opened during the readiness
	// wait. Because the conntrack labels extension was already enabled, the
	// first queued packet labels the entry and subsequent packets stay on the
	// nftables fastpath.
	for i := 0; i < 5; i++ {
		roundTrip(t, clientConn, serverConn)
	}
	time.Sleep(100 * time.Millisecond)

	if got := evaluationsOf(clientConn); got != 1 {
		t.Fatalf("connection opened during readiness wait had %d packets evaluated by nfqueue, want 1 (connection was not labelled)", got)
	}

	// Re-running enableConntrackLabels over an active table (e.g. FailOpen=true
	// restart) must be idempotent and keep existing base chains intact.
	handlesBefore := chainHandles(t, config.NFTableName)
	if err := controller.enableConntrackLabels(); err != nil {
		t.Fatalf("enableConntrackLabels() over existing table failed: %v", err)
	}
	if diff := cmp.Diff(handlesBefore, chainHandles(t, config.NFTableName)); diff != "" {
		t.Fatalf("enableConntrackLabels() recreated existing chains (-before +after):\n%s", diff)
	}
	ctLabelsOut, err := exec.Command("nft", "list", "chain", "inet", config.NFTableName, ctLabelsChain).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list chain %s error = %v, output: %s", ctLabelsChain, err, string(ctLabelsOut))
	}
	if count := strings.Count(string(ctLabelsOut), "ct label set"); count != 1 {
		t.Fatalf("expected 1 ct label set rule in %s chain after re-enabling, got %d:\n%s", ctLabelsChain, count, string(ctLabelsOut))
	}
}
