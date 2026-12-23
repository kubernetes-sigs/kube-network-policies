package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	nfqnetlink "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/klog/v2"

	"sigs.k8s.io/kube-network-policies/pkg/network"
	"sigs.k8s.io/kube-network-policies/pkg/networkpolicy"
	"sigs.k8s.io/kube-network-policies/pkg/runner"
)

// Network policies are hard to implement efficiently, and in large clusters this is
// translated to performance and scalability problems. Most of the existing
// implementations use the same approach of processing the APIs and transforming them in
// the corresponding dataplane implementation; commonly this may be iptables, nftables,
// ebpf or ovs. This takes a different approach, it uses the NFQUEUE functionality
// implemented in netfilter to process the first packet of each connection in userspace
// and emit a verdict. The advantage is that the dataplane implementation does not need to
// represent all the complex logic. There are also some performance improvements that can
// be applied, such as to restrict the packets that are sent to userspace to the ones that
// have network policies only. This effectively means that network policies are applied
// ONLY at the time the connection is initatied by whatever the conntrack kernel
// understand by NEW connection.
//
// https://home.regit.org/netfilter-en/using-nfqueue-and-libnetfilter_queue/
// https://netfilter.org/projects/libnetfilter_queue/doxygen/html/

const (
	controllerName = "kube-network-policies"
	syncKey        = "dummy-key" // use the same key to sync to aggregate the events
	podV4IPsSet    = "podips-v4"
	podV6IPsSet    = "podips-v6"
	ctLabelsChain  = "ct-labels"
)

// chainPolicyAccept is declared on every base chain so a sync over a chain left
// with another policy resets it, the kernel updates the policy in place.
var chainPolicyAccept = nftables.ChainPolicyAccept

// FirewallEnforcerMaxInterval is the longest time between two runs of the
// firewall enforcer, that in strict mode evaluates the established connections
// again. The state those evaluations depend on has to be kept longer than this.
const FirewallEnforcerMaxInterval = 1 * time.Hour

type Config struct {
	FailOpen            bool // allow traffic if the controller is not available
	QueueID             int
	NetfilterBug1766Fix bool
	NFTableName         string // if other projects use this controllers they need to be able to use their own table name
	StrictMode          bool   // enforce network policies also on established connections
	CTLabelAccept       int    // conntrack label to set on accepted connections (between 1-127)
	skipSkuidBypass     bool   // skip the "meta skuid 0 accept" rule, used for testing to force all traffic through nfqueue
}

func (c *Config) Defaults() error {
	if c.QueueID == 0 {
		c.QueueID = 100
	}

	if c.NFTableName == "" {
		c.NFTableName = "kube-network-policies"
	}
	if c.CTLabelAccept == 0 {
		c.CTLabelAccept = 100
	}

	return nil
}

func (c *Config) Validate() error {
	var errorsList []error
	if c.QueueID < 0 {
		errorsList = append(errorsList, fmt.Errorf("invalid queue id"))
	}

	if c.CTLabelAccept < 0 || c.CTLabelAccept > 127 {
		errorsList = append(errorsList, fmt.Errorf("invalid ct label accept value, must be between 1-127"))
	}

	return errors.Join(errorsList...)
}

// NewController returns a new *Controller.
func NewController(
	policyEngine *networkpolicy.PolicyEngine,
	config Config,
) (*Controller, error) {
	err := config.Defaults()
	if err != nil {
		return nil, err
	}

	err = config.Validate()
	if err != nil {
		return nil, err
	}

	return newController(
		policyEngine,
		config,
	)
}

func newController(
	policyEngine *networkpolicy.PolicyEngine,
	config Config,
) (*Controller, error) {
	klog.V(2).InfoS("Creating controller", "config", config)
	c := &Controller{
		policyEngine: policyEngine,
		config:       config,
	}
	// The runner will execute syncNFTablesRules.
	// - minInterval: Coalesce rapid changes (e.g., multiple pod updates) into a single run.
	// - retryInterval: If sync fails, retry after a short delay.
	// - maxInterval: Ensure rules are periodically resynced even if there are no events.
	c.syncRunner = runner.NewBoundedFrequencyRunner(
		controllerName,
		func() error { return c.syncNFTablesRules(context.Background()) },
		1*time.Second, // minInterval
		1*time.Second, // retryInterval
		1*time.Hour,   // maxInterval
	)

	if c.config.StrictMode {
		// The runner will explore existing connections listed on the conntrack table
		// and timeout the conntrack entries of the no longer valid connections to reenqueue
		// the packets and enforce network policies.
		c.connRunner = runner.NewBoundedFrequencyRunner(
			controllerName+"-firewall-enforcer",
			func() error { return c.firewallEnforcer(context.Background()) },
			30*time.Second,              // minInterval (less frequent than nftables sync to avoid overload listing conntrack entries)
			15*time.Second,              // retryInterval
			FirewallEnforcerMaxInterval, // maxInterval
		)
	}

	// The sync callback now triggers the runner.
	syncCallback := func() {
		c.syncRunner.Run()
		if c.config.StrictMode {
			c.connRunner.Run()
		}
	}
	c.policyEngine.SetDataplaneSyncCallbacks(syncCallback)

	return c, nil
}

// Controller manages selector-based networkpolicy endpoints.
type Controller struct {
	config       Config
	policyEngine *networkpolicy.PolicyEngine
	syncRunner   *runner.BoundedFrequencyRunner
	connRunner   *runner.BoundedFrequencyRunner

	// syncMu serializes nftables rule syncs, set-only syncs, and shutdown so
	// they do not race with each other or with nftables.Conn.AddSet.
	syncMu      sync.Mutex
	rulesSynced bool
	divertAll   bool
	stopped     bool

	nfq *nfqueue.Nfqueue
}

// SyncPodIPSets replaces only the pod IP nftables sets with the current
// managed IPs (FlushSet + SetAddElements) in one transaction without flushing
// the table or rewriting rules. It is a no-op before the initial rule sync,
// after Shutdown, or while all traffic is already diverted. If the kernel
// reports that the table or sets are missing (ENOENT), it runs a full atomic
// rule and set sync; on other errors (or if ctx is canceled while active) it
// schedules an asynchronous retry via syncRunner.
func (c *Controller) SyncPodIPSets(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		c.syncRunner.Run()
		return err
	}
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	if c.stopped || !c.rulesSynced || c.divertAll {
		return nil
	}
	if err := ctx.Err(); err != nil {
		c.syncRunner.Run()
		return err
	}

	allPodIPs, divertAll, err := c.policyEngine.GetManagedIPs(ctx)
	if err != nil {
		c.syncRunner.Run()
		return err
	}
	if divertAll {
		if err := c.syncNFTablesRulesWithIPsLocked(ctx, allPodIPs, divertAll); err != nil {
			c.syncRunner.Run()
			return err
		}
		return nil
	}

	if err := c.writePodIPSets(allPodIPs); err != nil {
		if network.IsNetlinkRejection(err) && errors.Is(err, unix.ENOENT) {
			klog.V(2).InfoS("pod IP sets missing, running full sync", "error", err)
			if fullErr := c.syncNFTablesRulesWithIPsLocked(ctx, allPodIPs, divertAll); fullErr != nil {
				c.syncRunner.Run()
				return fullErr
			}
			return nil
		}
		c.syncRunner.Run()
		return err
	}
	return nil
}

// Run will not return until stopCh is closed. workers determines how many
// endpoints will be handled in parallel.
func (c *Controller) Run(ctx context.Context) error {
	defer utilruntime.HandleCrash()
	logger := klog.FromContext(ctx)

	logger.Info("Starting controller", "name", controllerName)
	defer logger.Info("Shutting down controller", "name", controllerName)

	// Enable the kernel conntrack labels extension before waiting for the
	// policy engine to become ready. The kernel only allocates the extension
	// for connections created while a rule holds nf_connlabels_get()
	// (net->ct.labels_used > 0); waiting until the full ruleset is loaded
	// leaves connections opened during startup permanently unlabelled.
	// Ref: https://github.com/kubernetes-sigs/kube-network-policies/issues/447
	if err := c.enableConntrackLabels(); err != nil {
		logger.Error(err, "failed to enable conntrack labels before policy engine readiness")
	}

	// Wait for the policy engine to be ready
	// Wait for the policy engine and all its evaluators to become ready.
	logger.Info("Waiting for the policy engine to become ready...")
	err := wait.PollUntilContextCancel(ctx, 500*time.Millisecond, true, func(context.Context) (bool, error) {
		return c.policyEngine.Ready(), nil
	})
	if err != nil {
		return fmt.Errorf("policy engine never became ready: %w", err)
	}
	logger.Info("Policy engine is ready.")

	// add metrics
	registerMetrics(ctx)
	// collect metrics periodically
	go wait.UntilWithContext(ctx, func(ctx context.Context) {
		logger := klog.FromContext(ctx).WithName("metrics-collector")
		queues, err := readNfnetlinkQueueStats()
		if err != nil {
			logger.Error(err, "reading nfqueue stats")
			return
		}
		logger.V(4).Info("Obtained metrics for queues", "nqueues", len(queues))
		for _, q := range queues {
			logger.V(4).Info("Updating metrics", "queue", q.id_sequence)
			nfqueueQueueTotal.WithLabelValues(q.queue_number).Set(float64(q.queue_total))
			nfqueueQueueDropped.WithLabelValues(q.queue_number).Set(float64(q.queue_dropped))
			nfqueueUserDropped.WithLabelValues(q.queue_number).Set(float64(q.user_dropped))
			nfqueuePacketID.WithLabelValues(q.queue_number).Set(float64(q.id_sequence))
		}

	}, 30*time.Second)

	// Start the BoundedFrequencyRunner's loops.
	go c.syncRunner.Loop(ctx.Done())
	if c.config.StrictMode {
		go c.connRunner.Loop(ctx.Done())
	}

	// Perform an initial sync to ensure rules are in place at startup.
	if err := c.syncNFTablesRules(ctx); err != nil {
		// Log the error but don't block startup. The runner will retry.
		logger.Error(err, "initial nftables sync failed")
		if ctx.Err() == nil {
			c.syncRunner.Run()
		}
	}

	var flags uint32
	// https://netfilter.org/projects/libnetfilter_queue/doxygen/html/group__Queue.html
	// the kernel will not normalize offload packets,
	// i.e. your application will need to be able to handle packets larger than the mtu.
	// Normalization is expensive, so this flag should always be set.
	// This also solves a bug with SCTP
	// https://github.com/aojea/kube-netpol/issues/8
	// https://bugzilla.netfilter.org/show_bug.cgi?id=1742
	flags = nfqueue.NfQaCfgFlagGSO | nfqueue.NfQaCfgFlagConntrack
	if c.config.FailOpen {
		flags |= nfqueue.NfQaCfgFlagFailOpen
	}

	// Set configuration options for nfqueue
	config := nfqueue.Config{
		NfQueue:      uint16(c.config.QueueID),
		Flags:        flags,
		MaxPacketLen: 128, // only interested in the headers
		MaxQueueLen:  1024,
		Copymode:     nfqueue.NfQnlCopyPacket, // headers
		WriteTimeout: 100 * time.Millisecond,
	}

	// Parse the packet and check if it should be accepted
	// Packets should be evaludated independently in each direction
	fn := func(a nfqueue.Attribute) int {
		verdict := nfqueue.NfDrop
		if c.config.FailOpen {
			verdict = nfqueue.NfAccept
		}

		startTime := time.Now()
		logger.V(4).Info("Processing sync for packet", "id", *a.PacketID)

		packet, err := network.ParsePacket(*a.Payload)
		if err != nil {
			logger.Error(err, "Can not process packet, applying default policy", "id", *a.PacketID, "failOpen", c.config.FailOpen)
			c.nfq.SetVerdict(*a.PacketID, verdict) //nolint:errcheck
			return 0
		}
		packet.ID = *a.PacketID
		packet.Established = isEstablished(a.CtInfo)
		// Established connections without the accept label (pre-existing connections or
		// connections whose label was cleared after a policy update) are sent to the queue
		// on their next packet, which may be a reply. Network policies apply to connections
		// rather than individual packets, so evaluate the connection as it was originally
		// initiated. The kernel packet is not modified, only the parsed copy.
		if isReply(a.CtInfo) {
			packet = packet.Reverse()
		}

		defer func() {
			processingTime := float64(time.Since(startTime).Microseconds())
			packetProcessingHist.WithLabelValues(string(packet.Proto), string(packet.Family)).Observe(processingTime)
			packetProcessingSum.Observe(processingTime)
			verdictStr := verdictString(verdict)
			packetCounterVec.WithLabelValues(string(packet.Proto), string(packet.Family), verdictStr).Inc()
			if packet.Established {
				establishedPacketCounter.Inc()
			}
			logger.V(4).Info("Finished syncing packet", "id", *a.PacketID, "duration", time.Since(startTime), "verdict", verdictStr, "established", packet.Established)
		}()

		verdictOptions := []nfqueue.VerdictOption{}
		if c.evaluatePacket(ctx, &packet) {
			verdict = nfqueue.NfAccept
			// TODO: it is unclear if setting the label here will completely remove the existing labels
			// or just set the specific bit. If it removes all the existing labels we need to read them first.
			// Based on the bugs found in the conntrack and netfilter code around ct labels, it is likely that
			// it removes all existing labels, but also that is not widely used, so for now we set it directly.
			verdictOptions = append(verdictOptions, nfqueue.WithLabel(generateLabelMask(c.config.CTLabelAccept)))
		} else {
			verdict = nfqueue.NfDrop
		}
		err = c.nfq.SetVerdictWithOption(*a.PacketID, verdict, verdictOptions...)
		if err != nil {
			logger.Error(err, "failed to set verdict with label", "id", *a.PacketID)
		}
		return 0
	}

	// Register your function to listen on nflog group 100
	errfn := func(err error) int {
		if opError, ok := err.(*nfqnetlink.OpError); ok {
			if opError.Timeout() || opError.Temporary() {
				return 0
			}
		}
		logger.Info("Could not receive message", "error", err)
		return 0
	}
	nf, err := c.openQueue(ctx, &config, fn, errfn)
	if err != nil {
		logger.Info("could not open nfqueue socket", "error", err)
		return err
	}
	defer nf.Close()

	<-ctx.Done()

	c.Shutdown(context.Background())

	return nil
}

// openQueue opens the nfqueue socket and binds the queue, retrying on failure.
//
// The library binds the queue and then sends the queue parameters in separate
// request/ack exchanges. The nftables rules may already be installed, and the
// packets that the kernel queues between the bind and the next ack arrive
// before the ack and the library reports a mismatched netlink sequence.
// Closing the socket unbinds the queue, so the packets bypass it again and a
// new attempt can succeed.
func (c *Controller) openQueue(ctx context.Context, config *nfqueue.Config, fn nfqueue.HookFunc, errfn nfqueue.ErrorFunc) (*nfqueue.Nfqueue, error) {
	logger := klog.FromContext(ctx)
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		var nf *nfqueue.Nfqueue
		nf, err = nfqueue.Open(config)
		if err != nil {
			return nil, err
		}
		c.nfq = nf
		if err = nf.RegisterWithErrorFunc(ctx, fn, errfn); err == nil {
			return nf, nil
		}
		nf.Close()
		logger.V(2).Info("failed to bind nfqueue, retrying", "attempt", attempt, "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * 10 * time.Millisecond):
		}
	}
	return nil, err
}

// Shutdown handles graceful shutdown of the controller.
func (c *Controller) Shutdown(ctx context.Context) {
	klog.Info("Shutting down controller logic")

	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	c.stopped = true
	c.rulesSynced = false

	// On shutdown, we need to decide whether to clean up nftables rules.
	// - If we clean up, there's a traffic gap during upgrades.
	// - If we don't clean up, we might blackhole traffic on uninstall if FailOpen is false.

	// If FailOpen is true, we can safely leave the rules. The 'bypass' flag
	// on the nfqueue rule will allow traffic to pass through if the controller
	// is not running. The new controller instance will sync the rules.
	// This avoids service disruption during upgrades.
	if c.config.FailOpen {
		klog.Info("FailOpen is true, skipping nftables cleanup on shutdown to avoid traffic disruption.")
		return
	}

	// If FailOpen is false, the priority is to not let traffic pass when the
	// controller is not running. Leaving the rules would cause the kernel to drop
	// packets queued to a non-existent process, effectively blackholing traffic.
	// Therefore, we must clean up the rules.
	klog.Info("FailOpen is false, cleaning up nftables rules on shutdown.")
	c.cleanNFTablesRules(ctx)
}

// verifctString coverts nfqueue int vericts to strings for metrics/logging
// it does not cover all of them because we should only use a subset.
func verdictString(verdict int) string {
	switch verdict {
	case nfqueue.NfDrop:
		return "drop"
	case nfqueue.NfAccept:
		return "accept"
	default:
		return "unknown"
	}
}

// evaluatePacket evaluates the network policies by running the configured pipeline.
// The pipeline executes a series of evaluator functions in an order determined by their
// priority. Each evaluator can return a final verdict (Allow/Deny) or pass the
// packet to the next evaluator in the chain.
func (c *Controller) evaluatePacket(ctx context.Context, p *network.Packet) bool {
	allowed, err := c.policyEngine.EvaluatePacket(ctx, p)
	if err != nil {
		klog.FromContext(ctx).Error(err, "error evaluating packet")
		return c.config.FailOpen
	}
	return allowed
}

// firewallEnforcer retrieves conntrack entries and enforces current network policies on them
// by flushing the conntrack entries that are not allowed anymore so they are
// processed again in the queue.
func (c *Controller) firewallEnforcer(ctx context.Context) error {
	var errorList []error
	logger := klog.FromContext(ctx).WithName("firewall-enforcer")
	logger.Info("Enforcing firewall policies on existing connections")

	start := time.Now()

	flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_ALL)
	if err != nil {
		logger.Error(err, "listing conntrack entries")
		return err
	}

	defer func() {
		logger.Info("Completed enforcing firewall policies on existing connections", "nflows", len(flows), "elapsed", time.Since(start))
	}()

	allPodIPs, divertAll, err := c.policyEngine.GetManagedIPs(ctx)
	if err != nil {
		logger.Error(err, "getting managed IPs for firewall enforcement")
		return err
	}

	ipset := sets.Set[string]{}
	if !divertAll {
		for _, ip := range allPodIPs {
			ipset.Insert(ip.String())
		}
	}

	for _, flow := range flows {
		// Only evaluate connections that have the accept label set; connections
		// without the label are already sent to the queue on their next packet.
		if !hasLabelBit(flow.Labels, c.config.CTLabelAccept) {
			continue
		}

		// only UDP, SCTP or TCP connections in ESTABLISHED state are evaluated
		if flow.Forward.Protocol != unix.IPPROTO_UDP &&
			flow.Forward.Protocol != unix.IPPROTO_SCTP &&
			flow.Forward.Protocol != unix.IPPROTO_TCP {
			continue
		}
		if flow.ProtoInfo != nil {
			if state, ok := flow.ProtoInfo.(*netlink.ProtoInfoTCP); ok && state.State != nl.TCP_CONNTRACK_ESTABLISHED {
				continue
			}
		}

		// If divertAll is true, all pod IPs are managed by network policies.
		// Otherwise, checks the source IP of the forward flow and the translated IP of the reverse flow,
		// as these are the IPs that belong to the pods in case of DNAT for Services.
		if !divertAll {
			if !ipset.Has(flow.Forward.SrcIP.String()) && !ipset.Has(flow.Reverse.SrcIP.String()) {
				logger.V(4).Info("Skipping conntrack entry not involving managed IPs", "flow", flow)
				continue
			}
		}

		// The policy engine evaluates packets, so we need to convert the conntrack flow to a packet.
		// The packet is evaluated against the current network policies both for source and destination.
		packet := PacketFromFlow(flow)
		if packet == nil {
			continue
		}
		logger.V(4).Info("Evaluating packet", "packet", packet.String())

		// Evaluate the packet against current network policies.
		allowed, err := c.policyEngine.EvaluatePacket(ctx, packet)
		if err != nil {
			logger.Info("error evaluating conntrack entry", "flow", flow, "err", err)
			continue
		}

		if !allowed {
			logger.V(4).Info("Connection no longer allowed by network policies", "packet", packet.String())
			// clear label so it can be re-evaluated in the queue
			flow.Labels = clearLabelBit(flow.Labels, c.config.CTLabelAccept)
			err = netlink.ConntrackUpdate(netlink.ConntrackTable, netlink.InetFamily(flow.FamilyType), flow)
			if err != nil {
				errorList = append(errorList, err)
			}
		}
	}

	return errors.Join(errorList...)
}

// syncNFTablesRules adds the necessary rules to process the first connection packets in userspace
// and check if network policies must apply.
// TODO: We can divert only the traffic affected by network policies using a set in nftables or an IPset.
func (c *Controller) syncNFTablesRules(ctx context.Context) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	if c.stopped {
		return nil
	}
	allPodIPs, divertAll, err := c.policyEngine.GetManagedIPs(ctx)
	if err != nil {
		return err
	}
	return c.syncNFTablesRulesWithIPsLocked(ctx, allPodIPs, divertAll)
}

func (c *Controller) syncNFTablesRulesWithIPsLocked(ctx context.Context, allPodIPs []netip.Addr, divertAll bool) error {
	logger := klog.FromContext(ctx).WithName("nftables-sync")

	logger.Info("Syncing nftables rules")
	start := time.Now()
	defer func() {
		logger.Info("Syncing nftables rules", "elapsed", time.Since(start))
	}()

	// Replace the rules in place: the table and its base chains are kept, so
	// their netfilter hooks stay registered. Deleting a base chain makes the
	// kernel drop every packet waiting in any nfqueue of the network namespace.
	// https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement
	if err := c.writeNFTablesRules(ctx, allPodIPs, divertAll, false); err != nil {
		if !network.IsNetlinkRejection(err) {
			// The kernel reply was not read, the batch may have been committed.
			// The runner retries the sync later, in place again.
			return err
		}
		// The kernel rejected the transaction and applied nothing. A base chain or
		// set left by a previous version with another definition can not be
		// updated in place, recreating the table is the only way out. If the error
		// has another cause the second transaction is rejected as well and, again,
		// nothing is applied.
		logger.Info("nftables rules can not be updated in place, recreating the table", "error", err)
		if err := c.writeNFTablesRules(ctx, allPodIPs, divertAll, true); err != nil {
			return err
		}
		logger.Info("nftables table recreated, any packet waiting in an nfqueue of the namespace was dropped")
	}
	c.rulesSynced, c.divertAll = true, divertAll
	return nil
}

func (c *Controller) podIPSets() (*nftables.Set, *nftables.Set) {
	table := &nftables.Table{
		Name:   c.config.NFTableName,
		Family: nftables.TableFamilyINet,
	}
	v4Set := &nftables.Set{
		Table:   table,
		Name:    podV4IPsSet,
		KeyType: nftables.TypeIPAddr,
	}
	v6Set := &nftables.Set{
		Table:   table,
		Name:    podV6IPsSet,
		KeyType: nftables.TypeIP6Addr,
	}
	return v4Set, v6Set
}

// queuePodIPSets queues FlushSet and SetAddElements for both pod IP sets onto
// nft so the caller's nft.Flush() replaces their elements atomically.
func queuePodIPSets(nft *nftables.Conn, v4Set, v6Set *nftables.Set, allPodIPs []netip.Addr) error {
	var elementsV4, elementsV6 []nftables.SetElement
	for _, ip := range allPodIPs {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap()
		if ip.Is4() {
			elementsV4 = append(elementsV4, nftables.SetElement{Key: ip.AsSlice()})
		} else if ip.Is6() {
			elementsV6 = append(elementsV6, nftables.SetElement{Key: ip.AsSlice()})
		}
	}
	for _, item := range []struct {
		set      *nftables.Set
		elements []nftables.SetElement
	}{
		{v4Set, elementsV4},
		{v6Set, elementsV6},
	} {
		nft.FlushSet(item.set)
		if len(item.elements) > 0 {
			if err := nft.SetAddElements(item.set, item.elements); err != nil {
				return fmt.Errorf("failed to add elements to Set %s: %w", item.set.Name, err)
			}
		}
	}
	return nil
}

func (c *Controller) writePodIPSets(allPodIPs []netip.Addr) error {
	nft, err := nftables.New()
	if err != nil {
		return fmt.Errorf("can not start nftables: %w", err)
	}
	v4Set, v6Set := c.podIPSets()
	if err := queuePodIPSets(nft, v4Set, v6Set, allPodIPs); err != nil {
		return err
	}
	return nft.Flush()
}

// enableConntrackLabels installs a hookless regular chain containing a single
// "ct label set" rule in the controller's table without disturbing existing
// chains or sets. This increments net->ct.labels_used in the network namespace
// immediately on startup without filtering any traffic.
func (c *Controller) enableConntrackLabels() error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	if c.stopped {
		return nil
	}

	nft, err := nftables.New()
	if err != nil {
		return fmt.Errorf("can not start nftables: %w", err)
	}
	table := &nftables.Table{
		Name:   c.config.NFTableName,
		Family: nftables.TableFamilyINet,
	}
	nft.AddTable(table)
	c.addConntrackLabelsChain(nft, table, true)
	return nft.Flush()
}

// addConntrackLabelsChain adds a hookless regular chain with a single
// "ct label set" rule to keep the kernel conntrack labels extension enabled
// (net->ct.labels_used > 0). Because the chain has no netfilter hook, no packet
// ever executes it, while netlink verdict operations can still set conntrack
// labels without failing with ENOSPC.
// Ref: https://patchwork.ozlabs.org/project/netfilter-devel/patch/20251020200805.298670-1-aojea@google.com/
// Ref: https://github.com/kubernetes-sigs/kube-network-policies/issues/447
func (c *Controller) addConntrackLabelsChain(nft *nftables.Conn, table *nftables.Table, flushChain bool) {
	chain := nft.AddChain(&nftables.Chain{
		Name:  ctLabelsChain,
		Table: table,
	})
	if flushChain {
		nft.FlushChain(chain)
	}
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Immediate{Register: 0x1, Data: generateLabelMask(c.config.CTLabelAccept)},
			&expr.Ct{Register: 0x1, SourceRegister: true, Key: expr.CtKeyLABELS},
		},
	})
}

// writeNFTablesRules sends the whole ruleset (including set declarations and
// elements) in one atomic transaction. With recreate the table is deleted and
// created again in the same transaction, otherwise its rules are flushed and
// the base chains kept.
func (c *Controller) writeNFTablesRules(ctx context.Context, allPodIPs []netip.Addr, divertAll bool, recreate bool) error {
	logger := klog.FromContext(ctx).WithName("nftables-sync")

	nft, err := nftables.New()
	if err != nil {
		return fmt.Errorf("can not start nftables:%v", err)
	}
	v4Set, v6Set := c.podIPSets()
	table := v4Set.Table
	nft.AddTable(table)
	if recreate {
		nft.DelTable(table)
		nft.AddTable(table)
	} else {
		nft.FlushTable(table)
	}

	// Always create and populate the sets before adding rules that reference them.
	if !divertAll {
		for _, set := range []*nftables.Set{v4Set, v6Set} {
			if err := nft.AddSet(set, nil); err != nil {
				return fmt.Errorf("failed to add Set %s : %v", set.Name, err)
			}
		}
		if err := queuePodIPSets(nft, v4Set, v6Set, allPodIPs); err != nil {
			return err
		}
	}

	// Process the packets that are, usually on the FORWARD hook, but
	// IPVS packets follow a different path in netfilter, so we process
	// everything in the POSTROUTING hook before SNAT happens.
	// Ref: https://github.com/kubernetes-sigs/kube-network-policies/issues/46
	chain := nft.AddChain(&nftables.Chain{
		Name:     "postrouting",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATSource - 5),
		Policy:   &chainPolicyAccept,
	})

	// DNS is processed by addDNSRacersWorkaroundRules()
	// TODO: remove once kernel fix is on most distros
	if c.config.NetfilterBug1766Fix {
		//  udp dport 53 accept
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{unix.IPPROTO_UDP}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: binaryutil.BigEndian.PutUint16(53)},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		})
	}

	// IPv6 needs essential ICMP types for Neighbor Discovery to work
	// Allow essential ICMPv6 types before queue processing, but let other types
	// (like ping6) be processed by network policies
	// Ref: https://github.com/kubernetes-sigs/kube-network-policies/issues/191

	// Allow Router Solicitation (RS) - Type 133
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{unix.NFPROTO_IPV6}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.IPPROTO_ICMPV6}},
			&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{133}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Allow Router Advertisement (RA) - Type 134
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{unix.NFPROTO_IPV6}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.IPPROTO_ICMPV6}},
			&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{134}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Allow Neighbor Solicitation (NS) - Type 135
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{unix.NFPROTO_IPV6}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.IPPROTO_ICMPV6}},
			&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{135}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Allow Neighbor Advertisement (NA) - Type 136
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{unix.NFPROTO_IPV6}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.IPPROTO_ICMPV6}},
			&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{136}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Allow Neighbor Redirect - Type 137
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{unix.NFPROTO_IPV6}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.IPPROTO_ICMPV6}},
			&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{137}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Don't process traffic initiated from the root user in the Node, it can block kubelet probes
	// or system daemons that depend on the internal node traffic to not be blocked.
	// Connections opened by the node (ct direction original) also get the accept conntrack label,
	// so the packets the kernel sends once the socket is gone (e.g. TIME_WAIT or orphaned FINs),
	// which have no owner uid, are accepted by the established rule below.
	// Ref: https://github.com/kubernetes-sigs/kube-network-policies/issues/65
	// Ref: https://github.com/kubernetes-sigs/kube-network-policies/issues/417
	// meta skuid 0 ct direction original ct label set X counter accept
	//
	// Replies from root owned servers (apiserver, kubelet, ...) are accepted without touching the
	// label. The label can not be set on connections that predate the agent, because the kernel
	// only allocates the labels extension while "ct label" rules are loaded, so without this rule
	// every packet of those connections would be queued for as long as they live. A reply can
	// only exist if the original direction was already admitted, so nothing is bypassed here.
	// The label is deliberately not set: a root server replying on a pod to node connection whose
	// label firewallEnforcer just cleared must not re-label it.
	// meta skuid 0 counter accept
	if !c.config.skipSkuidBypass {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeySKUID, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{0x0, 0x0, 0x0, 0x0}},
				&expr.Ct{Register: 0x1, SourceRegister: false, Key: expr.CtKeyDIRECTION},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{0x0}},
				&expr.Immediate{Register: 0x1, Data: generateLabelMask(c.config.CTLabelAccept)},
				&expr.Ct{Register: 0x1, SourceRegister: true, Key: expr.CtKeyLABELS},
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeySKUID, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{0x0, 0x0, 0x0, 0x0}},
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		})
	}

	// Packets the kernel generates to answer a packet of an existing connection, the ICMP
	// errors and the TCP resets of "reject" (kube-proxy uses them for Services without
	// endpoints) and ICMP errors sent while forwarding (TTL exceeded, fragmentation needed),
	// are attached to the conntrack entry of the packet they answer in the related state
	// and reply direction. They have no socket, so "meta skuid 0" does not match them, and
	// when the answered packet was rejected before reaching this chain the entry has no
	// label either. nfqueue refuses to queue a packet whose unconfirmed conntrack entry is
	// shared with the packet that caused it (nf_ct_drop_unconfirmed) and frees it without
	// a verdict, so the client never gets the error and retries until it times out. They
	// can not open a connection, so accept them without evaluating them.
	// Ref: https://github.com/kubernetes-sigs/kube-network-policies/issues/425
	// ct state related ct direction reply counter accept
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Ct{Register: 0x1, Key: expr.CtKeySTATE},
			&expr.Bitwise{SourceRegister: 0x1, DestRegister: 0x1, Len: 0x4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitRELATED), Xor: []byte{0x0, 0x0, 0x0, 0x0}},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 0x1, Data: []byte{0x0, 0x0, 0x0, 0x0}},
			&expr.Ct{Register: 0x1, SourceRegister: false, Key: expr.CtKeyDIRECTION},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{0x1}},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// The queue sets the conntrack mark for the packets it processes,
	// so we can clear the mark here later to re-process connections if needed.
	// ct label X state established,related accept
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Ct{Register: 0x1, Key: expr.CtKeyLABELS},
			&expr.Bitwise{SourceRegister: 0x1, DestRegister: 0x1, Len: 16, Mask: generateLabelMask(c.config.CTLabelAccept), Xor: make([]byte, 16)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 0x1, Data: make([]byte, 16)},
			&expr.Ct{Register: 0x1, Key: expr.CtKeySTATE},
			&expr.Bitwise{SourceRegister: 0x1, DestRegister: 0x1, Len: 0x4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED), Xor: []byte{0x0, 0x0, 0x0, 0x0}},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 0x1, Data: []byte{0x0, 0x0, 0x0, 0x0}},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	queue := &expr.Queue{Num: uint16(c.config.QueueID)}
	if c.config.FailOpen {
		queue.Flag = expr.QueueFlagBypass
	}

	// only if no admin network policies are used
	if !divertAll {
		// ip saddr @podips-v4 queue flags bypass to 102
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV4}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v4"},
				queue,
			},
		})
		// ip daddr @podips-v4 queue flags bypass to 102
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV4}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v4"},
				queue,
			},
		})
		// ip6 saddr @podips-v6 queue flags bypass to 102
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV6}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v6"},
				queue,
			},
		})
		// ip6 daddr @podips-v6 queue flags bypass to 102
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV6}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v6"},
				queue,
			},
		})
	} else {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				queue,
			},
		})
	}

	// INPUT chain: evaluate pod-to-host (egress toward the node itself) network policies.
	// Only the first packet of new connections (ct state new) is queued.
	// TODO: investigate why if we process not only new, e2e tests start failing.
	inputChain := nft.AddChain(&nftables.Chain{
		Name:    "input",
		Table:   table,
		Type:    nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput,
		// Run after IPVS LOCAL_IN hooks (which use srcnat-2 and srcnat-1 priorities).
		// https://elixir.bootlin.com/linux/v5.10/source/net/netfilter/ipvs/ip_vs_core.c#L2249
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATSource + 1),
		Policy:   &chainPolicyAccept,
	})

	// iifname "lo" accept - bypass all loopback traffic to avoid blocking node-to-itself traffic.
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte("lo\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	if !divertAll {
		// ip saddr @podips-v4 ct state new queue
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: inputChain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV4}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v4"},
				&expr.Ct{Register: 0x1, SourceRegister: false, Key: expr.CtKeySTATE},
				&expr.Bitwise{SourceRegister: 0x1, DestRegister: 0x1, Len: 0x4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW), Xor: []byte{0x0, 0x0, 0x0, 0x0}},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 0x1, Data: []byte{0x0, 0x0, 0x0, 0x0}},
				queue,
			},
		})
		// ip6 saddr @podips-v6 ct state new queue
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: inputChain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV6}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v6"},
				&expr.Ct{Register: 0x1, SourceRegister: false, Key: expr.CtKeySTATE},
				&expr.Bitwise{SourceRegister: 0x1, DestRegister: 0x1, Len: 0x4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW), Xor: []byte{0x0, 0x0, 0x0, 0x0}},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 0x1, Data: []byte{0x0, 0x0, 0x0, 0x0}},
				queue,
			},
		})
	} else {
		// ct state new queue
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: inputChain,
			Exprs: []expr.Any{
				&expr.Ct{Register: 0x1, SourceRegister: false, Key: expr.CtKeySTATE},
				&expr.Bitwise{SourceRegister: 0x1, DestRegister: 0x1, Len: 0x4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW), Xor: []byte{0x0, 0x0, 0x0, 0x0}},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 0x1, Data: []byte{0x0, 0x0, 0x0, 0x0}},
				queue,
			},
		})
	}

	if c.config.NetfilterBug1766Fix {
		c.addDNSRacersWorkaroundRules(nft, table, divertAll)
	}

	// Keep the conntrack labels extension enabled in a hookless regular chain
	// so it never executes on packets that bypass the queue.
	c.addConntrackLabelsChain(nft, table, false)

	if divertAll {
		// flush table does not delete the sets, and they are unreferenced once
		// the rules above are flushed. add + delete so the delete succeeds
		// whether or not the set exists. The flush has to stay ahead of this
		// block: it is what drops the sets' reference count, and the kernel
		// refuses to delete a set that any rule still references.
		for _, set := range []*nftables.Set{v4Set, v6Set} {
			if err := nft.AddSet(set, nil); err != nil {
				return fmt.Errorf("failed to add Set %s : %v", set.Name, err)
			}
			nft.DelSet(set)
		}
	}

	if err := nft.Flush(); err != nil {
		logger.Info("syncing nftables rules", "error", err)
		return err
	}
	return nil
}

// To avoid a kernel bug caused by UDP DNS request racing with conntrack
// process the DNS packets only on the PREROUTING hook after DNAT happens
// so we can see the resolved destination IPs, typically the ones of the Pods
// that are used for the Kubernetes DNS Service.
// xref: https://github.com/kubernetes-sigs/kube-network-policies/issues/12
// This can be removed once all kernels contain the fix in
// https://github.com/torvalds/linux/commit/8af79d3edb5fd2dce35ea0a71595b6d4f9962350
// TODO: remove once kernel fix is on most distros
func (c *Controller) addDNSRacersWorkaroundRules(nft *nftables.Conn, table *nftables.Table, divertAll bool) {
	chain := nft.AddChain(&nftables.Chain{
		Name:     "prerouting",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATDest + 5),
		Policy:   &chainPolicyAccept,
	})

	// meta l4proto != udp
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 0x1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})
	// udp dport != 53 accept
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, SourceRegister: false, Register: 0x1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 0x1, Data: binaryutil.BigEndian.PutUint16(53)},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	queue := &expr.Queue{Num: uint16(c.config.QueueID)}
	if c.config.FailOpen {
		queue.Flag = expr.QueueFlagBypass
	}

	// only if no admin network policies are used
	if !divertAll {
		// ip saddr @podips-v4 queue flags bypass to 102
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV4}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v4"},
				queue,
			},
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV4}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v4"},
				queue,
			},
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV6}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v6"},
				queue,
			},
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 0x1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 0x1, Data: []uint8{unix.NFPROTO_IPV6}},
				&expr.Payload{DestRegister: 0x1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16},
				&expr.Lookup{SourceRegister: 0x1, DestRegister: 0x0, SetName: "podips-v6"},
				queue,
			},
		})
	} else {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				queue,
			},
		})
	}
}

func (c *Controller) cleanNFTablesRules(ctx context.Context) {
	klog.Infof("cleaning up nftable %s", c.config.NFTableName)
	nft, err := nftables.New()
	if err != nil {
		klog.Infof("network policies cleanup failure, can not start nftables:%v", err)
		return
	}
	// Add+Delete is idempotent and won't return an error if the table doesn't already
	// exist.
	table := &nftables.Table{
		Name:   c.config.NFTableName,
		Family: nftables.TableFamilyINet,
	}
	nft.DelTable(table)

	err = nft.Flush()
	if err != nil {
		klog.Infof("error deleting nftables rules %v", err)
	}
	klog.Infof("cleaned up nftable %s", c.config.NFTableName)
}
