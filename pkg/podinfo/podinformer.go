package podinfo

import (
	"maps"
	"slices"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	coreinformers "k8s.io/client-go/informers/core/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"sigs.k8s.io/kube-network-policies/pkg/api"
)

// LocalPodLister is optionally implemented by a LocalResolver (such as
// nri.NRIResolver) to list active local sandboxes on the node.
type LocalPodLister interface {
	LocalResolver
	ListPods() []*api.PodInfo
}

var (
	_ coreinformers.PodInformer      = &localPodInformer{}
	_ corelisters.PodLister          = &localPodLister{}
	_ corelisters.PodNamespaceLister = &localPodNamespaceLister{}
)

// NewLocalPodInformer returns a coreinformers.PodInformer whose Lister()
// overlays active local pod sandboxes from local on top of base without
// mutating objects stored in base's cache.
//
// Informer() (including event handlers, GetStore(), GetIndexer(), and
// HasSynced()) is returned unchanged from base and does not reflect the
// overlay. When base or local is nil, or local does not implement
// LocalPodLister, base is returned unchanged.
func NewLocalPodInformer(base coreinformers.PodInformer, local LocalResolver) (coreinformers.PodInformer, error) {
	if base == nil || local == nil {
		return base, nil
	}
	lr, ok := local.(LocalPodLister)
	if !ok {
		return base, nil
	}
	if err := ensurePodUIDIndex(base.Informer()); err != nil {
		return nil, err
	}
	return &localPodInformer{
		informer: base.Informer(),
		lister: &localPodLister{
			baseLister: base.Lister(),
			podIndexer: base.Informer().GetIndexer(),
			local:      lr,
		},
	}, nil
}

// ensurePodUIDIndex registers PodUIDIndex once on informer so NewLocalPodInformer
// and NewInformerProvider can share the same base pod informer in either order.
// It re-checks on error in case two callers race to add the index.
func ensurePodUIDIndex(informer cache.SharedIndexInformer) error {
	if _, ok := informer.GetIndexer().GetIndexers()[PodUIDIndex]; ok {
		return nil
	}
	err := informer.AddIndexers(cache.Indexers{
		PodUIDIndex: func(obj interface{}) ([]string, error) {
			pod, ok := obj.(*v1.Pod)
			if !ok {
				return []string{}, nil
			}
			return []string{api.PodUID(pod)}, nil
		},
	})
	if err != nil {
		if _, ok := informer.GetIndexer().GetIndexers()[PodUIDIndex]; ok {
			return nil
		}
		return err
	}
	return nil
}

type localPodInformer struct {
	informer cache.SharedIndexInformer
	lister   *localPodLister
}

func (p *localPodInformer) Informer() cache.SharedIndexInformer { return p.informer }
func (p *localPodInformer) Lister() corelisters.PodLister       { return p.lister }

type localPodLister struct {
	baseLister corelisters.PodLister
	podIndexer cache.Indexer
	local      LocalPodLister
}

func (l *localPodLister) List(selector labels.Selector) ([]*v1.Pod, error) {
	return l.list("", selector)
}

func (l *localPodLister) Pods(namespace string) corelisters.PodNamespaceLister {
	return &localPodNamespaceLister{lister: l, namespace: namespace}
}

// hasBaseUID reports whether the apiserver informer cache already contains a
// pod with uid (including mirror pods indexed by their static pod UID).
func (l *localPodLister) hasBaseUID(uid string) bool {
	if uid == "" {
		return false
	}
	objs, err := l.podIndexer.ByIndex(PodUIDIndex, uid)
	return err == nil && len(objs) > 0
}

// list merges apiserver pods with live local runtime sandboxes in two steps:
//  1. Read pods matching selector from baseLister (using authoritative
//     apiserver labels), overlaying live local IPs and stripping IPs
//     reassigned to another local pod.
//  2. Append active local sandboxes whose UID is not yet in the apiserver
//     cache so new pods are visible before the pod watch catches up.
func (l *localPodLister) list(namespace string, selector labels.Selector) ([]*v1.Pod, error) {
	var (
		basePods []*v1.Pod
		err      error
	)
	if namespace == "" {
		basePods, err = l.baseLister.List(selector)
	} else {
		basePods, err = l.baseLister.Pods(namespace).List(selector)
	}
	if err != nil {
		return nil, err
	}

	// Snapshot local runtime pods once so every pod in this List call sees one
	// consistent view of local IP ownership.
	localPods := l.local.ListPods()
	localByUID, ownerByIP := indexLocalPods(localPods)

	result := make([]*v1.Pod, 0, len(basePods))
	for _, pod := range basePods {
		result = append(result, overlayPod(pod, localByUID, ownerByIP))
	}

	// Step 2: add active local sandboxes not yet present in the apiserver cache.
	// Any sandbox whose UID is already in the cache was already handled (or
	// filtered out by its authoritative apiserver labels) in Step 1.
	for _, lp := range localPods {
		if len(lp.IPs) == 0 {
			continue
		}
		// Match indexLocalPods's first-wins rule if duplicate UIDs appear.
		if lp.UID != "" && localByUID[lp.UID] != lp {
			continue
		}
		if l.hasBaseUID(lp.UID) {
			continue
		}
		if namespace != "" && (lp.Namespace == nil || lp.Namespace.Name != namespace) {
			continue
		}
		if selector.Matches(labels.Set(lp.Labels)) {
			result = append(result, podFromInfo(lp))
		}
	}
	return result, nil
}

type localPodNamespaceLister struct {
	lister    *localPodLister
	namespace string
}

func (l *localPodNamespaceLister) List(selector labels.Selector) ([]*v1.Pod, error) {
	return l.lister.list(l.namespace, selector)
}

// Get prefers the apiserver pod (for authoritative labels, ports, and metadata)
// overlaid with local runtime IPs, falling back to local runtime sandboxes only
// when the pod is not yet in the apiserver cache.
func (l *localPodNamespaceLister) Get(name string) (*v1.Pod, error) {
	localPods := l.lister.local.ListPods()
	pod, err := l.lister.baseLister.Pods(l.namespace).Get(name)
	if err == nil {
		localByUID, ownerByIP := indexLocalPods(localPods)
		return overlayPod(pod, localByUID, ownerByIP), nil
	}
	for _, lp := range localPods {
		if len(lp.IPs) > 0 && lp.Namespace != nil && lp.Namespace.Name == l.namespace && lp.Name == name {
			return podFromInfo(lp), nil
		}
	}
	return nil, err
}

// indexLocalPods indexes active local sandboxes by pod UID and by IP for one
// Lister read. Entries without IPs or a UID are ignored so an empty runtime
// record cannot wipe apiserver IPs. If duplicate UIDs are present, the first
// entry wins.
func indexLocalPods(localPods []*api.PodInfo) (map[string]*api.PodInfo, map[string]string) {
	localByUID := make(map[string]*api.PodInfo, len(localPods))
	ownerByIP := make(map[string]string, len(localPods))
	for _, lp := range localPods {
		if len(lp.IPs) == 0 || lp.UID == "" {
			continue
		}
		if _, exists := localByUID[lp.UID]; exists {
			continue
		}
		localByUID[lp.UID] = lp
		for _, ip := range lp.IPs {
			ownerByIP[ip] = lp.UID
		}
	}
	return localByUID, ownerByIP
}

// overlayPod adjusts a cached apiserver pod using live local runtime state
// without mutating the cached object.
func overlayPod(pod *v1.Pod, localByUID map[string]*api.PodInfo, ownerByIP map[string]string) *v1.Pod {
	// Host-network pods use the node IP, never pod IPs from the runtime.
	if pod == nil || pod.Spec.HostNetwork {
		return pod
	}
	uid := api.PodUID(pod)
	// Case 1: this pod is actively running on this node; prefer its live
	// runtime IPs over the (potentially lagging) apiserver PodStatus.
	if lp := localByUID[uid]; lp != nil {
		return withLocalIPs(pod, lp)
	}
	// Case 2: this pod is remote or already stopped locally; strip any IP that
	// the local runtime has already assigned to a different active pod.
	return stripReassignedIPs(pod, uid, ownerByIP)
}

// withLocalIPs returns pod with lp's runtime IPs (and NodeName if unset).
// It returns pod unchanged when the IP set and NodeName already match, avoiding
// a copy and preserving the apiserver's primary IP ordering on dual-stack pods.
func withLocalIPs(pod *v1.Pod, lp *api.PodInfo) *v1.Pod {
	ipsEqual := sameIPSet(pod.Status.PodIPs, lp.IPs)
	needNode := pod.Spec.NodeName == "" && lp.Node != nil && lp.Node.Name != ""
	if ipsEqual && !needNode {
		return pod
	}
	cp := pod.DeepCopy()
	if !ipsEqual {
		setPodIPs(cp, lp.IPs)
	}
	if needNode {
		cp.Spec.NodeName = lp.Node.Name
	}
	return cp
}

// stripReassignedIPs removes any IP from pod that ownerByIP maps to a different
// local pod UID. It returns pod unchanged when no IP was reassigned.
func stripReassignedIPs(pod *v1.Pod, uid string, ownerByIP map[string]string) *v1.Pod {
	if uid == "" || len(pod.Status.PodIPs) == 0 || len(ownerByIP) == 0 {
		return pod
	}
	if !slices.ContainsFunc(pod.Status.PodIPs, func(p v1.PodIP) bool {
		owner, ok := ownerByIP[p.IP]
		return ok && owner != uid
	}) {
		return pod
	}
	kept := make([]string, 0, len(pod.Status.PodIPs)-1)
	for _, p := range pod.Status.PodIPs {
		if owner, ok := ownerByIP[p.IP]; !ok || owner == uid {
			kept = append(kept, p.IP)
		}
	}
	cp := pod.DeepCopy()
	setPodIPs(cp, kept)
	return cp
}

// podFromInfo constructs a minimal *v1.Pod from runtime metadata for sandboxes
// not yet present in the apiserver informer cache.
func podFromInfo(info *api.PodInfo) *v1.Pod {
	var ns, nodeName string
	if info.Namespace != nil {
		ns = info.Namespace.Name
	}
	if info.Node != nil {
		nodeName = info.Node.Name
	}
	pod := &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      info.Name,
			Namespace: ns,
			UID:       types.UID(info.UID),
			Labels:    maps.Clone(info.Labels),
		},
		Spec: v1.PodSpec{
			NodeName: nodeName,
		},
		Status: v1.PodStatus{
			Phase: v1.PodRunning,
		},
	}
	setPodIPs(pod, info.IPs)
	return pod
}

// sameIPSet compares IP sets regardless of order so netlink's IPv4-first
// fallback order does not overwrite an IPv6-primary pod's Status.PodIP.
func sameIPSet(podIPs []v1.PodIP, ips []string) bool {
	if len(podIPs) != len(ips) {
		return false
	}
	for _, ip := range ips {
		if !slices.ContainsFunc(podIPs, func(p v1.PodIP) bool { return p.IP == ip }) {
			return false
		}
	}
	for _, p := range podIPs {
		if !slices.Contains(ips, p.IP) {
			return false
		}
	}
	return true
}

func setPodIPs(pod *v1.Pod, ips []string) {
	if len(ips) == 0 {
		pod.Status.PodIP = ""
		pod.Status.PodIPs = nil
		return
	}
	pod.Status.PodIP = ips[0]
	pod.Status.PodIPs = make([]v1.PodIP, len(ips))
	for i, ip := range ips {
		pod.Status.PodIPs[i] = v1.PodIP{IP: ip}
	}
}
