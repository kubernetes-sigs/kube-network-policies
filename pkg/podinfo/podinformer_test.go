package podinfo

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/kube-network-policies/pkg/api"
)

type fakeOverlayResolver struct {
	pods []*api.PodInfo
}

func (f *fakeOverlayResolver) LookupPod(ip string) (string, bool) {
	for _, p := range f.pods {
		if slices.Contains(p.IPs, ip) {
			return p.UID, true
		}
	}
	return "", false
}

func (f *fakeOverlayResolver) GetPodInfoByIP(ip string) (*api.PodInfo, bool) {
	for _, p := range f.pods {
		if slices.Contains(p.IPs, ip) {
			return p, true
		}
	}
	return nil, false
}

func (f *fakeOverlayResolver) ListPods() []*api.PodInfo {
	return append([]*api.PodInfo(nil), f.pods...)
}

func TestNewLocalPodInformer_Passthrough(t *testing.T) {
	factory := informers.NewSharedInformerFactory(fake.NewSimpleClientset(), 0)
	base := factory.Core().V1().Pods()

	got, err := NewLocalPodInformer(base, nil)
	if err != nil || got != base {
		t.Fatalf("NewLocalPodInformer(base, nil) = (%v, %v), want (base, nil)", got, err)
	}
	got, err = NewLocalPodInformer(base, &fakeNRIResolver{})
	if err != nil || got != base {
		t.Fatalf("NewLocalPodInformer(base, basic) = (%v, %v), want (base, nil)", got, err)
	}
	wrapped, err := NewLocalPodInformer(base, &fakeOverlayResolver{})
	if err != nil || wrapped == base {
		t.Fatalf("NewLocalPodInformer(base, overlay) = (%v, %v), want wrapped informer", wrapped, err)
	}
	if reflect.TypeOf(wrapped.Informer()) != reflect.TypeOf(base.Informer()) || wrapped.Informer().GetIndexer() != base.Informer().GetIndexer() {
		t.Fatalf("wrapped.Informer() changed type or indexer from base.Informer()")
	}
}

func TestLocalPodInformer_ListerOverlay(t *testing.T) {
	factory := informers.NewSharedInformerFactory(fake.NewSimpleClientset(), 0)
	base := factory.Core().V1().Pods()
	nsInformer := factory.Core().V1().Namespaces()

	local := &fakeOverlayResolver{}
	wrapped, err := NewLocalPodInformer(base, local)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewInformerProvider(base, nsInformer, nil, local, nil); err != nil {
		t.Fatalf("NewInformerProvider() after NewLocalPodInformer() failed: %v", err)
	}

	addPod := func(name string, uid types.UID, node, ip string, phase v1.PodPhase, lbls map[string]string, hostNet bool) *v1.Pod {
		p := makePodWithUID("ns", name, uid, ip, phase)
		p.Spec.NodeName = node
		p.Spec.HostNetwork = hostNet
		p.Labels = lbls
		if err := base.Informer().GetIndexer().Add(p); err != nil {
			t.Fatal(err)
		}
		return p
	}

	web := map[string]string{"app": "web"}
	other := map[string]string{"app": "other"}

	pending := addPod("pending", "uid-pending", "node1", "", v1.PodPending, web, false)
	addPod("relabeled", "uid-relabeled", "node1", "10.0.0.2", v1.PodRunning, other, false)
	addPod("stale", "uid-stale", "node1", "10.0.0.3", v1.PodRunning, web, false)
	addPod("finished", "uid-fin", "node1", "10.0.0.6", v1.PodSucceeded, web, false)
	addPod("finished-relabeled", "uid-fin-re", "node1", "10.0.0.10", v1.PodFailed, other, false)
	addPod("keep-ip", "uid-keep", "node1", "10.0.0.11", v1.PodRunning, web, false)
	remote := addPod("remote", "uid-remote", "node2", "10.0.0.4", v1.PodRunning, web, false)
	hostnet := addPod("hostnet", "uid-host", "node1", "192.168.1.1", v1.PodRunning, web, true)
	v6Primary := addPod("v6primary", "uid-v6p", "node1", "fd00::12", v1.PodRunning, web, false)
	v6Primary.Status.PodIPs = []v1.PodIP{{IP: "fd00::12"}, {IP: "10.0.0.12"}}
	if err := base.Informer().GetIndexer().Update(v6Primary); err != nil {
		t.Fatal(err)
	}
	addPod("restarted", "uid-restart", "node1", "10.0.0.13", v1.PodRunning, web, false)
	addPod("web-0", "uid-web0-new", "node2", "10.0.0.14", v1.PodRunning, web, false)

	mirror := makePodWithUID("ns", "static-node1", "mirror-uid", "", v1.PodPending)
	mirror.Annotations = map[string]string{"kubernetes.io/config.mirror": "static-uid"}
	mirror.Spec.NodeName = "node1"
	mirror.Labels = web
	if err := base.Informer().GetIndexer().Add(mirror); err != nil {
		t.Fatal(err)
	}

	local.pods = []*api.PodInfo{
		{Name: "pending", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-pending", Labels: web, IPs: []string{"10.0.0.1", "fd00::1"}},
		{Name: "brandnew", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-new", Labels: web, IPs: []string{"10.0.0.5"}},
		{Name: "relabeled", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-relabeled", Labels: web, IPs: []string{"10.0.0.2"}},
		{Name: "finished-relabeled", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-fin-re", Labels: web, IPs: []string{"10.0.0.10"}},
		{Name: "keep-ip", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-keep", Labels: web, IPs: nil},
		{Name: "unmanaged", Namespace: &api.Namespace{Name: "other-ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-unmanaged", Labels: other, IPs: []string{"10.0.0.3", "10.0.0.6"}},
		{Name: "hostnet", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-host", Labels: web, IPs: []string{"10.0.0.88"}},
		{Name: "v6primary", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-v6p", Labels: web, IPs: []string{"10.0.0.12", "fd00::12"}},
		{Name: "restarted", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-restart", Labels: web, IPs: []string{"10.0.0.20", "fd00::20"}},
		{Name: "web-0", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-web0-old", Labels: web, IPs: []string{"10.0.0.30"}},
		{Name: "static-node1", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "static-uid", Labels: web, IPs: []string{"10.0.0.7"}},
		// Duplicate UID should be skipped defensively.
		{Name: "brandnew", Namespace: &api.Namespace{Name: "ns"}, Node: &api.Node{Name: "node1"}, UID: "uid-new", Labels: web, IPs: []string{"10.0.0.99"}},
	}

	pods, err := wrapped.Lister().Pods("ns").List(labels.SelectorFromSet(web))
	if err != nil {
		t.Fatal(err)
	}
	var gotLocalIPs []string
	var sawRemoteSamePtr, sawHostSamePtr, sawV6SamePtr bool
	for _, p := range pods {
		switch p.Name {
		case "remote":
			sawRemoteSamePtr = (p == remote)
			continue
		case "hostnet":
			sawHostSamePtr = (p == hostnet)
			if !p.Spec.HostNetwork {
				t.Errorf("hostnet pod lost HostNetwork=true")
			}
			continue
		case "v6primary":
			sawV6SamePtr = (p == v6Primary)
		case "web-0":
			if p.Spec.NodeName == "node2" {
				continue
			}
		case "finished-relabeled", "relabeled":
			t.Errorf("relabeled pod %s matched stale NRI label", p.Name)
		}
		for _, ip := range p.Status.PodIPs {
			gotLocalIPs = append(gotLocalIPs, ip.IP)
		}
	}
	slices.Sort(gotLocalIPs)
	wantLocalIPs := []string{
		"10.0.0.1", "10.0.0.11", "10.0.0.12", "10.0.0.20",
		"10.0.0.30", "10.0.0.5", "10.0.0.7",
		"fd00::1", "fd00::12", "fd00::20",
	}
	if !slices.Equal(gotLocalIPs, wantLocalIPs) {
		t.Errorf("local web IPs = %v, want %v", gotLocalIPs, wantLocalIPs)
	}
	if !sawRemoteSamePtr {
		t.Errorf("remote pod was copied instead of returning cached pointer")
	}
	if !sawHostSamePtr {
		t.Errorf("hostnet pod was copied instead of returning cached pointer")
	}
	if !sawV6SamePtr || !slices.Equal(v6Primary.Status.PodIPs, []v1.PodIP{{IP: "fd00::12"}, {IP: "10.0.0.12"}}) {
		t.Errorf("v6primary was copied or reordered: samePtr=%v podIPs=%v", sawV6SamePtr, v6Primary.Status.PodIPs)
	}
	if len(pending.Status.PodIPs) != 0 {
		t.Errorf("cached pending pod was mutated: %v", pending.Status.PodIPs)
	}

	// Get checks: brandnew, cross-namespace reassigned IP strip, 0-IP preservation, restart overlay, mirror pod, base-first UID precedence.
	gotNew, err := wrapped.Lister().Pods("ns").Get("brandnew")
	if err != nil || gotNew.Status.PodIP != "10.0.0.5" || gotNew.Spec.NodeName != "node1" {
		t.Errorf("Get(brandnew) = (%v, %v), want IP 10.0.0.5 on node1", gotNew, err)
	}
	gotStale, err := wrapped.Lister().Pods("ns").Get("stale")
	if err != nil || len(gotStale.Status.PodIPs) != 0 {
		t.Errorf("Get(stale) = (%v, %v), want reassigned IP stripped", gotStale, err)
	}
	gotKeep, err := wrapped.Lister().Pods("ns").Get("keep-ip")
	if err != nil || !slices.Equal(gotKeep.Status.PodIPs, []v1.PodIP{{IP: "10.0.0.11"}}) {
		t.Errorf("Get(keep-ip) = (%v, %v), want apiserver IP 10.0.0.11 preserved", gotKeep, err)
	}
	gotRestarted, err := wrapped.Lister().Pods("ns").Get("restarted")
	if err != nil || !slices.Equal(gotRestarted.Status.PodIPs, []v1.PodIP{{IP: "10.0.0.20"}, {IP: "fd00::20"}}) {
		t.Errorf("Get(restarted) = (%v, %v), want overlaid [10.0.0.20 fd00::20]", gotRestarted, err)
	}
	gotMirror, err := wrapped.Lister().Pods("ns").Get("static-node1")
	if err != nil || gotMirror.Status.PodIP != "10.0.0.7" || len(gotMirror.Spec.Containers[0].Ports) != 1 {
		t.Errorf("Get(static-node1) = (%v, %v), want mirror pod with IP 10.0.0.7 and informer ports", gotMirror, err)
	}
	gotWeb0, err := wrapped.Lister().Pods("ns").Get("web-0")
	if err != nil || gotWeb0.UID != "uid-web0-new" {
		t.Errorf("Get(web-0) = (%v, %v), want base UID uid-web0-new", gotWeb0, err)
	}
}

func TestIndexLocalPods(t *testing.T) {
	p1 := &api.PodInfo{UID: "u1", Name: "p1", IPs: []string{"10.0.0.1", "fd00::1"}}
	p1Dup := &api.PodInfo{UID: "u1", Name: "p1-dup", IPs: []string{"10.0.0.99"}}
	p2 := &api.PodInfo{UID: "u2", Name: "p2", IPs: []string{"10.0.0.2"}}
	noIPs := &api.PodInfo{UID: "u3", Name: "no-ips"}
	noUID := &api.PodInfo{Name: "no-uid", IPs: []string{"10.0.0.4"}}

	tests := []struct {
		name      string
		in        []*api.PodInfo
		wantByUID map[string]*api.PodInfo
		wantByIP  map[string]string
	}{
		{
			name:      "empty",
			in:        nil,
			wantByUID: map[string]*api.PodInfo{},
			wantByIP:  map[string]string{},
		},
		{
			name:      "skips missing UID/IPs and keeps first entry on duplicate UID",
			in:        []*api.PodInfo{noIPs, noUID, p1, p1Dup, p2},
			wantByUID: map[string]*api.PodInfo{"u1": p1, "u2": p2},
			wantByIP:  map[string]string{"10.0.0.1": "u1", "fd00::1": "u1", "10.0.0.2": "u2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotByUID, gotByIP := indexLocalPods(tt.in)
			if !maps.Equal(gotByUID, tt.wantByUID) {
				t.Errorf("localByUID = %v, want %v", gotByUID, tt.wantByUID)
			}
			if !maps.Equal(gotByIP, tt.wantByIP) {
				t.Errorf("ownerByIP = %v, want %v", gotByIP, tt.wantByIP)
			}
		})
	}
}

func TestOverlayPod(t *testing.T) {
	newPod := func(uid types.UID, node string, hostNet bool, mirrorUID string, ips ...string) *v1.Pod {
		p := &v1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ns", UID: uid},
			Spec:       v1.PodSpec{NodeName: node, HostNetwork: hostNet},
		}
		if mirrorUID != "" {
			p.Annotations = map[string]string{"kubernetes.io/config.mirror": mirrorUID}
		}
		setPodIPs(p, ips)
		return p
	}

	localByUID := map[string]*api.PodInfo{
		"u-local":  {UID: "u-local", Node: &api.Node{Name: "node1"}, IPs: []string{"10.0.0.10", "fd00::10"}},
		"u-host":   {UID: "u-host", Node: &api.Node{Name: "node1"}, IPs: []string{"10.0.0.99"}},
		"u-static": {UID: "u-static", Node: &api.Node{Name: "node1"}, IPs: []string{"10.0.0.20"}},
	}
	ownerByIP := map[string]string{
		"10.0.0.10": "u-local",
		"fd00::10":  "u-local",
		"10.0.0.99": "u-host",
		"10.0.0.20": "u-static",
	}

	t.Run("nil pod", func(t *testing.T) {
		if got := overlayPod(nil, localByUID, ownerByIP); got != nil {
			t.Errorf("overlayPod(nil) = %v, want nil", got)
		}
	})

	tests := []struct {
		name        string
		pod         *v1.Pod
		wantSamePtr bool
		wantPodIP   string
		wantIPs     []v1.PodIP
		wantNode    string
	}{
		{
			name:        "hostNetwork untouched even if UID and IP exist in local maps",
			pod:         newPod("u-host", "node1", true, "", "10.0.0.10"),
			wantSamePtr: true,
			wantPodIP:   "10.0.0.10",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.10"}},
			wantNode:    "node1",
		},
		{
			name:        "active local pod overlays IPs and NodeName without mutating input",
			pod:         newPod("u-local", "", false, ""),
			wantSamePtr: false,
			wantPodIP:   "10.0.0.10",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.10"}, {IP: "fd00::10"}},
			wantNode:    "node1",
		},
		{
			name:        "mirror pod matches static pod UID",
			pod:         newPod("u-mirror", "node1", false, "u-static"),
			wantSamePtr: false,
			wantPodIP:   "10.0.0.20",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.20"}},
			wantNode:    "node1",
		},
		{
			name:        "remote pod with uncontested IP returned without copy",
			pod:         newPod("u-remote", "node2", false, "", "10.0.0.50"),
			wantSamePtr: true,
			wantPodIP:   "10.0.0.50",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.50"}},
			wantNode:    "node2",
		},
		{
			name:        "stale pod with reassigned IP has IP stripped",
			pod:         newPod("u-stale", "node1", false, "", "10.0.0.10"),
			wantSamePtr: false,
			wantPodIP:   "",
			wantIPs:     nil,
			wantNode:    "node1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origIPs := slices.Clone(tt.pod.Status.PodIPs)
			origNode := tt.pod.Spec.NodeName
			got := overlayPod(tt.pod, localByUID, ownerByIP)
			if (got == tt.pod) != tt.wantSamePtr {
				t.Errorf("samePtr = %v, want %v", got == tt.pod, tt.wantSamePtr)
			}
			if got.Status.PodIP != tt.wantPodIP {
				t.Errorf("PodIP = %q, want %q", got.Status.PodIP, tt.wantPodIP)
			}
			if !slices.Equal(got.Status.PodIPs, tt.wantIPs) {
				t.Errorf("PodIPs = %v, want %v", got.Status.PodIPs, tt.wantIPs)
			}
			if got.Spec.NodeName != tt.wantNode {
				t.Errorf("NodeName = %q, want %q", got.Spec.NodeName, tt.wantNode)
			}
			if !slices.Equal(tt.pod.Status.PodIPs, origIPs) || tt.pod.Spec.NodeName != origNode {
				t.Errorf("input pod was mutated: IPs=%v NodeName=%q", tt.pod.Status.PodIPs, tt.pod.Spec.NodeName)
			}
		})
	}
}

func TestWithLocalIPs(t *testing.T) {
	tests := []struct {
		name        string
		podNode     string
		podIPs      []string
		lp          *api.PodInfo
		wantSamePtr bool
		wantPodIP   string
		wantIPs     []v1.PodIP
		wantNode    string
	}{
		{
			name:        "same IP set in reversed dual-stack order preserves cached pod without copy",
			podNode:     "node1",
			podIPs:      []string{"fd00::1", "10.0.0.1"},
			lp:          &api.PodInfo{Node: &api.Node{Name: "node1"}, IPs: []string{"10.0.0.1", "fd00::1"}},
			wantSamePtr: true,
			wantPodIP:   "fd00::1",
			wantIPs:     []v1.PodIP{{IP: "fd00::1"}, {IP: "10.0.0.1"}},
			wantNode:    "node1",
		},
		{
			name:        "same IP set fills missing NodeName on a copy",
			podNode:     "",
			podIPs:      []string{"10.0.0.1"},
			lp:          &api.PodInfo{Node: &api.Node{Name: "node1"}, IPs: []string{"10.0.0.1"}},
			wantSamePtr: false,
			wantPodIP:   "10.0.0.1",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.1"}},
			wantNode:    "node1",
		},
		{
			name:        "nil lp.Node with empty NodeName and matching IPs returns cached pod",
			podNode:     "",
			podIPs:      []string{"10.0.0.1"},
			lp:          &api.PodInfo{IPs: []string{"10.0.0.1"}},
			wantSamePtr: true,
			wantPodIP:   "10.0.0.1",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.1"}},
			wantNode:    "",
		},
		{
			name:        "different IPs replaced on a copy",
			podNode:     "node1",
			podIPs:      []string{"10.0.0.1"},
			lp:          &api.PodInfo{Node: &api.Node{Name: "node1"}, IPs: []string{"10.0.0.2", "fd00::2"}},
			wantSamePtr: false,
			wantPodIP:   "10.0.0.2",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.2"}, {IP: "fd00::2"}},
			wantNode:    "node1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := &v1.Pod{Spec: v1.PodSpec{NodeName: tt.podNode}}
			setPodIPs(pod, tt.podIPs)
			origIPs := slices.Clone(pod.Status.PodIPs)

			got := withLocalIPs(pod, tt.lp)
			if (got == pod) != tt.wantSamePtr {
				t.Errorf("samePtr = %v, want %v", got == pod, tt.wantSamePtr)
			}
			if got.Status.PodIP != tt.wantPodIP || !slices.Equal(got.Status.PodIPs, tt.wantIPs) || got.Spec.NodeName != tt.wantNode {
				t.Errorf("got (PodIP=%q PodIPs=%v NodeName=%q), want (%q %v %q)",
					got.Status.PodIP, got.Status.PodIPs, got.Spec.NodeName, tt.wantPodIP, tt.wantIPs, tt.wantNode)
			}
			if !slices.Equal(pod.Status.PodIPs, origIPs) || pod.Spec.NodeName != tt.podNode {
				t.Errorf("input pod was mutated")
			}
		})
	}
}

func TestStripReassignedIPs(t *testing.T) {
	tests := []struct {
		name        string
		uid         string
		podIPs      []string
		ownerByIP   map[string]string
		wantSamePtr bool
		wantPodIP   string
		wantIPs     []v1.PodIP
	}{
		{
			name:        "empty uid skips stripping",
			uid:         "",
			podIPs:      []string{"10.0.0.1"},
			ownerByIP:   map[string]string{"10.0.0.1": "other"},
			wantSamePtr: true,
			wantPodIP:   "10.0.0.1",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.1"}},
		},
		{
			name:        "empty ownerByIP returns cached pod",
			uid:         "u1",
			podIPs:      []string{"10.0.0.1"},
			ownerByIP:   nil,
			wantSamePtr: true,
			wantPodIP:   "10.0.0.1",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.1"}},
		},
		{
			name:        "same owner and unowned IPs kept without copy",
			uid:         "u1",
			podIPs:      []string{"10.0.0.1", "fd00::1"},
			ownerByIP:   map[string]string{"10.0.0.1": "u1"},
			wantSamePtr: true,
			wantPodIP:   "10.0.0.1",
			wantIPs:     []v1.PodIP{{IP: "10.0.0.1"}, {IP: "fd00::1"}},
		},
		{
			name:        "partial dual-stack reassignment keeps remaining IP and updates PodIP",
			uid:         "u1",
			podIPs:      []string{"10.0.0.1", "fd00::1"},
			ownerByIP:   map[string]string{"10.0.0.1": "u2"},
			wantSamePtr: false,
			wantPodIP:   "fd00::1",
			wantIPs:     []v1.PodIP{{IP: "fd00::1"}},
		},
		{
			name:        "all IPs reassigned clears PodIP and PodIPs",
			uid:         "u1",
			podIPs:      []string{"10.0.0.1", "fd00::1"},
			ownerByIP:   map[string]string{"10.0.0.1": "u2", "fd00::1": "u3"},
			wantSamePtr: false,
			wantPodIP:   "",
			wantIPs:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := &v1.Pod{}
			setPodIPs(pod, tt.podIPs)
			origPodIP := pod.Status.PodIP
			origIPs := slices.Clone(pod.Status.PodIPs)

			got := stripReassignedIPs(pod, tt.uid, tt.ownerByIP)
			if (got == pod) != tt.wantSamePtr {
				t.Errorf("samePtr = %v, want %v", got == pod, tt.wantSamePtr)
			}
			if got.Status.PodIP != tt.wantPodIP || !slices.Equal(got.Status.PodIPs, tt.wantIPs) {
				t.Errorf("got (PodIP=%q PodIPs=%v), want (%q %v)", got.Status.PodIP, got.Status.PodIPs, tt.wantPodIP, tt.wantIPs)
			}
			if pod.Status.PodIP != origPodIP || !slices.Equal(pod.Status.PodIPs, origIPs) {
				t.Errorf("input pod was mutated")
			}
		})
	}
}

func TestPodFromInfo(t *testing.T) {
	t.Run("full PodInfo clones labels and populates dual-stack IPs", func(t *testing.T) {
		srcLabels := map[string]string{"app": "web"}
		info := &api.PodInfo{
			Name:      "web-1",
			Namespace: &api.Namespace{Name: "prod"},
			Node:      &api.Node{Name: "node1"},
			UID:       "uid-1",
			Labels:    srcLabels,
			IPs:       []string{"10.0.0.1", "fd00::1"},
		}
		got := podFromInfo(info)
		if got.Name != "web-1" || got.Namespace != "prod" || got.UID != "uid-1" || got.Spec.NodeName != "node1" || got.Status.Phase != v1.PodRunning {
			t.Fatalf("unexpected pod metadata/spec/phase: %+v", got)
		}
		if got.Status.PodIP != "10.0.0.1" || !slices.Equal(got.Status.PodIPs, []v1.PodIP{{IP: "10.0.0.1"}, {IP: "fd00::1"}}) {
			t.Fatalf("unexpected IPs: PodIP=%q PodIPs=%v", got.Status.PodIP, got.Status.PodIPs)
		}
		got.Labels["mutated"] = "yes"
		if _, ok := srcLabels["mutated"]; ok {
			t.Errorf("podFromInfo shared Labels map with source PodInfo")
		}
	})

	t.Run("nil Namespace, Node, Labels, and empty IPs", func(t *testing.T) {
		got := podFromInfo(&api.PodInfo{Name: "bare", UID: "uid-bare"})
		if got.Name != "bare" || got.Namespace != "" || got.Spec.NodeName != "" || got.Status.PodIP != "" || got.Status.PodIPs != nil {
			t.Errorf("unexpected bare pod: %+v", got)
		}
	})
}

func TestSameIPSet(t *testing.T) {
	tests := []struct {
		name   string
		podIPs []v1.PodIP
		ips    []string
		want   bool
	}{
		{name: "both empty", want: true},
		{name: "different lengths", podIPs: []v1.PodIP{{IP: "10.0.0.1"}}, ips: []string{"10.0.0.1", "fd00::1"}, want: false},
		{name: "same order", podIPs: []v1.PodIP{{IP: "10.0.0.1"}, {IP: "fd00::1"}}, ips: []string{"10.0.0.1", "fd00::1"}, want: true},
		{name: "reversed dual-stack order", podIPs: []v1.PodIP{{IP: "fd00::1"}, {IP: "10.0.0.1"}}, ips: []string{"10.0.0.1", "fd00::1"}, want: true},
		{name: "same length different IPs", podIPs: []v1.PodIP{{IP: "10.0.0.1"}}, ips: []string{"10.0.0.2"}, want: false},
		{name: "duplicate in podIPs vs distinct ips", podIPs: []v1.PodIP{{IP: "10.0.0.1"}, {IP: "10.0.0.1"}}, ips: []string{"10.0.0.1", "fd00::1"}, want: false},
		{name: "distinct podIPs vs duplicate in ips", podIPs: []v1.PodIP{{IP: "10.0.0.1"}, {IP: "fd00::1"}}, ips: []string{"10.0.0.1", "10.0.0.1"}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sameIPSet(tt.podIPs, tt.ips); got != tt.want {
				t.Errorf("sameIPSet(%v, %v) = %v, want %v", tt.podIPs, tt.ips, got, tt.want)
			}
		})
	}
}

func TestSetPodIPs(t *testing.T) {
	tests := []struct {
		name      string
		initial   []string
		ips       []string
		wantPodIP string
		wantIPs   []v1.PodIP
	}{
		{name: "single IP", ips: []string{"10.0.0.1"}, wantPodIP: "10.0.0.1", wantIPs: []v1.PodIP{{IP: "10.0.0.1"}}},
		{name: "dual-stack", ips: []string{"fd00::1", "10.0.0.1"}, wantPodIP: "fd00::1", wantIPs: []v1.PodIP{{IP: "fd00::1"}, {IP: "10.0.0.1"}}},
		{name: "empty clears existing IPs", initial: []string{"10.0.0.1", "fd00::1"}, ips: nil, wantPodIP: "", wantIPs: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := &v1.Pod{}
			setPodIPs(pod, tt.initial)
			setPodIPs(pod, tt.ips)
			if pod.Status.PodIP != tt.wantPodIP || !slices.Equal(pod.Status.PodIPs, tt.wantIPs) {
				t.Errorf("got (PodIP=%q PodIPs=%v), want (%q %v)", pod.Status.PodIP, pod.Status.PodIPs, tt.wantPodIP, tt.wantIPs)
			}
		})
	}
}
