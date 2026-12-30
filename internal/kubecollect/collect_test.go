package kubecollect

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

// fakeCluster answers reads from memory: one page of namespaces, two of pods.
type fakeCluster struct {
	user, uid string
	body      map[netguard.ClusterRead]string // replaces the answer
	onRead    func(netguard.ClusterRead) error
	reads     []string
	rejected  []netguard.ClusterRead
}

func (f *fakeCluster) Target() string             { return "prod" }
func (f *fakeCluster) Expected() (string, string) { return "auditor", "cluster-uid" }
func (f *fakeCluster) Reject(r netguard.ClusterRead) error {
	f.rejected = append(f.rejected, r)
	return nil
}
func (f *fakeCluster) Read(ctx context.Context, what netguard.ClusterRead, next string) ([]byte, error) {
	f.reads = append(f.reads, fmt.Sprintf("%d:%s", what, next))
	if f.onRead != nil {
		if err := f.onRead(what); err != nil {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if body, ok := f.body[what]; ok {
		return []byte(body), nil
	}
	switch what {
	case netguard.ClusterWhoAmI:
		return fmt.Appendf(nil, `{"status":{"userInfo":{"username":%q}}}`, orElse(f.user, "auditor")), nil
	case netguard.ClusterSystemNamespace:
		return fmt.Appendf(nil, `{"metadata":{"uid":%q}}`, orElse(f.uid, "cluster-uid")), nil
	case netguard.ClusterNamespaces:
		return []byte(`{"items":[{"metadata":{"name":"default"}}]}`), nil
	}
	name, following := "one", "t2"
	if next == "t2" {
		name, following = "two", ""
	}
	return fmt.Appendf(nil, `{"metadata":{"continue":%q},"items":[{"metadata":{"namespace":"default","name":%q},"spec":{"containers":[{"securityContext":{"privileged":true}}]}}]}`, following, name), nil
}

func orElse(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

func TestNativeCollectionIdentityAndScope(t *testing.T) {
	for name, tc := range map[string]struct {
		cluster fakeCluster
		wantOK  bool
		reads   int
	}{
		"valid":         {fakeCluster{}, true, 5},
		"wrong user":    {fakeCluster{user: "other"}, false, 1},
		"wrong cluster": {fakeCluster{uid: "other"}, false, 2},
		"malformed":     {fakeCluster{body: map[netguard.ClusterRead]string{netguard.ClusterPods: "not json"}}, false, 4},
		"no items":      {fakeCluster{body: map[netguard.ClusterRead]string{netguard.ClusterPods: "{}"}}, false, 4},
		"token loops": {fakeCluster{body: map[netguard.ClusterRead]string{
			netguard.ClusterPods: `{"metadata":{"continue":"again"},"items":[]}`}}, false, 5},
	} {
		t.Run(name, func(t *testing.T) {
			f := tc.cluster
			raw, err := collect(context.Background(), &f)
			if (err == nil) != tc.wantOK || len(f.reads) != tc.reads {
				t.Fatalf("err=%v reads=%v", err, f.reads)
			}
			if !tc.wantOK {
				return
			}
			snap, err := infra.ParseK8sSnapshot(raw)
			if err != nil || len(snap.Workloads) != 2 || !snap.Workloads[0].Privileged {
				t.Fatalf("snapshot=%s err=%v", raw, err)
			}
			if bytes.Contains(raw, []byte("automount_sa_token")) {
				t.Fatal("asserted an unobserved ServiceAccount default")
			}
		})
	}
}

func TestControllerTemplatesAndUnavailableReads(t *testing.T) {
	f := &fakeCluster{body: map[netguard.ClusterRead]string{
		netguard.ClusterDeployments:  `{"items":[{"metadata":{"namespace":"prod","name":"web"},"spec":{"template":{"spec":{"containers":[{"securityContext":{"privileged":true}}]}}}}]}`,
		netguard.ClusterStatefulSets: `{"items":[]}`,
		netguard.ClusterDaemonSets:   `{"items":[]}`,
		netguard.ClusterJobs:         `{"items":[]}`,
		netguard.ClusterCronJobs:     `{"items":[{"metadata":{"namespace":"prod","name":"nightly"},"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"securityContext":{"privileged":true}}]}}}}}}]}`,
	}, onRead: func(r netguard.ClusterRead) error {
		if r == netguard.ClusterStatefulSets {
			return netguard.ErrCluster
		}
		return nil
	}}
	raw, err := collect(context.Background(), f, []string{"k8s-workloads"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{[]byte("deployment/web"), []byte("cronjob/nightly"), []byte("workloads.statefulset")} {
		if !bytes.Contains(raw, want) {
			t.Fatalf("missing %s", want)
		}
	}
}

// The API server's answers are parsed by the process that holds the
// credential, so no answer may crash it or yield a snapshot that does not parse.
func FuzzCollect(f *testing.F) {
	f.Add(`{"items":[{"metadata":{"name":"default"}}]}`, `{"items":[]}`)
	f.Add(`{"items":[{}]}`, `{"items":[{"metadata":{"namespace":"a","name":"b"},"spec":{"volumes":[{"hostPath":{}}],"containers":[null]}}]}`)
	f.Add(`not json`, `{"metadata":{"continue":"x"},"items":[]}`)
	f.Fuzz(func(t *testing.T, namespaces, pods string) {
		c := &fakeCluster{body: map[netguard.ClusterRead]string{netguard.ClusterNamespaces: namespaces, netguard.ClusterPods: pods}}
		raw, err := collect(context.Background(), c)
		if err != nil {
			return
		}
		if _, err := infra.ParseK8sSnapshot(raw); err != nil {
			t.Fatalf("unparsable snapshot %q: %v", raw, err)
		}
	})
}
