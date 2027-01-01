// Package kubecollect turns the reads of a pinned cluster connection into an
// inventory snapshot. It has no network access and no credential: the guard
// makes each request (ADR-0017, ADR-0019).
package kubecollect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const maxPages = 100

var errCollection = errors.New("kubernetes collection failed")

// cluster is the part of netguard.Cluster a collection uses.
type cluster interface {
	Read(ctx context.Context, read netguard.ClusterRead, next string) ([]byte, error)
	Reject(netguard.ClusterRead) error
	Expected() (username, uid string)
	Target() string
}

// Guard is the part of netguard.Guard a collection uses.
type Guard interface {
	OpenCluster(target string) (*netguard.Cluster, error)
}

// Collect reads only the explicitly supported resources for one granted cluster.
// Any identity, authorization, transport or size failure aborts the collection.
// mode is the grant's connection_isolation: its acknowledgement that the
// collector is restricted by application code only (ADR-0020).
func Collect(ctx context.Context, g Guard, target, mode string, modules ...[]string) ([]byte, error) {
	if mode != "application_only" {
		return nil, errCollection
	}
	c, err := g.OpenCluster(target)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errCollection, err)
	}
	defer c.Close()
	return collect(ctx, c, modules...)
}

// read fetches and decodes one response.
func read(ctx context.Context, c cluster, what netguard.ClusterRead, next string, dst any) error {
	raw, err := c.Read(ctx, what, next)
	if err != nil {
		return errCollection
	}
	if json.Unmarshal(raw, dst) != nil {
		_ = c.Reject(what)
		return errCollection
	}
	return nil
}

type metadata struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	UID         string            `json:"uid"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

type list[T any] struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []T `json:"items"`
}

type pod struct {
	Metadata metadata `json:"metadata"`
	Spec     podSpec  `json:"spec"`
	kind     string
}
type podSpec struct {
	HostNetwork, HostPID, HostIPC bool
	ServiceAccountName            string
	AutomountServiceAccountToken  *bool
	SecurityContext               struct {
		RunAsNonRoot *bool
		RunAsUser    *int64
	}
	Containers          []container
	InitContainers      []container
	EphemeralContainers []container
	Volumes             []struct{ HostPath json.RawMessage }
}
type controller struct {
	Metadata metadata `json:"metadata"`
	Spec     struct {
		Template struct {
			Spec *podSpec `json:"spec"`
		} `json:"template"`
		JobTemplate struct {
			Spec struct {
				Template struct {
					Spec *podSpec `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}
type container struct {
	SecurityContext struct {
		Privileged, RunAsNonRoot, ReadOnlyRootFilesystem *bool
		RunAsUser                                        *int64
	}
	Ports []struct{ ContainerPort int }
}

type namespace struct {
	Metadata metadata `json:"metadata"`
}

var (
	namespaceList list[namespace]
	podList       list[pod]
)

// pages follows continue tokens until the list ends. The second argument only
// names the element type.
func pages[T any](get func(next string, page any) error, _ list[T]) ([]T, error) {
	var items []T
	next := ""
	seen := map[string]bool{}
	for i := 0; i < maxPages; i++ {
		var page list[T]
		if err := get(next, &page); err != nil {
			return nil, err
		}
		if page.Items == nil {
			return nil, errCollection
		}
		items = append(items, page.Items...)
		if len(page.Items) > 500 || len(items) > 20000 {
			return nil, errCollection
		}
		next = page.Metadata.Continue
		if next == "" {
			return items, nil
		}
		if seen[next] {
			return nil, errCollection
		}
		seen[next] = true
	}
	return nil, errCollection
}

// verifyIdentity refuses a credential or cluster other than the bound ones,
// before any inventory is read.
func verifyIdentity(ctx context.Context, c cluster) error {
	username, uid := c.Expected()
	var identity struct {
		Status struct {
			UserInfo struct {
				Username string `json:"username"`
			} `json:"userInfo"`
		} `json:"status"`
	}
	if err := read(ctx, c, netguard.ClusterWhoAmI, "", &identity); err != nil {
		return err
	}
	if identity.Status.UserInfo.Username != username {
		_ = c.Reject(netguard.ClusterWhoAmI)
		return fmt.Errorf("%w: credential identity mismatch", errCollection)
	}
	var system struct {
		Metadata metadata `json:"metadata"`
	}
	if err := read(ctx, c, netguard.ClusterSystemNamespace, "", &system); err != nil {
		return err
	}
	if system.Metadata.UID != uid {
		_ = c.Reject(netguard.ClusterSystemNamespace)
		return fmt.Errorf("%w: cluster identity mismatch", errCollection)
	}
	return nil
}

func collect(ctx context.Context, c cluster, modules ...[]string) ([]byte, error) {
	if err := verifyIdentity(ctx, c); err != nil {
		return nil, err
	}
	get := func(what netguard.ClusterRead) func(string, any) error {
		return func(next string, page any) error { return read(ctx, c, what, next, page) }
	}
	namespaces, err := pages(get(netguard.ClusterNamespaces), namespaceList)
	if err != nil {
		return nil, err
	}
	pods, err := pages(get(netguard.ClusterPods), podList)
	if err != nil {
		return nil, err
	}
	var missing []string
	if len(modules) > 0 && slices.Contains(modules[0], "k8s-workloads") {
		for _, r := range []struct {
			read netguard.ClusterRead
			kind string
		}{{netguard.ClusterDeployments, "deployment"}, {netguard.ClusterStatefulSets, "statefulset"},
			{netguard.ClusterDaemonSets, "daemonset"}, {netguard.ClusterJobs, "job"}, {netguard.ClusterCronJobs, "cronjob"}} {
			items, err := pages(get(r.read), list[controller]{})
			if err != nil {
				// Preserve observed pods and controllers. Workload coverage is
				// already marked incomplete in the snapshot.
				if ctx.Err() != nil {
					return nil, errCollection
				}
				missing = append(missing, "workloads."+r.kind)
				continue
			}
			for _, item := range items {
				spec := item.Spec.Template.Spec
				if r.read == netguard.ClusterCronJobs {
					spec = item.Spec.JobTemplate.Spec.Template.Spec
				}
				if spec == nil {
					_ = c.Reject(r.read)
					missing = append(missing, "workloads."+r.kind)
					continue
				}
				if len(pods) >= 20000 {
					return nil, errCollection
				}
				pods = append(pods, pod{Metadata: item.Metadata, Spec: *spec, kind: r.kind})
			}
		}
	}
	raw, err := buildSnapshot(c.Target(), now(), namespaces, pods, missing)
	if err != nil || len(modules) == 0 {
		return raw, err
	}
	return enrichSecurity(ctx, c, raw, get, modules[0])
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func buildSnapshot(target, exportedAt string, namespaces []namespace, pods []pod, missing ...[]string) ([]byte, error) {
	ns := make([]map[string]any, 0, len(namespaces))
	for _, n := range namespaces {
		if !objectName.MatchString(n.Metadata.Name) {
			return nil, errCollection
		}
		level := n.Metadata.Labels["pod-security.kubernetes.io/enforce"]
		if level != "privileged" && level != "baseline" && level != "restricted" {
			level = ""
		}
		ns = append(ns, map[string]any{"name": n.Metadata.Name, "pod_security_enforce": level})
	}
	workloads := make([]map[string]any, 0, len(pods))
	for _, p := range pods {
		if !objectName.MatchString(p.Metadata.Name) || !objectName.MatchString(p.Metadata.Namespace) {
			return nil, errCollection
		}
		privileged, writable, ai := false, false, false
		nonroot := true
		containers := slices.Concat(p.Spec.Containers, p.Spec.InitContainers, p.Spec.EphemeralContainers)
		if len(containers) == 0 {
			nonroot = false
		}
		for _, x := range containers {
			sc := x.SecurityContext
			privileged = privileged || sc.Privileged != nil && *sc.Privileged
			writable = writable || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem
			nr := p.Spec.SecurityContext.RunAsNonRoot != nil && *p.Spec.SecurityContext.RunAsNonRoot
			if sc.RunAsNonRoot != nil {
				nr = *sc.RunAsNonRoot
			}
			uid := p.Spec.SecurityContext.RunAsUser
			if sc.RunAsUser != nil {
				uid = sc.RunAsUser
			}
			if uid != nil {
				nr = *uid > 0
			}
			nonroot = nonroot && nr
			for _, port := range x.Ports {
				if port.ContainerPort == 11434 || port.ContainerPort == 6333 || port.ContainerPort == 6334 || port.ContainerPort == 19530 {
					ai = true
				}
			}
		}
		hostPath := false
		for _, v := range p.Spec.Volumes {
			if len(v.HostPath) > 0 && string(v.HostPath) != "null" {
				hostPath = true
			}
		}
		sa := p.Spec.ServiceAccountName
		if sa == "" {
			sa = "default"
		}
		kind := p.kind
		if kind == "" {
			kind = "pod"
		}
		workload := map[string]any{"namespace": p.Metadata.Namespace, "name": kind + "/" + p.Metadata.Name,
			"privileged": privileged, "host_namespace": p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC,
			"run_as_non_root": nonroot, "host_path_mounts": hostPath,
			"writable_rootfs": writable, "exposed_ai_port": ai, "service_account_names": []string{sa}}
		// An unset pod value can inherit a ServiceAccount setting. That object
		// is outside this collector's scope, so do not assert a value.
		if p.Spec.AutomountServiceAccountToken != nil {
			workload["automount_sa_token"] = *p.Spec.AutomountServiceAccountToken
		}
		workloads = append(workloads, workload)
	}
	// Only the two observed sections are supplied. Pod-only inventory cannot
	// establish controller, RBAC, network policy or service-account completeness.
	incomplete := []string{"workloads"}
	if len(missing) > 0 {
		incomplete = append(incomplete, missing[0]...)
	}
	slices.Sort(incomplete)
	incomplete = slices.Compact(incomplete)
	snapshot := map[string]any{"metadata": map[string]any{"target": target, "exported_at": exportedAt,
		"incomplete": incomplete}, "namespaces": ns, "workloads": workloads}
	raw, err := json.Marshal(snapshot)
	if err != nil || len(raw) > infra.MaxSnapshot {
		return nil, errCollection
	}
	return raw, nil
}
