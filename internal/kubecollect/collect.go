// Package kubecollect implements a narrow, native Kubernetes read-only client.
// It never reads kubeconfig, invokes tools, resolves DNS or uses proxy settings.
package kubecollect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/clusterbind"
	"github.com/umairmd385/infraguard/internal/infra"
)

const maxPage = 8 << 20
const maxPages = 100

var errCollection = errors.New("kubernetes collection failed")

// Recorder persists an admission or outcome before it is relied upon.
type Recorder func(operation, decision string) error

type client struct {
	binding   clusterbind.Binding
	run       lifetime
	http      *http.Client
	record    Recorder
	bytesRead int
}

type lifetime interface {
	Check() error
	Context() context.Context
}

// Collect reads only the explicitly supported resources for one granted cluster.
// Any identity, authorization, transport or size failure aborts the collection.
func Collect(ctx context.Context, run *authz.Run, target string, record Recorder) ([]byte, error) {
	b, ok := run.KubernetesBinding()
	if !ok || len(run.Clusters()) != 1 || run.Clusters()[0] != target || record == nil {
		return nil, errCollection
	}
	timeout := run.Settings().Assessment.OperationTimeout
	c, authority, closeTransport, err := newClient(b, run, timeout, record)
	if err != nil {
		return nil, err
	}
	defer closeTransport()
	return c.collect(ctx, authority, target)
}

func newClient(b clusterbind.Binding, run lifetime, timeout time.Duration, record Recorder) (*client, string, func(), error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(b.CAPEM)) {
		return nil, "", nil, errCollection
	}
	authority := net.JoinHostPort(b.ServerName, strconv.Itoa(int(b.Endpoint.Port())))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: false,
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: b.ServerName, MinVersion: tls.VersionTLS12},
		DialContext:     pinnedDial(run, authority, b.Endpoint.String(), dialer.DialContext),
	}
	if timeout <= 0 {
		return nil, "", nil, errCollection
	}
	c := client{binding: b, run: run, record: record, http: &http.Client{
		Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	return &c, authority, transport.CloseIdleConnections, nil
}

func pinnedDial(run lifetime, authority, endpoint string, dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != authority || run.Check() != nil {
			return nil, errCollection
		}
		return dial(ctx, "tcp", endpoint)
	}
}

// permitted limits even internal callers to the fixed API contract.
func permitted(operation, method, path string, body []byte) bool {
	switch operation {
	case "identity":
		return method == http.MethodPost && path == "/apis/authentication.k8s.io/v1/selfsubjectreviews" &&
			string(body) == `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`
	case "cluster_identity":
		return method == http.MethodGet && path == "/api/v1/namespaces/kube-system" && len(body) == 0
	case "namespaces", "pods":
		u, err := url.ParseRequestURI(path)
		if err != nil || method != http.MethodGet || len(body) != 0 || u.Path != "/api/v1/"+operation || len(u.RawQuery) > 4096 {
			return false
		}
		q, err := url.ParseQuery(u.RawQuery)
		return err == nil && q.Get("limit") == "500" && len(q["limit"]) == 1 &&
			(len(q) == 1 || len(q) == 2 && len(q["continue"]) == 1 && q.Get("continue") != "")
	}
	return false
}

func (c *client) request(ctx context.Context, authority, operation, method, path string, body []byte, dst any) error {
	if !permitted(operation, method, path, body) || c.run.Check() != nil || ctx.Err() != nil {
		return errCollection
	}
	if err := c.record(operation, "allowed"); err != nil {
		return errCollection
	}
	// Cancel in-flight requests on authorization expiry, revocation or storage failure.
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.run.Context(), cancel)
	defer stop()
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+authority+path, bytes.NewReader(body))
	if err != nil {
		return errCollection
	}
	req.Header.Set("Authorization", "Bearer "+c.binding.Token)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		_ = c.record(operation, "failed")
		return errCollection
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		_ = c.record(operation, "failed")
		return errCollection
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
	c.bytesRead += len(raw)
	if err != nil || len(raw) > maxPage || c.bytesRead > 64<<20 || json.Unmarshal(raw, dst) != nil || c.run.Check() != nil {
		_ = c.record(operation, "failed")
		return errCollection
	}
	if err := c.record(operation, "completed"); err != nil {
		return errCollection
	}
	return nil
}

type metadata struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	UID       string            `json:"uid"`
	Labels    map[string]string `json:"labels"`
}

type list[T any] struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []T `json:"items"`
}

type pod struct {
	Metadata metadata `json:"metadata"`
	Spec     struct {
		HostNetwork, HostPID, HostIPC bool
		ServiceAccountName            string
		AutomountServiceAccountToken  *bool
		SecurityContext               struct {
			RunAsNonRoot *bool
			RunAsUser    *int64
		}
		Containers     []container
		InitContainers []container
		Volumes        []struct{ HostPath json.RawMessage }
	} `json:"spec"`
}
type container struct {
	SecurityContext struct {
		Privileged, RunAsNonRoot, ReadOnlyRootFilesystem *bool
		RunAsUser                                        *int64
	}
	Ports []struct{ ContainerPort int }
}

func pages[T any](ctx context.Context, c *client, authority, op, path string) ([]T, error) {
	var items []T
	next := ""
	seen := map[string]bool{}
	for i := 0; i < maxPages; i++ {
		q := url.Values{"limit": {"500"}}
		if next != "" {
			q.Set("continue", next)
		}
		var page list[T]
		if err := c.request(ctx, authority, op, http.MethodGet, path+"?"+q.Encode(), nil, &page); err != nil {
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

func (c *client) collect(ctx context.Context, authority, target string) ([]byte, error) {
	var identity struct {
		Status struct {
			UserInfo struct {
				Username string `json:"username"`
			} `json:"userInfo"`
		} `json:"status"`
	}
	if err := c.request(ctx, authority, "identity", http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews", []byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`), &identity); err != nil {
		return nil, err
	}
	if identity.Status.UserInfo.Username != c.binding.Username {
		_ = c.record("identity", "failed")
		return nil, fmt.Errorf("%w: credential identity mismatch", errCollection)
	}
	var system struct {
		Metadata metadata `json:"metadata"`
	}
	if err := c.request(ctx, authority, "cluster_identity", http.MethodGet, "/api/v1/namespaces/kube-system", nil, &system); err != nil {
		return nil, err
	}
	if system.Metadata.UID != c.binding.ClusterUID {
		_ = c.record("cluster_identity", "failed")
		return nil, fmt.Errorf("%w: cluster identity mismatch", errCollection)
	}
	namespaces, err := pages[struct {
		Metadata metadata `json:"metadata"`
	}](ctx, c, authority, "namespaces", "/api/v1/namespaces")
	if err != nil {
		return nil, err
	}
	pods, err := pages[pod](ctx, c, authority, "pods", "/api/v1/pods")
	if err != nil {
		return nil, err
	}
	ns := make([]map[string]any, 0, len(namespaces))
	for _, n := range namespaces {
		if n.Metadata.Name == "" {
			return nil, errCollection
		}
		ns = append(ns, map[string]any{"name": n.Metadata.Name, "pod_security_enforce": n.Metadata.Labels["pod-security.kubernetes.io/enforce"]})
	}
	workloads := make([]map[string]any, 0, len(pods))
	for _, p := range pods {
		if p.Metadata.Name == "" || p.Metadata.Namespace == "" {
			return nil, errCollection
		}
		privileged, writable, ai := false, false, false
		nonroot := true
		containers := append(p.Spec.Containers, p.Spec.InitContainers...)
		if len(containers) == 0 {
			nonroot = false
		}
		for _, x := range containers {
			sc := x.SecurityContext
			privileged = privileged || sc.Privileged != nil && *sc.Privileged
			writable = writable || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem
			nr := p.Spec.SecurityContext.RunAsNonRoot != nil && *p.Spec.SecurityContext.RunAsNonRoot ||
				p.Spec.SecurityContext.RunAsUser != nil && *p.Spec.SecurityContext.RunAsUser > 0
			if sc.RunAsNonRoot != nil {
				nr = *sc.RunAsNonRoot
			}
			if sc.RunAsUser != nil {
				nr = *sc.RunAsUser > 0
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
		workload := map[string]any{"namespace": p.Metadata.Namespace, "name": "pod/" + p.Metadata.Name,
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
	snapshot := map[string]any{"metadata": map[string]any{"target": target, "exported_at": time.Now().UTC().Format(time.RFC3339),
		"incomplete": []string{"workloads"}}, "namespaces": ns, "workloads": workloads}
	raw, err := json.Marshal(snapshot)
	if err != nil || len(raw) > infra.MaxSnapshot {
		return nil, errCollection
	}
	return raw, nil
}
