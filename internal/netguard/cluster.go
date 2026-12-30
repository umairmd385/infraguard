package netguard

// The one Kubernetes connection a grant pins (ADR-0017, ADR-0019). The guard
// holds the token and writes every request itself: a caller chooses one of four
// reads and, for a list, hands back the server's continue token.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/umairmd385/infraguard/internal/netaddr"
)

// ClusterRead names one of the reads a pinned cluster connection can make.
type ClusterRead int

// The reads. There is no other.
const (
	ClusterWhoAmI ClusterRead = iota + 1 // SelfSubjectReview, not persisted
	ClusterSystemNamespace
	ClusterNamespaces
	ClusterPods
	ClusterDeployments
	ClusterStatefulSets
	ClusterDaemonSets
	ClusterJobs
	ClusterCronJobs
	ClusterRoles
	ClusterClusterRoles
	ClusterRoleBindings
	ClusterClusterRoleBindings
	ClusterServiceAccounts
	ClusterNetworkPolicies
	ClusterServices
	ClusterIngresses
)

// Limits of one cluster connection.
const (
	MaxClusterResponse = 8 << 20
	maxClusterBytes    = 64 << 20
	maxClusterRequests = 2 + 15*100 // the identity reads and 100 pages of each list
	maxContinue        = 4096
	clusterInterval    = 100 * time.Millisecond
)

// ErrCluster is returned for any refused or failed cluster read. It carries no
// remote text.
var ErrCluster = errors.New("kubernetes read refused or failed")

var clusterReads = map[ClusterRead]struct{ operation, method, path, body string }{
	ClusterWhoAmI: {"identity", http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews",
		`{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`},
	ClusterSystemNamespace:     {"cluster_identity", http.MethodGet, "/api/v1/namespaces/kube-system", ""},
	ClusterNamespaces:          {"namespaces", http.MethodGet, "/api/v1/namespaces", ""},
	ClusterPods:                {"pods", http.MethodGet, "/api/v1/pods", ""},
	ClusterDeployments:         {"deployments", http.MethodGet, "/apis/apps/v1/deployments", ""},
	ClusterStatefulSets:        {"statefulsets", http.MethodGet, "/apis/apps/v1/statefulsets", ""},
	ClusterDaemonSets:          {"daemonsets", http.MethodGet, "/apis/apps/v1/daemonsets", ""},
	ClusterJobs:                {"jobs", http.MethodGet, "/apis/batch/v1/jobs", ""},
	ClusterCronJobs:            {"cronjobs", http.MethodGet, "/apis/batch/v1/cronjobs", ""},
	ClusterRoles:               {"roles", http.MethodGet, "/apis/rbac.authorization.k8s.io/v1/roles", ""},
	ClusterClusterRoles:        {"clusterroles", http.MethodGet, "/apis/rbac.authorization.k8s.io/v1/clusterroles", ""},
	ClusterRoleBindings:        {"rolebindings", http.MethodGet, "/apis/rbac.authorization.k8s.io/v1/rolebindings", ""},
	ClusterClusterRoleBindings: {"clusterrolebindings", http.MethodGet, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", ""},
	ClusterServiceAccounts:     {"serviceaccounts", http.MethodGet, "/api/v1/serviceaccounts", ""},
	ClusterNetworkPolicies:     {"networkpolicies", http.MethodGet, "/apis/networking.k8s.io/v1/networkpolicies", ""},
	ClusterServices:            {"services", http.MethodGet, "/api/v1/services", ""},
	ClusterIngresses:           {"ingresses", http.MethodGet, "/apis/networking.k8s.io/v1/ingresses", ""},
}

// Cluster is the pinned connection of one run's one cluster.
type Cluster struct {
	g                 *Guard
	target, authority string
	username, uid     string
	token             string
	http              *http.Client
	transport         *http.Transport

	mu       sync.Mutex // one read at a time
	requests int
	bytes    int
	last     time.Time
}

// OpenCluster returns the connection the run's grant pins for target.
func (g *Guard) OpenCluster(target string) (*Cluster, error) {
	if g.healthy() != nil || g.run.Activity() != "kubernetes" || !slices.Equal(g.run.Clusters(), []string{target}) {
		return nil, ErrCluster
	}
	b, ok := g.run.KubernetesBinding()
	a := b.Endpoint.Addr().Unmap()
	// A grant may pin a private or loopback API server, never a link-local or
	// cloud metadata address or a form that embeds another one (S04).
	if !ok || !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
		netaddr.BlockedCloudEndpoint(a) || netaddr.TransitionForm(a) {
		return nil, ErrCluster
	}
	roots := x509.NewCertPool()
	timeout := g.run.Settings().Assessment.OperationTimeout
	if timeout <= 0 || !roots.AppendCertsFromPEM([]byte(b.CAPEM)) {
		return nil, ErrCluster
	}
	c := &Cluster{g: g, target: target, username: b.Username, uid: b.ClusterUID, token: b.Token,
		authority: net.JoinHostPort(b.ServerName, strconv.Itoa(int(b.Endpoint.Port())))}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	endpoint := b.Endpoint.String()
	c.transport = &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: false,
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: b.ServerName, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != c.authority || g.healthy() != nil {
				return nil, ErrCluster
			}
			return dialer.DialContext(ctx, "tcp", endpoint)
		},
	}
	c.http = &http.Client{Transport: c.transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c, nil
}

// Expected is the identity the grant binds: the authenticated username and the
// kube-system namespace UID.
func (c *Cluster) Expected() (username, uid string) { return c.username, c.uid }

// Target is the cluster name in scope.
func (c *Cluster) Target() string { return c.target }

// Close drops the connection's resources.
func (c *Cluster) Close() { c.transport.CloseIdleConnections() }

// Reject records that a completed read did not show what the grant binds.
func (c *Cluster) Reject(read ClusterRead) error {
	r, ok := clusterReads[read]
	if !ok {
		return ErrCluster
	}
	return c.g.recordCluster(c.target, r.operation, "failed", "")
}

// Read performs one read and returns the response body. next is the continue
// token of a list's previous page and empty otherwise. The intent is on record
// before anything leaves and the outcome before the body is returned. Reading
// ends with ctx, the run, the storage or the guard.
func (c *Cluster) Read(ctx context.Context, read ClusterRead, next string) ([]byte, error) {
	r, ok := clusterReads[read]
	list := read == ClusterNamespaces || read == ClusterPods || read == ClusterDeployments ||
		read == ClusterStatefulSets || read == ClusterDaemonSets || read == ClusterJobs || read == ClusterCronJobs ||
		read == ClusterRoles || read == ClusterClusterRoles || read == ClusterRoleBindings || read == ClusterClusterRoleBindings || read == ClusterServiceAccounts || read == ClusterNetworkPolicies || read == ClusterServices || read == ClusterIngresses
	if !ok || next != "" && (!list || len(next) > maxContinue) {
		return nil, ErrCluster
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(c.g.ctx, cancel)()

	select {
	case <-time.After(time.Until(c.last.Add(clusterInterval))):
	case <-ctx.Done():
		return nil, ErrCluster
	}
	c.last = time.Now()
	if c.g.healthy() != nil || ctx.Err() != nil || c.requests >= maxClusterRequests || c.bytes > maxClusterBytes {
		return nil, ErrCluster
	}
	c.requests++
	if c.g.recordCluster(c.target, r.operation, "allowed", "") != nil {
		return nil, ErrCluster
	}
	raw, err := c.send(ctx, r.method, r.path, r.body, list, next)
	if err != nil || c.g.healthy() != nil || ctx.Err() != nil {
		_ = c.g.recordCluster(c.target, r.operation, "failed", "")
		return nil, ErrCluster
	}
	sum := sha256.Sum256(raw)
	if c.g.recordCluster(c.target, r.operation, "completed", hex.EncodeToString(sum[:])) != nil {
		return nil, ErrCluster
	}
	return raw, nil
}

func (c *Cluster) send(ctx context.Context, method, path, body string, list bool, next string) ([]byte, error) {
	u := url.URL{Scheme: "https", Host: c.authority, Path: path}
	if list {
		q := url.Values{"limit": {"500"}}
		if next != "" {
			q.Set("continue", next)
		}
		u.RawQuery = q.Encode()
	}
	// The dial re-checks health; this is the last check before the token is used.
	if c.g.healthy() != nil {
		return nil, ErrCluster
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader([]byte(body)))
	if err != nil {
		return nil, ErrCluster
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, ErrCluster
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, ErrCluster
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxClusterResponse+1))
	c.bytes += len(raw)
	if err != nil || len(raw) > MaxClusterResponse || c.bytes > maxClusterBytes {
		return nil, ErrCluster
	}
	return raw, nil
}

// recordCluster carries no credential and no response content, only its digest.
func (g *Guard) recordCluster(target, operation, decision, response string) error {
	data := map[string]string{"asset": target, "operation": operation, "decision": decision,
		"connection_sha256": g.run.Digests()["connection"]}
	if response != "" {
		data["response_sha256"] = response
	}
	return g.record("authorization", data)
}
