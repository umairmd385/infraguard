package infra

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/umairmd385/infraguard/internal/findings"
)

// HostSnapshot holds read-only Docker daemon, sysctl, and SSH posture metadata (M9).
type HostSnapshot struct {
	Metadata     *SnapshotMetadata `json:"metadata,omitempty"`
	DockerDaemon *struct {
		UnencryptedTCP  bool `json:"unencrypted_tcp"`
		ICCEnabled      bool `json:"icc_enabled"`
		NoNewPrivileges bool `json:"no_new_privileges"`
	} `json:"docker_daemon"`
	Containers []struct {
		Name         string `json:"name"`
		Privileged   bool   `json:"privileged"`
		DockerSocket bool   `json:"docker_socket_mounted"`
	} `json:"containers"`
	Sysctl *struct {
		IPForward    int  `json:"ip_forward"`
		KptrRestrict *int `json:"kptr_restrict,omitempty"`
		SUIDDumpable int  `json:"suid_dumpable"`
	} `json:"sysctl"`
	SSH *struct {
		PermitRootLogin        bool `json:"permit_root_login"`
		PasswordAuthentication bool `json:"password_authentication"`
	} `json:"ssh"`

	unproven map[string]bool
	src      source
}

// ParseHostSnapshot strictly decodes an offline Docker/host snapshot JSON blob.
func ParseHostSnapshot(raw []byte) (HostSnapshot, error) {
	if len(raw) > MaxSnapshot {
		return HostSnapshot{}, fmt.Errorf("%w: snapshot exceeds size limit", ErrSnapshot)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s HostSnapshot
	if err := dec.Decode(&s); err != nil {
		return HostSnapshot{}, fmt.Errorf("%w: %v", ErrSnapshot, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return HostSnapshot{}, fmt.Errorf("%w: trailing JSON data", ErrSnapshot)
	}
	s.src = newSource(raw, s.Metadata)
	s.unproven = unprovenSections(s.src.doc, hostRequired)
	return s, nil
}

// EvaluateHost produces deterministic findings for selected M9 Docker/host modules.
func EvaluateHost(host string, modules []string, snap HostSnapshot) ([]findings.Check, []findings.Finding) {
	var checks []findings.Check
	var out []findings.Finding
	asset := findings.Asset{Kind: "host", Name: host}

	addCheck := func(id string, present map[string]bool, modFinds []findings.Finding) {
		sortBySeverity(modFinds)
		checks = append(checks, moduleCheck(id, host, "snapshot:host", snap.Metadata, without(present, snap.unproven), modFinds))
		out = append(out, modFinds...)
	}

	if slices.Contains(modules, "docker-daemon") {
		var mf []findings.Finding
		d := snap.DockerDaemon
		if d != nil && d.UnencryptedTCP {
			if f, err := findings.New(findings.Input{
				CheckID: "host.docker", CheckVersion: "1", Key: "docker-unencrypted-tcp", Asset: asset,
				State: findings.Fail, Severity: "critical", Confidence: "high",
				Title:        "Docker daemon listens on unencrypted TCP socket (2375)",
				Impact:       "Unauthenticated network callers can spawn privileged containers and take over the host.",
				Verification: "Check /etc/docker/daemon.json hosts and systemd socket config.",
				Evidence:     snap.src.item("/docker_daemon", map[string]string{"unencrypted_tcp": "true"}),
				Remediation:  findings.Remediation{General: "Disable TCP listener or enforce mutual TLS with client certificates on port 2376."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		if d != nil && d.ICCEnabled {
			if f, err := findings.New(findings.Input{
				CheckID: "host.docker", CheckVersion: "1", Key: "docker-icc-enabled", Asset: asset,
				State: findings.Warning, Severity: "medium", Confidence: "high",
				Title:        "Docker inter-container communication (icc) is enabled",
				Impact:       "Containers on the default bridge can talk to each other freely without explicit links or networks.",
				Verification: "Verify icc: false in /etc/docker/daemon.json.",
				Evidence:     snap.src.item("/docker_daemon", map[string]string{"icc_enabled": "true"}),
				Remediation:  findings.Remediation{General: "Set \"icc\": false on the default bridge and isolate services in dedicated networks."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		if d != nil && !d.NoNewPrivileges {
			if f, err := findings.New(findings.Input{
				CheckID: "host.docker", CheckVersion: "1", Key: "docker-no-new-privs-missing", Asset: asset,
				State: findings.Warning, Severity: "medium", Confidence: "high",
				Title:        "Docker daemon default no-new-privileges is disabled",
				Impact:       "Containers can acquire additional privileges via setuid binaries unless explicitly constrained.",
				Verification: "Inspect no-new-privileges in /etc/docker/daemon.json.",
				Evidence:     snap.src.item("/docker_daemon", map[string]string{"no_new_privileges": "false"}),
				Remediation:  findings.Remediation{General: "Set \"no-new-privileges\": true in /etc/docker/daemon.json."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		for i, c := range snap.Containers {
			if c.Privileged || c.DockerSocket {
				if f, err := findings.New(findings.Input{
					CheckID: "host.docker", CheckVersion: "1", Key: "docker-socket-mounted:" + c.Name, Asset: asset,
					State: findings.Fail, Severity: "critical", Confidence: "high",
					Title:        "Container " + c.Name + " runs privileged or mounts docker.sock",
					Impact:       "Control over docker.sock or privileged mode grants immediate root equivalence on the Docker host.",
					Verification: "Inspect container " + c.Name + " mounts and HostConfig.Privileged.",
					Evidence: snap.src.item(at("/containers", i), map[string]string{
						"name": c.Name, "privileged": strconv.FormatBool(c.Privileged), "docker_socket_mounted": strconv.FormatBool(c.DockerSocket),
					}),
					Remediation: findings.Remediation{General: "Remove /var/run/docker.sock mounts and privileged flags from application containers."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		addCheck("host.docker", map[string]bool{"docker_daemon": d != nil, "containers": snap.Containers != nil}, mf)
	}

	if slices.Contains(modules, "host-sysctl") {
		var mf []findings.Finding
		sc := snap.Sysctl
		if sc != nil && sc.KptrRestrict != nil && *sc.KptrRestrict == 0 {
			if f, err := findings.New(findings.Input{
				CheckID: "host.sysctl", CheckVersion: "1", Key: "host-insecure-sysctl:kptr_restrict", Asset: asset,
				State: findings.Warning, Severity: "medium", Confidence: "high",
				Title:        "Kernel pointer hiding disabled (kernel.kptr_restrict=0)",
				Impact:       "Exposed kernel pointers aid local privilege escalation exploits against KASLR.",
				Verification: "Check sysctl kernel.kptr_restrict.",
				Evidence:     snap.src.item("/sysctl", map[string]string{"kptr_restrict": "0"}),
				Remediation:  findings.Remediation{General: "Set kernel.kptr_restrict = 2 in /etc/sysctl.d/."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		if sc != nil && sc.SUIDDumpable != 0 {
			if f, err := findings.New(findings.Input{
				CheckID: "host.sysctl", CheckVersion: "1", Key: "host-insecure-sysctl:suid_dumpable", Asset: asset,
				State: findings.Warning, Severity: "medium", Confidence: "high",
				Title:        "Setuid core dumps enabled (fs.suid_dumpable!=0)",
				Impact:       "Core dumps from privileged binaries may leak sensitive memory contents onto disk.",
				Verification: "Check sysctl fs.suid_dumpable.",
				Evidence:     snap.src.item("/sysctl", map[string]string{"suid_dumpable": strconv.Itoa(sc.SUIDDumpable)}),
				Remediation:  findings.Remediation{General: "Set fs.suid_dumpable = 0 in /etc/sysctl.d/."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		addCheck("host.sysctl", map[string]bool{"sysctl": sc != nil && sc.KptrRestrict != nil}, mf)
	}

	if slices.Contains(modules, "host-ssh") {
		var mf []findings.Finding
		ssh := snap.SSH
		if ssh != nil && ssh.PermitRootLogin {
			if f, err := findings.New(findings.Input{
				CheckID: "host.ssh", CheckVersion: "1", Key: "host-ssh-root-login", Asset: asset,
				State: findings.Fail, Severity: "high", Confidence: "high",
				Title:        "SSH PermitRootLogin is enabled",
				Impact:       "Direct remote root login increases brute-force risk and obscures operator attribution.",
				Verification: "Verify sshd -T reports permitrootlogin no.",
				Evidence:     snap.src.item("/ssh", map[string]string{"permit_root_login": "true"}),
				Remediation:  findings.Remediation{General: "Set PermitRootLogin no in /etc/ssh/sshd_config."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		if ssh != nil && ssh.PasswordAuthentication {
			if f, err := findings.New(findings.Input{
				CheckID: "host.ssh", CheckVersion: "1", Key: "host-ssh-password-auth", Asset: asset,
				State: findings.Warning, Severity: "medium", Confidence: "high",
				Title:        "SSH PasswordAuthentication is enabled",
				Impact:       "Password authentication exposes hosts to credential stuffing and brute-force attacks.",
				Verification: "Verify sshd -T reports passwordauthentication no.",
				Evidence:     snap.src.item("/ssh", map[string]string{"password_authentication": "true"}),
				Remediation:  findings.Remediation{General: "Disable SSH PasswordAuthentication and enforce key or certificate authentication."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		addCheck("host.ssh", map[string]bool{"ssh": ssh != nil}, mf)
	}

	return checks, out
}
