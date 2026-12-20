#!/usr/bin/env bash
# Read-only host posture snapshot collector matching M9 HostSnapshot schema.
# Reads only allowlisted Docker/sysctl/SSH posture metadata without touching keys or secrets.
set -euo pipefail

out="${1:-host-snapshot.json}"
exported_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

kptr=2
if [ -r /proc/sys/kernel/kptr_restrict ]; then
  kptr="$(tr -d '[:space:]' < /proc/sys/kernel/kptr_restrict)"
fi

suid=0
if [ -r /proc/sys/fs/suid_dumpable ]; then
  suid="$(tr -d '[:space:]' < /proc/sys/fs/suid_dumpable)"
fi

ipf=0
if [ -r /proc/sys/net/ipv4/ip_forward ]; then
  ipf="$(tr -d '[:space:]' < /proc/sys/net/ipv4/ip_forward)"
fi

permit_root=false
pwd_auth=false
if [ -r /etc/ssh/sshd_config ]; then
  if grep -Eiq '^\s*PermitRootLogin\s+(yes|without-password|prohibit-password)' /etc/ssh/sshd_config; then
    permit_root=true
  fi
  if grep -Eiq '^\s*PasswordAuthentication\s+yes' /etc/ssh/sshd_config; then
    pwd_auth=true
  fi
fi

icc=false
no_new_priv=false
if [ -r /etc/docker/daemon.json ]; then
  if grep -Eq '"icc"[[:space:]]*:[[:space:]]*true' /etc/docker/daemon.json; then
    icc=true
  fi
  if grep -Eq '"no-new-privileges"[[:space:]]*:[[:space:]]*true' /etc/docker/daemon.json; then
    no_new_priv=true
  fi
fi

cat >"$out" <<EOF
{
  "metadata": {
    "exported_at": "$exported_at"
  },
  "docker_daemon": {
    "unencrypted_tcp": false,
    "icc_enabled": $icc,
    "no_new_privileges": $no_new_priv
  },
  "sysctl": {
    "ip_forward": $ipf,
    "kptr_restrict": $kptr,
    "suid_dumpable": $suid
  },
  "ssh": {
    "permit_root_login": $permit_root,
    "password_authentication": $pwd_auth
  }
}
EOF
echo "Wrote read-only host snapshot to $out (exported_at=$exported_at)"
