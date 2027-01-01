package offline

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/umairmd385/infraguard/internal/strictjson"
	"go.yaml.in/yaml/v3"
)

// template reads a single declarative document. It never expands variables,
// follows references, renders templates or invokes external tools.
func (a *assessor) template(name string, raw []byte, kind string) {
	if len(raw) > 256<<10 {
		a.Incomplete = true
		return
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if d.Decode(&doc) != nil || len(doc.Content) != 1 {
		a.Incomplete = true
		return
	}
	count := 0
	if !validateNode(&doc, 0, &count) {
		a.Incomplete = true
		return
	}
	var extra yaml.Node
	if d.Decode(&extra) != io.EOF {
		a.Incomplete = true
		return
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		a.Incomplete = true
		return
	}
	// YAML tags and interpolation may change the meaning of a declaration.
	var uncertain func(*yaml.Node)
	uncertain = func(n *yaml.Node) {
		if (strings.HasPrefix(n.Tag, "!") && !strings.HasPrefix(n.Tag, "!!")) || n.Kind == yaml.ScalarNode && (strings.Contains(n.Value, "${") || strings.HasPrefix(n.Value, "[")) {
			a.Incomplete = true
		}
		for _, c := range n.Content {
			uncertain(c)
		}
	}
	uncertain(root)
	switch kind {
	case "compose":
		services := field(root, "services")
		if services == nil || services.Kind != yaml.MappingNode {
			a.Incomplete = true
			return
		}
		for i := 0; i < len(services.Content); i += 2 {
			s := services.Content[i+1]
			if v := field(s, "privileged"); v != nil && v.Tag == "!!bool" && strings.EqualFold(v.Value, "true") {
				a.add("iac-compose-privileged", name, v.Line)
			}
			if v := field(s, "network_mode"); val(v) == "host" {
				a.add("iac-compose-host-network", name, v.Line)
			}
			if v := field(s, "volumes"); v != nil && v.Kind == yaml.SequenceNode {
				for _, item := range v.Content {
					source := strings.Split(item.Value, ":")[0]
					if item.Kind == yaml.MappingNode {
						source = val(field(item, "source"))
					}
					if path.Clean(source) == "/var/run/docker.sock" || path.Clean(source) == "/run/docker.sock" {
						a.add("iac-compose-docker-socket", name, item.Line)
					}
				}
			}
			if v := field(s, "ports"); v != nil && v.Kind == yaml.SequenceNode {
				for _, item := range v.Content {
					if item.Kind == yaml.MappingNode {
						ip := val(field(item, "host_ip"))
						if field(item, "published") != nil && (ip == "" || ip == "0.0.0.0" || ip == "::") {
							a.add("iac-compose-public-port", name, item.Line)
						}
						continue
					}
					port := strings.TrimSpace(item.Value)
					if strings.Contains(port, "${") {
						continue
					}
					parts := strings.Split(port, ":")
					if len(parts) == 2 || len(parts) == 3 && (parts[0] == "0.0.0.0" || parts[0] == "") ||
						strings.HasPrefix(port, "[::]:") {
						a.add("iac-compose-public-port", name, item.Line)
					}
				}
			}
		}
	case "cloudformation":
		resources := field(root, "Resources")
		if resources == nil || resources.Kind != yaml.MappingNode {
			a.Incomplete = true
			return
		}
		for i := 0; i < len(resources.Content); i += 2 {
			r := resources.Content[i+1]
			props := field(r, "Properties")
			switch val(field(r, "Type")) {
			case "AWS::RDS::DBInstance":
				if v := field(props, "PubliclyAccessible"); v != nil && v.Tag == "!!bool" && strings.EqualFold(v.Value, "true") {
					a.add("iac-cfn-public-db", name, v.Line)
				}
			case "AWS::S3::Bucket":
				if v := field(props, "AccessControl"); v != nil && (v.Value == "PublicRead" || v.Value == "PublicReadWrite") {
					a.add("iac-cfn-public-s3", name, v.Line)
				}
			}
		}
	case "arm":
		resources := field(root, "resources")
		if resources == nil || resources.Kind != yaml.SequenceNode {
			a.Incomplete = true
			return
		}
		for _, r := range resources.Content {
			if !strings.EqualFold(val(field(r, "type")), "Microsoft.Storage/storageAccounts") {
				continue
			}
			p := field(r, "properties")
			if v := field(p, "allowBlobPublicAccess"); v != nil && v.Tag == "!!bool" && strings.EqualFold(v.Value, "true") {
				a.add("iac-arm-public-storage", name, v.Line)
			}
			if v := field(p, "supportsHttpsTrafficOnly"); v != nil && v.Tag == "!!bool" && strings.EqualFold(v.Value, "false") {
				a.add("iac-arm-https", name, v.Line)
			}
		}
	case "kustomize":
		for _, key := range []string{"resources", "bases", "components"} {
			list := field(root, key)
			if list == nil {
				continue
			}
			if list.Kind != yaml.SequenceNode {
				a.Incomplete = true
				continue
			}
			for _, v := range list.Content {
				if strings.Contains(v.Value, "://") || strings.HasPrefix(v.Value, "git::") || strings.HasPrefix(v.Value, "git@") {
					a.add("iac-kustomize-remote", name, v.Line)
					a.Incomplete = true
				} else if !filepath.IsLocal(v.Value) {
					a.Incomplete = true
				}
			}
		}
		// The source is not rendered, so patches and generators are unresolved.
		for _, key := range []string{"patches", "patchesStrategicMerge", "patchesJson6902", "generators", "transformers", "helmCharts"} {
			if field(root, key) != nil {
				a.Incomplete = true
			}
		}
	}
}

func (a *assessor) oci(name string, raw []byte, config bool) {
	if len(raw) > 256<<10 || !strictjson.Valid(raw) {
		a.Incomplete = true
		return
	}
	if config {
		var doc struct {
			Architecture string `json:"architecture"`
			OS           string `json:"os"`
			Config       *struct {
				User string `json:"User"`
			} `json:"config"`
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Config == nil || doc.Architecture == "" || doc.OS == "" {
			a.Incomplete = true
			return
		}
		user := strings.Split(doc.Config.User, ":")[0]
		if user == "" {
			a.Incomplete = true
			return
		}
		if user == "root" || user == "0" {
			a.add("iac-oci-root", name, 1)
		}
		return
	}
	var doc struct {
		SchemaVersion int `json:"schemaVersion"`
		Config        struct {
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"config"`
		Layers []struct {
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"layers"`
	}
	validDigest := func(s string) bool { return digest.MatchString("@" + s) }
	if json.Unmarshal(raw, &doc) != nil || doc.SchemaVersion != 2 || !validDigest(doc.Config.Digest) || doc.Config.Size < 0 || doc.Layers == nil || len(doc.Layers) > 1024 {
		a.Incomplete = true
		return
	}
	for _, layer := range doc.Layers {
		if !validDigest(layer.Digest) || layer.Size < 0 {
			a.Incomplete = true
			return
		}
	}
	// Descriptor shape is checked. Layer content and provenance remain unverified.
	a.Incomplete = true
}
