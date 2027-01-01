package offline

import "testing"

func TestStaticTemplateChecks(t *testing.T) {
	cases := []struct {
		kind, raw  string
		rules      []string
		incomplete bool
	}{
		{"compose", "services:\n  app:\n    privileged: true\n    network_mode: host\n    volumes: ['/var/run/docker.sock:/sock']\n    ports: ['8080:80']\n", []string{"iac-compose-privileged", "iac-compose-host-network", "iac-compose-docker-socket", "iac-compose-public-port"}, false},
		{"cloudformation", "Resources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      PubliclyAccessible: true\n", []string{"iac-cfn-public-db"}, false},
		{"arm", `{"resources":[{"type":"Microsoft.Storage/storageAccounts","properties":{"allowBlobPublicAccess":true,"supportsHttpsTrafficOnly":false}}]}`, []string{"iac-arm-public-storage", "iac-arm-https"}, false},
		{"kustomize", "resources: ['https://example.invalid/base']\n", []string{"iac-kustomize-remote"}, true},
		{"compose", "services: {a: {privileged: \"${FLAG}\"}}\n", nil, true},
		{"compose", "services: {a: {}, a: {}}\n", nil, true},
	}
	for _, tc := range cases {
		a := assessor{seen: map[string]bool{}}
		a.template("input", []byte(tc.raw), tc.kind)
		got := map[string]bool{}
		for _, f := range a.Findings {
			got[f.RuleID] = true
		}
		if len(got) != len(tc.rules) || a.Incomplete != tc.incomplete {
			t.Errorf("%s: %+v incomplete=%t", tc.kind, a.Findings, a.Incomplete)
		}
		for _, id := range tc.rules {
			if !got[id] {
				t.Errorf("missing %s", id)
			}
		}
	}
}

func TestOCIConfigDoesNotInspectLayers(t *testing.T) {
	a := assessor{seen: map[string]bool{}}
	a.oci("image.oci-config.json", []byte(`{"architecture":"amd64","os":"linux","config":{"User":"0"}}`), true)
	if len(a.Findings) != 1 || a.Findings[0].RuleID != "iac-oci-root" {
		t.Fatal(a.Findings)
	}
	a.oci("image.oci-manifest.json", []byte(`{"schemaVersion":2}`), false)
	if !a.Incomplete {
		t.Fatal("unverified layers reported complete")
	}
}

func FuzzStaticTemplates(f *testing.F) {
	f.Add([]byte("services:\n  app:\n    privileged: true\n"))
	f.Add([]byte(`{"resources":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256<<10 {
			t.Skip()
		}
		for _, kind := range []string{"compose", "cloudformation", "arm", "kustomize"} {
			a := assessor{seen: map[string]bool{}}
			a.template("synthetic", raw, kind)
		}
	})
}

func TestTerraformStaticLocalsAndDefaults(t *testing.T) {
	a := assessor{seen: map[string]bool{}}
	a.terraform("main.tf", []byte(`
variable "public" { default = true }
locals {
  enabled = var.public
  chosen = true ? local.enabled : false
}
resource "aws_db_instance" "db" {
  publicly_accessible = local.chosen
}
`))
	if !a.Incomplete {
		t.Fatal("overridable default treated as deployed input")
	}
	found := false
	for _, f := range a.Findings {
		if f.RuleID == "iac-tf-db-public" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing declared default finding")
	}
	b := assessor{seen: map[string]bool{}}
	b.terraform("main.tf", []byte(`
resource "aws_db_instance" "db" {
  publicly_accessible = unknown_function()
}
`))
	if !b.Incomplete {
		t.Fatal("unsupported function treated as known")
	}
}
