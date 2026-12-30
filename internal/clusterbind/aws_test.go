package clusterbind

import (
	"errors"
	"strings"
	"testing"
)

const awsDoc = `{"version":1,"account":"123456789012","caller_arn":"arn:aws:sts::123456789012:assumed-role/audit/me",` +
	`"regions":["ap-south-1","us-east-1"],"access_key_id":"ASIAEXAMPLEEXAMPLE00","secret_file":"secret","secret_sha256":"SECRET",` +
	`"session_token_file":"session","session_token_sha256":"SESSION","session_expires_at":"2030-01-01T00:00:00Z"}`

func TestAWSBindingIsStrict(t *testing.T) {
	files := map[string]string{"/b/secret": "s3cr3t\n", "/b/session": "t0ken\n"}
	load := func(doc string) (AWSBinding, []Secret, error) {
		doc = strings.NewReplacer("SECRET", hash([]byte(files["/b/secret"])), "SESSION", hash([]byte(files["/b/session"]))).Replace(doc)
		read := func(p string, _ int64) ([]byte, error) {
			if p == "/b/binding.json" {
				return []byte(doc), nil
			}
			if v, ok := files[p]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("absent")
		}
		return loadAWS("/b/binding.json", hash([]byte(doc)), read, read)
	}
	b, secrets, err := load(awsDoc)
	if err != nil || b.Account != "123456789012" || b.SecretAccessKey != "s3cr3t" || b.SessionToken != "t0ken" ||
		len(b.Regions) != 2 || len(secrets) != 2 || secrets[0].Path != "/b/secret" {
		t.Fatalf("%+v %v %v", b, secrets, err)
	}
	for name, change := range map[string][2]string{
		"unknown key":       {`"version":1`, `"version":1,"endpoint":"x"`},
		"duplicate key":     {`"version":1`, `"version":1,"version":1`},
		"version":           {`"version":1`, `"version":2`},
		"short account":     {`"account":"123456789012"`, `"account":"1234"`},
		"foreign caller":    {`sts::123456789012`, `sts::999999999999`},
		"no regions":        {`["ap-south-1","us-east-1"]`, `[]`},
		"other partition":   {`"us-east-1"]`, `"cn-north-1"]`},
		"government":        {`"us-east-1"]`, `"us-gov-west-1"]`},
		"host injection":    {`"us-east-1"]`, `"us-east-1.evil.example"]`},
		"repeated region":   {`"us-east-1"]`, `"ap-south-1"]`},
		"key id":            {`ASIAEXAMPLEEXAMPLE00`, `short`},
		"path in secret":    {`"secret_file":"secret"`, `"secret_file":"../secret"`},
		"changed secret":    {`SECRET`, strings.Repeat("0", 64)},
		"missing expiry":    {`,"session_expires_at":"2030-01-01T00:00:00Z"`, ``},
		"expired session":   {`2030-01-01T00:00:00Z`, `2000-01-01T00:00:00Z`},
		"non-UTC expiry":    {`2030-01-01T00:00:00Z`, `2030-01-01T01:00:00+01:00`},
		"token without sum": {`,"session_token_sha256":"SESSION"`, ``},
		"trailing":          {`Z"}`, `Z"}{}`},
	} {
		if !strings.Contains(awsDoc, change[0]) {
			t.Fatalf("%s: setup", name)
		}
		if _, _, err := load(strings.Replace(awsDoc, change[0], change[1], 1)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
