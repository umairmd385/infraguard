package awscollect

import (
	"errors"
	"time"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

func (c *collection) passwordPolicy(region string, p *infra.IAMPosture) {
	raw, err := c.a.Read(c.ctx, netguard.AWSPasswordPolicy, region, "")
	if errors.Is(err, netguard.ErrAWSNotConfigured) {
		v := false
		p.PasswordPolicyConfigured = &v
		return
	}
	if err != nil {
		c.incomplete["iam_posture"] = true
		return
	}
	var doc struct {
		Policy *struct {
			Minimum *int  `xml:"MinimumPasswordLength"`
			Symbols *bool `xml:"RequireSymbols"`
			Numbers *bool `xml:"RequireNumbers"`
			Upper   *bool `xml:"RequireUppercaseCharacters"`
			Lower   *bool `xml:"RequireLowercaseCharacters"`
		} `xml:"GetAccountPasswordPolicyResult>PasswordPolicy"`
	}
	if !decodeXML(raw, "GetAccountPasswordPolicyResponse", &doc) || doc.Policy == nil || doc.Policy.Minimum == nil ||
		*doc.Policy.Minimum < 6 || *doc.Policy.Minimum > 128 || doc.Policy.Symbols == nil || doc.Policy.Numbers == nil || doc.Policy.Upper == nil || doc.Policy.Lower == nil {
		_ = c.a.Reject(netguard.AWSPasswordPolicy)
		c.incomplete["iam_posture"] = true
		return
	}
	q := doc.Policy
	configured := true
	p.PasswordPolicyConfigured = &configured
	p.PasswordPolicy = &infra.IAMPasswordPolicy{MinimumLength: *q.Minimum, RequireSymbols: *q.Symbols, RequireNumbers: *q.Numbers, RequireUppercase: *q.Upper, RequireLowercase: *q.Lower}
}

// credentialMetadata retains counts and ages only. No key identifiers or
// device serial numbers are included in the snapshot.
func (c *collection) credentialMetadata(region, name string, p *infra.IAMPrincipal) {
	raw, err := c.a.Read(c.ctx, netguard.AWSLoginProfile, region, name)
	if errors.Is(err, netguard.ErrAWSNotConfigured) {
		v := false
		p.ConsoleAccess = &v
	} else if err == nil {
		var doc struct {
			User string `xml:"GetLoginProfileResult>LoginProfile>UserName"`
		}
		if decodeXML(raw, "GetLoginProfileResponse", &doc) && doc.User == name {
			v := true
			p.ConsoleAccess = &v
		} else {
			_ = c.a.Reject(netguard.AWSLoginProfile)
			c.incomplete["iam_posture"] = true
		}
	} else {
		c.incomplete["iam_posture"] = true
	}
	raw, ok := c.read(netguard.AWSMFADevices, region, name)
	if ok {
		var doc struct {
			Devices []struct {
				User   string `xml:"UserName"`
				Serial string `xml:"SerialNumber"`
			} `xml:"ListMFADevicesResult>MFADevices>member"`
			Truncated *bool `xml:"ListMFADevicesResult>IsTruncated"`
		}
		valid := decodeXML(raw, "ListMFADevicesResponse", &doc) && doc.Truncated != nil && !*doc.Truncated
		for _, d := range doc.Devices {
			valid = valid && d.User == name && d.Serial != ""
		}
		if valid {
			n := len(doc.Devices)
			p.MFADevices = &n
		} else {
			_ = c.a.Reject(netguard.AWSMFADevices)
			c.incomplete["iam_posture"] = true
		}
	} else {
		c.incomplete["iam_posture"] = true
	}
	raw, ok = c.read(netguard.AWSAccessKeys, region, name)
	if ok {
		var doc struct {
			Keys []struct {
				User    string `xml:"UserName"`
				Status  string `xml:"Status"`
				Created string `xml:"CreateDate"`
			} `xml:"ListAccessKeysResult>AccessKeyMetadata>member"`
			Truncated *bool `xml:"ListAccessKeysResult>IsTruncated"`
		}
		valid := decodeXML(raw, "ListAccessKeysResponse", &doc) && doc.Truncated != nil && !*doc.Truncated && len(doc.Keys) <= 2
		active, old := 0, 0
		now := time.Now().UTC()
		for _, k := range doc.Keys {
			created, e := time.Parse(time.RFC3339, k.Created)
			if k.User != name || e != nil || created.After(now) || k.Status != "Active" && k.Status != "Inactive" {
				valid = false
				continue
			}
			if k.Status == "Active" {
				active++
				if now.Sub(created) > 90*24*time.Hour {
					old++
				}
			}
		}
		if valid {
			p.ActiveKeys, p.OldActiveKeys = &active, &old
		} else {
			_ = c.a.Reject(netguard.AWSAccessKeys)
			c.incomplete["iam_posture"] = true
		}
	} else {
		c.incomplete["iam_posture"] = true
	}
}
