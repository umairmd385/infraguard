package infra

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/umairmd385/infraguard/internal/findings"
)

// PortRange is an inclusive range of ports open to the world.
type PortRange struct {
	Protocol string `json:"protocol"` // tcp or udp
	From     int    `json:"from"`
	To       int    `json:"to"`
}

const openIngress = "The security group permits inbound traffic from the internet (0.0.0.0/0 or ::/0). " +
	"Reachability and a listening service were NOT verified."

type portClass struct {
	key, label, harm, fix string
	ports                 []int
}

// Each port is in one class. The keys are part of finding fingerprints.
var (
	tcpClasses = []portClass{
		{"vpc-open-admin-port", "admin port", "If an administration or database service listens there, it is open to brute-force and exploit traffic.",
			"Restrict ingress CIDRs to trusted corporate/VPN ranges or SSM Session Manager.", []int{22, 2375, 3306, 3389, 5432, 6443}},
		{"vpc-open-ai-port", "AI/ML/vector port", "If an unauthenticated model, notebook or vector service listens there, prompts, data and code execution are at risk.",
			"Move AI inference, notebook, and vector DB ports to private subnets behind authenticated TLS gateways.", []int{5000, 6333, 7860, 8000, 8265, 8888, 11434, 19530}},
		{"vpc-open-data-port", "database/cache/broker port", "If a database, cache or message broker listens there, its data is open to theft or change.",
			"Allow data store ports only from the security groups of the applications that use them.",
			[]int{1433, 1521, 1883, 2181, 2379, 4222, 5439, 5672, 5984, 6379, 6380, 7687, 8086, 8123, 9042, 9092, 9200, 9300, 11211, 15672, 27017, 27018, 27019, 61616}},
	}
	udpClasses = []portClass{
		{tcpClasses[0].key, tcpClasses[0].label, tcpClasses[0].harm, tcpClasses[0].fix, []int{3389}},
		{tcpClasses[2].key, tcpClasses[2].label, tcpClasses[2].harm, tcpClasses[2].fix, []int{11211}},
	}
)

// noteAttachment says what uses the group whose findings these are. A group on
// no network interface lets nothing in today, so it is rated low; the finding
// stays, because anything attached to it later is open at once.
func noteAttachment(found []findings.Finding, interfaces *int, public int) {
	if interfaces == nil {
		return
	}
	for i := range found {
		f := &found[i]
		if *interfaces == 0 {
			f.Severity, f.State = "low", findings.Warning
			f.Title += " (attached to no network interface)"
			f.Impact += " No network interface used this group when it was read; anything attached to it later, such as by a launch template, is open at once."
			continue
		}
		noun := "interfaces"
		if *interfaces == 1 {
			noun = "interface"
		}
		f.Title += fmt.Sprintf(" (attached to %d network %s, %d with a public IP)", *interfaces, noun, public)
	}
}

// portFindings judges the world-open spans of one group: one finding for every
// sensitive port in them, and one of lower severity for each span that also
// covers a port other than those, 80 and 443. ok is false for a span that is
// not a valid TCP or UDP range.
func portFindings(asset findings.Asset, group string, singles []int, spans []PortRange, ev []findings.Evidence) (out []findings.Finding, ok bool) {
	ok = true
	seen := map[string]bool{}
	add := func(key, severity string, state findings.State, title, impact, fix string, cmd []string) {
		if seen[key] {
			return
		}
		seen[key] = true
		if f, err := findings.New(findings.Input{
			CheckID: "aws.vpc", CheckVersion: "1", Key: key, Asset: asset,
			State: state, Severity: severity, Confidence: "high", Title: title, Impact: impact,
			Verification: "Verify DescribeSecurityGroups ingress rules on " + group + ".",
			Evidence:     ev,
			Remediation:  findings.Remediation{General: fix, PlatformSpecific: cmd},
		}); err == nil {
			out = append(out, f)
		}
	}
	for _, s := range spans {
		classes, proto := tcpClasses, ""
		switch {
		case s.From < 0 || s.To > 65535 || s.From > s.To || s.Protocol != "tcp" && s.Protocol != "udp":
			ok = false
			continue
		case s.Protocol == "udp":
			classes, proto = udpClasses, "udp:"
		}
		sensitive := map[int]bool{80: true, 443: true}
		for _, class := range classes {
			for _, p := range class.ports {
				sensitive[p] = true
				if p < s.From || p > s.To {
					continue
				}
				// A revoke command matches only a rule for exactly this port.
				var cmd []string
				if proto == "" && slices.Contains(singles, p) {
					cmd = command(fmt.Sprintf("aws ec2 revoke-security-group-ingress --group-id %s --protocol tcp --port %d --cidr 0.0.0.0/0", group, p), group)
				}
				add(class.key+":"+group+":"+proto+strconv.Itoa(p), "high", findings.Fail,
					fmt.Sprintf("Security group %s permits inbound traffic from the internet on %s %s%d", group, class.label, proto, p),
					openIngress+" "+class.harm, class.fix, cmd)
			}
		}
		other := s.From
		for other <= s.To && sensitive[other] {
			other++
		}
		if other > s.To {
			continue
		}
		ports := strconv.Itoa(s.From)
		label := "port " + ports
		if s.To != s.From {
			ports += "-" + strconv.Itoa(s.To)
			label = "ports " + ports
		}
		add("vpc-open-port:"+group+":"+s.Protocol+":"+ports, "medium", findings.Warning,
			"Security group "+group+" permits inbound traffic from the internet on "+s.Protocol+" "+label,
			openIngress, "Confirm that the internet needs this access; otherwise restrict the source ranges.", nil)
	}
	return out, ok
}
