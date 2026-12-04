package netaddr

import "testing"

func TestParseResolverAccepts(t *testing.T) { // N42
	for in, want := range map[string]string{
		"192.0.2.1":        "192.0.2.1:53",
		"192.0.2.1:5353":   "192.0.2.1:5353",
		"127.0.0.53":       "127.0.0.53:53",
		"127.0.0.1:5353":   "127.0.0.1:5353",
		"10.0.0.2:65535":   "10.0.0.2:65535",
		"2001:db8::1":      "[2001:db8::1]:53",
		"[2001:db8::1]:1":  "[2001:db8::1]:1",
		"169.254.169.253":  "169.254.169.253:53",
		"::ffff:192.0.2.1": "192.0.2.1:53",
		"::1":              "[::1]:53",
		"fd12::53":         "[fd12::53]:53",
	} {
		got, err := ParseResolver(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseResolver(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
}

func TestParseResolverRejects(t *testing.T) { // N40, N42
	for _, in := range []string{
		// blocked cloud endpoints, plain, with port and mapped
		"169.254.169.254", "169.254.169.254:53", "169.254.170.2", "169.254.170.23",
		"fd00:ec2::254", "[fd00:ec2::23]:53", "fd20:ce::254", "100.100.100.200",
		"168.63.129.16:53", "::ffff:169.254.169.254", "[::ffff:168.63.129.16]:53",
		// embedded forms (G7)
		"64:ff9b::a9fe:a9fe", "::169.254.169.254", "2002:a9fe:a9fe::1",
		// never usable
		"0.0.0.0", "::", "224.0.0.251", "ff02::fb", "255.255.255.255",
		// syntax and port
		"", "dns.example.com", "localhost:53", "fe80::1%eth0", "[fe80::1%eth0]:53",
		"192.0.2.1:0", "192.0.2.1:853", "192.0.2.1:65536", "192.0.2.1:", "[2001:db8::1]",
		"192.0.2.1:53:53", " 192.0.2.1", "010.0.0.1", "udp://192.0.2.1",
	} {
		if got, err := ParseResolver(in); err == nil {
			t.Errorf("ParseResolver(%q) = %v, want error", in, got)
		}
	}
}

// H04: forms that carry an IPv4 address the denylist cannot reliably check.
func TestParseResolverRejectsTransitionForms(t *testing.T) {
	for _, in := range []string{
		"64:ff9b::c000:201", "64:ff9b::a9fe:a9fe", // well-known NAT64
		"64:ff9b:1::1", "64:ff9b:1:a9fe:a9:fe00::", // local-use NAT64
		"::192.0.2.1",                                                  // IPv4-compatible
		"::ffff:0:192.0.2.1",                                           // IPv4-translated
		"2002:c000:201::1",                                             // 6to4
		"2001:0:4136:e378::1",                                          // Teredo
		"2001:db8::5efe:a9fe:a9fe", "[2001:db8::200:5efe:c000:201]:53", // ISATAP
	} {
		if got, err := ParseResolver(in); err == nil {
			t.Errorf("ParseResolver(%q) = %v, want error", in, got)
		}
	}
}
