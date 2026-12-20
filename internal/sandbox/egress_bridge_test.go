package sandbox

import "testing"

func TestEgressCapabilityValidation(t *testing.T) {
	if _, _, err := (EgressCapability{Transport: "http-connect-loopback", ProxyMechanism: "loopback-bridge"}).Validate(false); err == nil {
		t.Fatal("expected error when EgressCapability set without EgressSocket")
	}
	if _, _, err := (EgressCapability{Transport: "raw-udp", ProxyMechanism: "disabled"}).Validate(true); err == nil {
		t.Fatal("expected error for invalid transport")
	}
	capOK, bridge, err := (EgressCapability{
		Transport:          "http-connect-loopback",
		ProxyMechanism:     "loopback-bridge",
		DNSBehavior:        "proxy-enforced",
		RedirectPolicy:     "disabled",
		RequiresProxyProof: true,
	}).Validate(true)
	if err != nil || !bridge || capOK.ProxyMechanism != "loopback-bridge" {
		t.Fatalf("unexpected capability resolution: cap=%+v bridge=%v err=%v", capOK, bridge, err)
	}
}
