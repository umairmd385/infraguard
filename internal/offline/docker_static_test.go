package offline

import "testing"

func TestDockerStaticStagesAndHeredocs(t *testing.T) {
	a := assessor{seen: map[string]bool{}}
	a.docker("Dockerfile", []byte("ARG BASE=alpine\nFROM $BASE AS build\nARG UID=0\nENV PARENT=1000\nUSER $UID\nRUN <<EOF\nUSER root\nEOF\nFROM build\nUSER $PARENT\nENV UID=10001\nUSER ${UID}\n"))
	if a.Incomplete || len(a.Findings) != 2 {
		t.Fatalf("unexpected result: %+v", a.Result)
	}
	b := assessor{seen: map[string]bool{}}
	b.docker("Dockerfile", []byte("FROM $UNKNOWN\nUSER $MISSING\n"))
	if !b.Incomplete || len(b.Findings) != 0 {
		t.Fatal("unknown expansion treated as known")
	}
}
