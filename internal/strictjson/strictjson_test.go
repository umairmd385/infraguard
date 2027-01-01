package strictjson

import (
	"strings"
	"testing"
)

func TestBoundaries(t *testing.T) {
	for _, s := range []string{`{"a":1,"a":2}`, `{"x":{"a":1,"a":2}}`, `{}{}`, `[1,]`, strings.Repeat("[", 66) + strings.Repeat("]", 66)} {
		if Valid([]byte(s)) {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{`null`, `{"a":[1,true,null],"b":{"a":2}}`, `[]`} {
		if !Valid([]byte(s)) {
			t.Errorf("rejected %q", s)
		}
	}
}
func FuzzValid(f *testing.F) {
	f.Add([]byte(`{"a":[1]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_ = Valid(b)
	})
}
