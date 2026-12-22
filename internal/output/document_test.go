package output

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestDocumentRemovesControlCharactersButKeepsLayout(t *testing.T) {
	var b bytes.Buffer
	in := "{\n\t\"t\": \"a\u202eb\u009bc\x1b[2Jd\x7fe\u2028f é\"\r\n}\n\xff"
	n, err := Document(&b).Write([]byte(in))
	if err != nil || n != len(in) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	want := "{\n\t\"t\": \"a b c [2Jd e f é\" \n}\n "
	if b.String() != want {
		t.Fatalf("got %q want %q", b.String(), want)
	}
	doc, _ := json.Marshal(map[string]string{"k": "x\u202ey"})
	b.Reset()
	_, _ = Document(&b).Write(doc)
	if !json.Valid(b.Bytes()) {
		t.Fatalf("JSON broken: %q", b.String())
	}
}
