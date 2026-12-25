package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// source says which snapshot file a finding's evidence points into.
type source struct {
	input string
	at    time.Time // when the data was collected; zero if unknown
}

func newSource(raw []byte, meta *SnapshotMetadata) source {
	sum := sha256.Sum256(raw)
	s := source{input: hex.EncodeToString(sum[:])}
	if meta != nil {
		s.at, _ = time.Parse(time.RFC3339, meta.ExportedAt) // zero on error
	}
	return s
}

// item is the evidence that the snapshot holds fields at pointer, a JSON
// Pointer (RFC 6901). It is nil if the record cannot be captured: the finding
// is then kept without it.
func (s source) item(pointer string, fields map[string]string) []findings.Evidence {
	data := map[string]string{"input": s.input, "pointer": pointer}
	maps.Copy(data, fields)
	e, err := findings.NewEvidence("snapshot_item", data, s.at)
	if err != nil {
		return nil
	}
	return []findings.Evidence{e}
}

// at points to element i of the list at path.
func at(path string, i int) string { return path + "/" + strconv.Itoa(i) }

func joinPorts(ports []int) string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(p)
	}
	return strings.Join(out, ",")
}

// joinRanges writes each range as protocol:from-to.
func joinRanges(ranges []PortRange) string {
	out := make([]string, len(ranges))
	for i, r := range ranges {
		out[i] = fmt.Sprintf("%s:%d-%d", r.Protocol, r.From, r.To)
	}
	return strings.Join(out, ",")
}
