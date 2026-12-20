package indexing

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDisabledStreamLabelReturnsError(t *testing.T) {
	p := testPipeline(t, 1024)
	added, err := p.AddStream(strings.NewReader("content"), Metadata{StreamLabel: "other", StreamSource: "testing"})
	if added || err == nil {
		t.Fatalf("disabled stream should fail: added=%v err=%v", added, err)
	}
}

func TestDuplicateWithoutMetadataIsNotSilentlyAccepted(t *testing.T) {
	p := testPipeline(t, 1024)
	m := Metadata{StreamLabel: "content", StreamSource: "testing"}
	value := "content"
	if _, err := p.AddStream(strings.NewReader(value), m); err != nil {
		t.Fatal(err)
	}
	dir := p.partitionCacheDir(partitionFor(m, int64(len(value))))
	path := filepath.Join(dir, fmt.Sprintf("%x", sha256.Sum256([]byte(value))))
	if err := os.Remove(path + metaSuffix); err != nil {
		t.Fatal(err)
	}
	added, err := p.AddStream(strings.NewReader(value), m)
	if err == nil || added {
		t.Fatalf("incomplete cached entry was accepted: added=%v err=%v", added, err)
	}
}
