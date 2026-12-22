package indexing

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCorruptUploadReceiptTriggersLoggedRetry(t *testing.T) {
	logs := captureTestLogs(t)
	p := testPipeline(t, 1024)
	path := filepath.Join(p.bgiDir(), "completed.bgi")
	if err := os.WriteFile(path, []byte("index"), 0600); err != nil {
		t.Fatal(err)
	}
	target := "s3:test"
	digest := sha256.Sum256([]byte(target))
	receipt := filepath.Join(p.stateDir(), fmt.Sprintf("uploaded-completed.bgi-%x.json", digest[:8]))
	if err := os.WriteFile(receipt, []byte("corrupt JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := p.SyncUploads(target, func(string) error { return nil }, true); err != nil || n != 1 {
		t.Fatalf("expected successful retry: n=%d err=%v", n, err)
	}
	if !strings.Contains(logs.String(), "malformed upload receipt") {
		t.Fatalf("missing malformed receipt diagnostic: %s", logs)
	}
}
