package indexing

import (
	"strings"
	"testing"
	"time"
)

func TestIndexingConfigurationRejectsInvalidValues(t *testing.T) {
	cases := map[string]string{
		"MAX_BYTES_BEFORE_INDEXING": "3",
		"MIN_FREE_BYTES":            "-1",
		"TIMEOUT_MINUTES":           "999999999999999999",
		"POLL_SECONDS":              "0",
		"REQUIRE_HISTORIC":          "treu",
		"SPLIT_ON_FAILURE":          "maybe",
		"ONCE":                      "maybe",
	}
	for key, value := range cases {
		t.Run(key, func(t *testing.T) {
			t.Setenv("RETROINDEXER_"+key, value)
			if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("expected error for %s, got %v", key, err)
			}
		})
	}
}

func TestIndexingConfigurationPreservesDeploymentUnits(t *testing.T) {
	t.Setenv("RETROINDEXER_BGINDEX", "/opt/bin/bgindex")
	t.Setenv("RETROINDEXER_TIMEOUT_MINUTES", "2")
	t.Setenv("RETROINDEXER_PERIODIC_MINUTES", "0")
	t.Setenv("RETROINDEXER_POLL_SECONDS", "3")
	t.Setenv("RETROINDEXER_STREAM_LABELS", " content, other ")
	got, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if got.BGIndexExecutable != "/opt/bin/bgindex" || got.Timeout != 2*time.Minute ||
		got.Periodic != 0 || got.Poll != 3*time.Second || !got.StreamLabels["content"] || !got.StreamLabels["other"] {
		t.Fatalf("unexpected indexing configuration: %+v", got)
	}
}
