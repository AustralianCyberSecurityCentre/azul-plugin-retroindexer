package indexing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bedSet "github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/settings"
	"github.com/rs/zerolog"
)

func captureTestLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	previous := bedSet.Logger
	var logs bytes.Buffer
	bedSet.Logger = zerolog.New(&logs)
	t.Cleanup(func() { bedSet.Logger = previous })
	return &logs
}

func TestCollectInputLogsIgnoredMetadata(t *testing.T) {
	logs := captureTestLogs(t)
	dir := t.TempDir()
	missing := strings.Repeat("a", 64)
	for _, name := range []string{"not-a-sha256", missing} {
		if err := os.WriteFile(filepath.Join(dir, name+metaSuffix), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	n, err := collectInput(dir, io.Discard)
	if err != nil || n != 0 {
		t.Fatalf("count=%d err=%v", n, err)
	}
	for _, want := range []string{"invalid SHA-256 filename", "cannot stat staged binary", missing, "not-a-sha256"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing diagnostic %q in %s", want, logs)
		}
	}
}

func TestGenerateRetainsBinaryWithInvalidOrMissingMetadata(t *testing.T) {
	for _, tc := range []struct {
		name    string
		corrupt bool
	}{
		{"invalid metadata", true},
		{"missing metadata", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPipeline(t, 1024)
			m := Metadata{StreamLabel: "content", StreamSource: "testing"}
			for _, value := range []string{"first", "second"} {
				if _, err := p.AddStream(strings.NewReader(value), m); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			dirs, err := p.ReadyDirs()
			if err != nil || len(dirs) != 1 {
				t.Fatalf("ready: %v %v", dirs, err)
			}
			dir := dirs[0]
			binary := filepath.Join(dir, fmt.Sprintf("%x", sha256.Sum256([]byte("first"))))
			if tc.corrupt {
				err = os.WriteFile(binary+metaSuffix, []byte("not JSON"), 0600)
			} else {
				err = os.Remove(binary + metaSuffix)
			}
			if err != nil {
				t.Fatal(err)
			}
			tool := filepath.Join(t.TempDir(), "bgindex")
			if err := os.WriteFile(tool, []byte("#!/bin/sh\ncat > \"$2.bgi\"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			p.Config.BGIndexExecutable = tool
			if _, err := p.Generate(context.Background(), dir); err == nil {
				t.Fatal("expected invalid batch to fail")
			}
			if _, err := os.Stat(binary); err != nil {
				t.Fatalf("unindexed binary was lost: %v", err)
			}
			files, err := os.ReadDir(p.bgiDir())
			if err != nil || len(files) != 0 {
				t.Fatalf("invalid batch published an index: %v %v", files, err)
			}
		})
	}
}

func TestAttemptMarkerReadFailureIsReturned(t *testing.T) {
	p := testPipeline(t, 1024)
	if err := os.Mkdir(p.lastAttempt(), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := p.wasLastAttemptedBatch("batch"); err == nil {
		t.Fatal("expected an error reading a directory as the last-attempt marker")
	}
}

func TestNextIndexBaseReturnsStatFailure(t *testing.T) {
	p := testPipeline(t, 1024)
	if err := os.Remove(p.bgiDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.bgiDir(), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.nextIndexBase(); err == nil {
		t.Fatal("expected invalid index output directory to fail")
	}
}

func TestReadyDirsIgnoresIncompleteHiddenStaging(t *testing.T) {
	p := testPipeline(t, 1024)
	day := filepath.Join(p.base(), "20261220")
	for _, name := range []string{".legacy-incomplete", "1", "2-split-part1"} {
		if err := os.MkdirAll(filepath.Join(day, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	dirs, err := p.ReadyDirs()
	if err != nil || len(dirs) != 2 || filepath.Base(dirs[0]) != "1" || filepath.Base(dirs[1]) != "2-split-part1" {
		t.Fatalf("ready dirs: %v %v", dirs, err)
	}
}

func TestRepeatedlyFailedBatchIsRetainedOutsideReadyQueue(t *testing.T) {
	p := testPipeline(t, 1024)
	dir := filepath.Join(p.base(), "20261220", "1-split-part1")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat("a", 64)
	content := []byte("failed binary")
	if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.lastAttempt(), []byte(dir), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := p.Generate(context.Background(), dir)
	if err != nil || result != "" {
		t.Fatalf("expected retained failing batch and no index: %q (%v)", result, err)
	}
	retained := filepath.Join(p.stateDir(), "quarantine", "20261220-1-split-part1", name)
	got, err := os.ReadFile(retained)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("quarantined input missing: %s (%v)", got, err)
	}
	if dirs, err := p.ReadyDirs(); err != nil || len(dirs) != 0 {
		t.Fatalf("quarantined batch still ready: %v (%v)", dirs, err)
	}
	if _, err := os.Stat(p.lastAttempt()); !os.IsNotExist(err) {
		t.Fatalf("attempt marker not cleared: %v", err)
	}
}
