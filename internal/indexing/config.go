package indexing

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/settings"
)

// Config controls local staging, batch rotation, and BigGrep execution.
type Config struct {
	// Root is the directory on the staging volume containing all indexers.
	Root string
	// Name identifies this indexer's directory under Root.
	Name string
	// StreamLabels is the set of datastream labels accepted for indexing.
	StreamLabels map[string]bool
	// MaxBytes is the binary-byte rotation threshold for an active partition,
	// and the maximum size of an individual stream accepted by AddStream.
	MaxBytes int64
	// MinFreeBytes is the minimum free space to reserve on the staging volume.
	MinFreeBytes int64
	// Timeout limits each bgindex process.
	Timeout time.Duration
	// Periodic controls time-based batch rotation; non-positive values disable it.
	Periodic time.Duration
	// Poll is the delay between background indexing passes.
	Poll time.Duration
	// BGIndexExecutable is the path or executable name of BigGrep's bgindex tool.
	BGIndexExecutable string
	// Once runs only one background indexing pass.
	Once bool
	// SplitOnFailure splits failed batches once and retains unsplittable failures
	// in the quarantine directory for manual recovery.
	SplitOnFailure bool
	// RequireHistoric includes events that predate plugin registration.
	RequireHistoric bool
}

// FromEnv loads and validates indexing settings.
func FromEnv() (Config, error) {
	return FromSettings(settings.FromEnv())
}

// FromSettings converts the shared deployment settings to runtime values.
func FromSettings(s settings.Deployment) (Config, error) {
	c := Config{
		Root:              s.RootPath,
		Name:              s.IndexerName,
		BGIndexExecutable: s.BGIndex,
		StreamLabels:      make(map[string]bool),
	}
	for _, label := range strings.Split(s.StreamLabels, ",") {
		if label = strings.TrimSpace(label); label != "" {
			c.StreamLabels[label] = true
		}
	}
	var err error
	if c.MaxBytes, err = settings.ParseInt("MAX_BYTES_BEFORE_INDEXING", s.MaxBytesBeforeIndexing); err != nil {
		return c, err
	}
	if c.MinFreeBytes, err = settings.ParseInt("MIN_FREE_BYTES", s.MinFreeBytes); err != nil {
		return c, err
	}
	if c.Timeout, err = parseDuration("TIMEOUT_MINUTES", s.TimeoutMinutes, time.Minute); err != nil {
		return c, err
	}
	if c.Periodic, err = parseDuration("PERIODIC_MINUTES", s.PeriodicMinutes, time.Minute); err != nil {
		return c, err
	}
	if c.Poll, err = parseDuration("POLL_SECONDS", s.PollSeconds, time.Second); err != nil {
		return c, err
	}
	if c.Once, err = settings.ParseBool("ONCE", s.Once); err != nil {
		return c, err
	}
	if c.RequireHistoric, err = settings.ParseBool("REQUIRE_HISTORIC", s.RequireHistoric); err != nil {
		return c, err
	}
	if c.SplitOnFailure, err = settings.ParseBool("SPLIT_ON_FAILURE", s.SplitOnFailure); err != nil {
		return c, err
	}
	switch {
	case strings.TrimSpace(c.Root) == "":
		return c, fmt.Errorf("RETROINDEXER_ROOT_PATH must not be empty")
	case c.Name == "" || strings.ContainsAny(c.Name, "/\\."):
		return c, fmt.Errorf("unsafe RETROINDEXER_INDEXER_NAME %q", c.Name)
	case strings.TrimSpace(c.BGIndexExecutable) == "":
		return c, fmt.Errorf("RETROINDEXER_BGINDEX must not be empty")
	case c.MaxBytes < MinDataSize || c.MaxBytes == math.MaxInt64:
		return c, fmt.Errorf("RETROINDEXER_MAX_BYTES_BEFORE_INDEXING must be between %d and %d", MinDataSize, int64(math.MaxInt64-1))
	case c.MinFreeBytes < 0:
		return c, fmt.Errorf("RETROINDEXER_MIN_FREE_BYTES must not be negative")
	case c.Timeout <= 0:
		return c, fmt.Errorf("RETROINDEXER_TIMEOUT_MINUTES must be positive")
	case c.Poll <= 0:
		return c, fmt.Errorf("RETROINDEXER_POLL_SECONDS must be positive")
	}
	return c, nil
}

// parseDuration parses an integer setting and converts it to a duration using
// the specified unit, returning an error if parsing fails or the resulting
// duration would overflow the supported range.
func parseDuration(key, value string, unit time.Duration) (time.Duration, error) {
	count, err := settings.ParseInt(key, value)
	if err != nil {
		return 0, err
	}
	if count > math.MaxInt64/int64(unit) || count < math.MinInt64/int64(unit) {
		return 0, fmt.Errorf("RETROINDEXER_%s exceeds the supported duration range", key)
	}
	return time.Duration(count) * unit, nil
}
