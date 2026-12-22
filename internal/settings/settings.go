// Package settings loads Retroindexer deployment configuration.
package settings

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	bedsettings "github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/settings"
)

// Deployment contains the environment-facing settings. Values are kept as
// strings here so the indexing and storage packages can validate and return
// errors with the relevant setting name before constructing their runtime config.
type Deployment struct {
	RootPath               string `koanf:"root_path"`
	IndexerName            string `koanf:"indexer_name"`
	StreamLabels           string `koanf:"stream_labels"`
	MaxBytesBeforeIndexing string `koanf:"max_bytes_before_indexing"`
	MinFreeBytes           string `koanf:"min_free_bytes"`
	TimeoutMinutes         string `koanf:"timeout_minutes"`
	PeriodicMinutes        string `koanf:"periodic_minutes"`
	PollSeconds            string `koanf:"poll_seconds"`
	BGIndex                string `koanf:"bgindex"`
	Once                   string `koanf:"once"`
	SplitOnFailure         string `koanf:"split_on_failure"`
	RequireHistoric        string `koanf:"require_historic"`

	StorageBackend   string `koanf:"storage_backend"`
	StorageBucket    string `koanf:"storage_bucket"`
	StoragePrefix    string `koanf:"storage_prefix"`
	StorageEndpoint  string `koanf:"storage_endpoint"`
	S3Endpoint       string `koanf:"s3_endpoint"`
	S3Region         string `koanf:"s3_region"`
	S3AccessKey      string `koanf:"s3_access_key"`
	S3SecretKey      string `koanf:"s3_secret_key"`
	S3Secure         string `koanf:"s3_secure"`
	AzureAccount     string `koanf:"azure_account"`
	AzureAccessKey   string `koanf:"azure_access_key"`
	KeepLocalIndexes string `koanf:"keep_local_indexes"`
}

// legacyEnv preserves existing RETROINDEXER_* deployment variables as defaults.
// Bedrock's standard RETROINDEXER.<KEY> and RETROINDEXER__<KEY> settings take precedence.
func legacyEnv(key, fallback string) string {
	if value := os.Getenv("RETROINDEXER_" + key); value != "" {
		return value
	}
	return fallback
}

// FromEnv uses the same Bedrock configuration parser as Dispatcher. Load once
// at startup and pass the result to the indexing and storage configuration builders.
func FromEnv() Deployment {
	defaults := Deployment{
		RootPath:               legacyEnv("ROOT_PATH", "/indices"),
		IndexerName:            legacyEnv("INDEXER_NAME", "content"),
		StreamLabels:           legacyEnv("STREAM_LABELS", "content"),
		MaxBytesBeforeIndexing: legacyEnv("MAX_BYTES_BEFORE_INDEXING", strconv.FormatInt(10<<30, 10)),
		MinFreeBytes:           legacyEnv("MIN_FREE_BYTES", strconv.FormatInt(5<<30, 10)),
		TimeoutMinutes:         legacyEnv("TIMEOUT_MINUTES", "60"),
		PeriodicMinutes:        legacyEnv("PERIODIC_MINUTES", "60"),
		PollSeconds:            legacyEnv("POLL_SECONDS", "10"),
		BGIndex:                legacyEnv("BGINDEX", "bgindex"),
		Once:                   legacyEnv("ONCE", "false"),
		SplitOnFailure:         legacyEnv("SPLIT_ON_FAILURE", "true"),
		RequireHistoric:        legacyEnv("REQUIRE_HISTORIC", "false"),
		StorageBackend:         legacyEnv("STORAGE_BACKEND", "none"),
		StorageBucket:          legacyEnv("STORAGE_BUCKET", ""),
		StoragePrefix:          legacyEnv("STORAGE_PREFIX", ""),
		StorageEndpoint:        legacyEnv("STORAGE_ENDPOINT", ""),
		S3Endpoint:             legacyEnv("S3_ENDPOINT", ""),
		S3Region:               legacyEnv("S3_REGION", "us-east-1"),
		S3AccessKey:            legacyEnv("S3_ACCESS_KEY", ""),
		S3SecretKey:            legacyEnv("S3_SECRET_KEY", ""),
		S3Secure:               legacyEnv("S3_SECURE", "true"),
		AzureAccount:           legacyEnv("AZURE_ACCOUNT", ""),
		AzureAccessKey:         legacyEnv("AZURE_ACCESS_KEY", ""),
		KeepLocalIndexes:       legacyEnv("KEEP_LOCAL_INDEXES", "false"),
	}
	return *bedsettings.ParseSettings(defaults, "RETROINDEXER", nil)
}

// ParseBool rejects malformed values rather than silently interpreting them as false.
func ParseBool(key, value string) (bool, error) {
	result, err := strconv.ParseBool(strings.ToLower(value))
	if err != nil {
		return false, fmt.Errorf("RETROINDEXER_%s must be a boolean: %w", key, err)
	}
	return result, nil
}

// ParseInt reads a base-10 integer, such as a byte count or number of minutes.
func ParseInt(key, value string) (int64, error) {
	result, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("RETROINDEXER_%s must be an integer: %w", key, err)
	}
	return result, nil
}
