// Package storage publishes completed immutable Retrohunt indexes using the
// same azul-bedrock FileStorage implementations used by Azul Backup.
package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/store"
	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/indexstorage"
	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/settings"
)

// Settings controls publication of completed indexes to object storage.
type Settings struct {
	// Backend is "none" (local only), "s3", or "azure".
	Backend string
	// Bucket is the S3 bucket or Azure Blob container.
	Bucket string
	// Prefix is the shared source/label namespace, defaulting to retrohunt/indices.
	Prefix string
	// Endpoint is the S3 server address or Azure Blob account URL.
	Endpoint string
	// Region is the S3 region.
	Region string
	// AccessKey and SecretKey are optional S3 credentials; IAM is used if both are empty.
	AccessKey string
	SecretKey string
	// AzureAccount and AzureAccessKey configure Azure Blob authentication.
	AzureAccount   string
	AzureAccessKey string
	// Secure enables HTTPS for S3.
	Secure bool
	// KeepLocal retains successfully uploaded indexes and records upload receipts.
	KeepLocal bool
}

// FromEnv loads and validates cloud settings without establishing a connection.
func FromEnv() (Settings, error) {
	return FromSettings(settings.FromEnv())
}

// FromSettings validates storage configuration from the shared deployment settings.
func FromSettings(deployment settings.Deployment) (Settings, error) {
	s := Settings{
		Backend:        strings.ToLower(deployment.StorageBackend),
		Bucket:         deployment.StorageBucket,
		Prefix:         strings.Trim(deployment.StoragePrefix, "/"),
		Endpoint:       deployment.StorageEndpoint,
		Region:         deployment.S3Region,
		AccessKey:      deployment.S3AccessKey,
		SecretKey:      deployment.S3SecretKey,
		AzureAccount:   deployment.AzureAccount,
		AzureAccessKey: deployment.AzureAccessKey,
	}
	if s.Endpoint == "" {
		s.Endpoint = deployment.S3Endpoint
	}
	var err error
	if s.Secure, err = settings.ParseBool("S3_SECURE", deployment.S3Secure); err != nil {
		return s, err
	}
	if s.KeepLocal, err = settings.ParseBool("KEEP_LOCAL_INDEXES", deployment.KeepLocalIndexes); err != nil {
		return s, err
	}

	if s.Backend != "none" && s.Backend != "s3" && s.Backend != "azure" {
		return s, fmt.Errorf("unsupported storage backend %q (expected none, s3, azure)", s.Backend)
	}
	if s.Backend == "none" {
		return s, nil
	}
	if s.Bucket == "" {
		return s, errors.New("RETROINDEXER_STORAGE_BUCKET is required")
	}
	if _, _, err := ParseLocation(s.Prefix); err != nil {
		return s, fmt.Errorf("RETROINDEXER_STORAGE_PREFIX: %w", err)
	}
	if s.Backend == "azure" {
		if s.Endpoint == "" {
			return s, errors.New("RETROINDEXER_STORAGE_ENDPOINT must be the Azure Blob account URL")
		}
		u, err := url.Parse(s.Endpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return s, errors.New("azure blob endpoint must be an https URL")
		}
	}
	if s.Backend == "s3" && (s.AccessKey == "") != (s.SecretKey == "") {
		return s, errors.New("both RETROINDEXER_S3_ACCESS_KEY and RETROINDEXER_S3_SECRET_KEY must be set together")
	}
	return s, nil
}

// Publisher writes immutable indexes through the configured Bedrock FileStorage backend.
type Publisher struct {
	backend store.FileStorage
	prefix  string
	target  string
}

// New adapts the selected backend to Bedrock store.FileStorage. Both Azure
// Blob containers and S3 buckets are written through the same Put method.
func New(s Settings) (*Publisher, error) {
	if s.Backend == "none" {
		return nil, nil
	}
	var backend store.FileStorage
	var err error
	switch s.Backend {
	case "azure":
		// Bedrock handles Azure Blob authentication and the blob upload.
		backend, err = store.NewAzureStore(s.Endpoint, s.Bucket, s.AzureAccount, s.AzureAccessKey, nil)
	case "s3":
		if s.AccessKey == "" {
			// Use workload/instance IAM credentials when explicit keys are absent.
			backend, err = store.NewS3StoreIAM(s.Endpoint, s.Secure, s.Bucket, s.Region, nil, store.AutomaticAgeOffSettings{})
		} else {
			// Explicit keys also support S3-compatible services.
			backend, err = store.NewS3Store(s.Endpoint, s.AccessKey, s.SecretKey, s.Secure, s.Bucket, s.Region, nil, store.AutomaticAgeOffSettings{})
		}
	default:
		return nil, fmt.Errorf("unrecognised backend %q", s.Backend)
	}
	if err != nil {
		return nil, err
	}
	return &Publisher{
		backend: backend,
		prefix:  s.Prefix,
		target:  fmt.Sprintf("%s:%s:%s:%s:%s", s.Backend, s.Endpoint, s.Bucket, s.Prefix, s.Region),
	}, nil
}

// ParseLocation converts a logical prefix to the two components expected by
// Bedrock's FileStorage interface. The writer and Retrohunt reader MUST use the same value.
// The default is retrohunt/indices for compatibility with Retrohunt's reader.
func ParseLocation(prefix string) (string, string, error) {
	if prefix == "" {
		prefix = "retrohunt/indices"
	}
	parts := strings.SplitN(prefix, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("index prefix %q must contain source/label", prefix)
	}
	for _, component := range strings.Split(prefix, "/") {
		if component == "" || component == "." || component == ".." || strings.ContainsAny(component, "\\\r\n") {
			return "", "", fmt.Errorf("unsafe index prefix %q", prefix)
		}
	}
	return parts[0], parts[1], nil
}

// UploadFile publishes an immutable, content-addressed index followed by a
// ready marker. Retrohunt lists only ready markers and verifies SHA-256 on fetch.
func (p *Publisher) UploadFile(path string) (string, error) {
	if !strings.HasSuffix(strings.ToLower(path), ".bgi") {
		return "", fmt.Errorf("not a .bgi index: %s", path)
	}
	source, label, err := ParseLocation(p.prefix)
	if err != nil {
		return "", err
	}
	manager := indexstorage.Manager{Storage: p.backend, Source: source, Label: label}
	id, err := manager.PutWithMetadata(path, strings.TrimSuffix(path, ".bgi")+".meta.json")
	if err != nil {
		return "", err
	}
	// Resolve the partition from the same sidecar used by PutWithMetadata.
	// Object keys are type/size/hash.bgi for v2 and flat for legacy v1.
	summaryPath := strings.TrimSuffix(path, ".bgi") + ".meta.json"
	raw, readErr := os.ReadFile(summaryPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return "", readErr
	}
	if readErr == nil {
		var summary struct {
			SchemaVersion int    `json:"schema_version"`
			FileTypeGroup string `json:"file_type_group"`
			SizeClass     string `json:"size_class"`
		}
		if err := json.Unmarshal(raw, &summary); err != nil {
			return "", err
		}
		if summary.SchemaVersion == 2 {
			return source + "/" + label + "/" + summary.FileTypeGroup + "/" + summary.SizeClass + "/" + id + ".bgi", nil
		}
	}
	return source + "/" + label + "/" + id + ".bgi", nil
}

func (p *Publisher) Target() string { return p.target }
