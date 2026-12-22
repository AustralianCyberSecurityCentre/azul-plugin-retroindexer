package indexing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	bedSet "github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/settings"
)

type uploadReceipt struct {
	Target  string `json:"target"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
}

// SyncUploads publishes completed indexes from the staging PVC to Bedrock
// object storage. Upload failures leave local indexes available for retries.
// Local indexes are deleted only after a successful Put and unchanged-file
// check. Retain-local mode uses a target-scoped receipt to avoid republishing
// giant indexes every polling cycle; receipts are not used in cleanup mode.
func (p *Pipeline) SyncUploads(target string, upload func(string) error, keepLocal bool) (int, error) {
	// Validate that a cloud publisher has been configured.
	if target == "" || upload == nil {
		return 0, fmt.Errorf("cannot sync indexes: cloud publisher is not configured")
	}

	// Find completed indexes in the local BGI directory.
	files, err := os.ReadDir(p.bgiDir())
	if err != nil {
		return 0, err
	}

	// Scope upload receipts to the destination to avoid false positives
	// when switching between cloud backends.
	targetHash := sha256.Sum256([]byte(target))
	suffix := hex.EncodeToString(targetHash[:8])

	count := 0
	for _, file := range files {
		// Ignore directories, hidden files, and non-index files.
		if file.IsDir() || strings.HasPrefix(file.Name(), ".") || !strings.HasSuffix(file.Name(), ".bgi") {
			continue
		}

		// Verify that the completed index is a regular file.
		path := filepath.Join(p.bgiDir(), file.Name())
		before, err := os.Stat(path)
		if err != nil {
			return count, fmt.Errorf("stat completed index %s: %w", path, err)
		}
		if !before.Mode().IsRegular() {
			bedSet.Logger.Warn().Str("path", path).Msg("ignoring completed index that is not a regular file")
			continue
		}

		// Check whether this index has already been uploaded to the current
		// destination when local copies are being retained.
		receiptPath := filepath.Join(p.stateDir(), "uploaded-"+file.Name()+"-"+suffix+".json")

		if keepLocal {
			var receipt uploadReceipt
			raw, readErr := os.ReadFile(receiptPath)

			switch {
			case errors.Is(readErr, os.ErrNotExist):
				// No receipt yet; publish this index.
			case readErr != nil:
				bedSet.Logger.Warn().Err(readErr).Str("path", receiptPath).Msg("cannot read upload receipt; retrying publication")
			default:
				if err := json.Unmarshal(raw, &receipt); err != nil {
					bedSet.Logger.Warn().Err(err).Str("path", receiptPath).Msg("malformed upload receipt; retrying publication")
				} else if receipt.Target == target && receipt.Size == before.Size() && receipt.ModTime == before.ModTime().UnixNano() {
					continue
				}
			}
		}

		// Upload the index to the configured destination.
		if err := upload(path); err != nil {
			return count, fmt.Errorf("upload %s: %w", path, err)
		}

		// Ensure the index was not modified during upload.
		// Changed files are retained so they can be retried safely.
		after, err := os.Stat(path)
		if err != nil {
			return count, fmt.Errorf("stat uploaded index %s: %w", path, err)
		}
		if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
			return count, fmt.Errorf("index changed during cloud upload: %s (retained for retry)", path)
		}

		if keepLocal {
			// Record successful publication so retained indexes are not
			// uploaded again on subsequent polling cycles.
			data, err := json.Marshal(uploadReceipt{
				Target:  target,
				Size:    before.Size(),
				ModTime: before.ModTime().UnixNano(),
			})
			if err != nil {
				return count, err
			}

			// Write the receipt to a temporary file before atomically
			// renaming it to its final location.
			tmp, err := os.CreateTemp(p.stateDir(), ".uploaded-")
			if err != nil {
				return count, err
			}

			_, writeErr := tmp.Write(data)
			if writeErr == nil {
				writeErr = tmp.Sync()
			}
			if closeErr := tmp.Close(); writeErr == nil {
				writeErr = closeErr
			} else if closeErr != nil {
				bedSet.Logger.Error().Err(closeErr).Str("path", tmp.Name()).Msg("failed to close temporary upload receipt")
			}

			if writeErr == nil {
				writeErr = os.Rename(tmp.Name(), receiptPath)
			}

			// Clean up the temporary receipt if it still exists.
			if err := os.Remove(tmp.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
				bedSet.Logger.Error().Err(err).Str("path", tmp.Name()).Msg("failed to remove temporary upload receipt")
			}
			if writeErr != nil {
				return count, writeErr
			}
		} else {
			// Remove the uploaded index before its summary. If deletion fails,
			// retain the summary so a retry uses the same type/size partition.
			if err := os.Remove(path); err != nil {
				return count, fmt.Errorf("uploaded but could not remove local index %s: %w", path, err)
			}

			metaPath := strings.TrimSuffix(path, ".bgi") + ".meta.json"
			if err := os.Remove(metaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return count, fmt.Errorf("remove uploaded summary %s: %w", metaPath, err)
			}

			// Remove any obsolete receipt from a previous retain-local upload.
			if err := os.Remove(receiptPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				bedSet.Logger.Error().Err(err).Str("path", receiptPath).Msg("failed to remove obsolete upload receipt")
			}
		}

		count++
	}

	return count, nil
}
