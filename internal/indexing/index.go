package indexing

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	bedSet "github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/settings"
)

var shaName = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

var errCannotSplit = errors.New("failed batch cannot be split")

// ReadyDirs finds rotated batches in date and sequence order.
func (p *Pipeline) ReadyDirs() ([]string, error) {
	root, err := os.ReadDir(p.base())
	if err != nil {
		return nil, err
	}
	var dates []string
	for _, d := range root {
		if d.IsDir() && len(d.Name()) == 8 {
			if _, err := time.Parse("20060102", d.Name()); err != nil {
				bedSet.Logger.Warn().Err(err).Str("path", filepath.Join(p.base(), d.Name())).Msg("ignoring invalid ready-batch date directory")
				continue
			}
			dates = append(dates, d.Name())
		}
	}
	sort.Strings(dates)
	var ready []string
	for _, date := range dates {
		children, err := os.ReadDir(filepath.Join(p.base(), date))
		if err != nil {
			return nil, err
		}
		sort.Slice(children, func(i, j int) bool {
			a, ea := strconv.Atoi(children[i].Name())
			b, eb := strconv.Atoi(children[j].Name())
			if ea == nil && eb == nil {
				return a < b
			}
			if ea == nil {
				return true
			}
			if eb == nil {
				return false
			}
			return children[i].Name() < children[j].Name()
		})
		for _, c := range children {
			// Hidden staging directories are not complete ready batches.
			if c.IsDir() && !strings.HasPrefix(c.Name(), ".") {
				ready = append(ready, filepath.Join(p.base(), date, c.Name()))
			}
		}
	}
	return ready, nil
}

// nextIndexBase returns a timestamp-based path for a new index without
// the .bgi extension. If an index already exists at that path, a numeric
// suffix is appended to avoid overwriting it.
//
// Example: /indices/content/bgi/20261221T101530.123456789
func (p *Pipeline) nextIndexBase() (string, error) {
	base := time.Now().UTC().Format("20060102T150405.000000000")
	for i := 0; ; i++ {
		name := base
		if i > 0 {
			name += fmt.Sprintf(".%03d", i)
		}
		candidate := filepath.Join(p.bgiDir(), name)
		if _, err := os.Lstat(candidate + ".bgi"); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", fmt.Errorf("check index output path %s: %w", candidate+".bgi", err)
		}
	}
}

// collectInput writes one line per staged binary in the comma-separated
// format expected by bgindex. Each line contains the binary's path,
// metadata fields and file size.
//
// Example:
// /cache/<sha256>,stream_label=content,stream_source=testing,file_size=4096
//
// Invalid entries are logged. Unreadable binaries or invalid metadata
// prevent publication of an incomplete index.
func collectInput(dir string, w io.Writer) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	names := make([]string, 0)
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), metaSuffix) {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	buf := bufio.NewWriter(w)
	n := 0
	indexed := make(map[string]bool, len(names))
	for _, name := range names {
		stem := strings.TrimSuffix(name, metaSuffix)
		metaPath := filepath.Join(dir, name)
		if !shaName.MatchString(stem) {
			bedSet.Logger.Warn().Str("path", metaPath).Msg("ignoring metadata with an invalid SHA-256 filename")
			continue
		}
		dataPath := filepath.Join(dir, stem)
		st, err := os.Lstat(dataPath)
		if err != nil {
			bedSet.Logger.Warn().Err(err).Str("path", dataPath).Str("metadata", metaPath).Msg("cannot stat staged binary")
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return n, fmt.Errorf("stat staged binary %s: %w", dataPath, err)
		}
		if !st.Mode().IsRegular() {
			bedSet.Logger.Warn().Str("path", dataPath).Msg("staged binary is not a regular file")
			return n, fmt.Errorf("staged binary is not a regular file: %s", dataPath)
		}
		metaInfo, err := os.Lstat(metaPath)
		if err != nil {
			return n, fmt.Errorf("stat staged metadata %s: %w", metaPath, err)
		}
		if !metaInfo.Mode().IsRegular() {
			return n, fmt.Errorf("staged metadata is not a regular file: %s", metaPath)
		}
		meta, err := os.ReadFile(metaPath)
		if err != nil {
			return n, fmt.Errorf("read staged metadata %s: %w", metaPath, err)
		}
		var m Metadata
		if err := json.Unmarshal(meta, &m); err != nil {
			bedSet.Logger.Warn().Err(err).Str("path", metaPath).Msg("malformed metadata for staged binary")
			return n, fmt.Errorf("parse staged metadata %s: %w", metaPath, err)
		}
		if err := validMetadata(m); err != nil {
			bedSet.Logger.Warn().Err(err).Str("path", metaPath).Msg("invalid metadata for staged binary")
			return n, fmt.Errorf("validate staged metadata %s: %w", metaPath, err)
		}
		if _, err := fmt.Fprintf(buf, "%s,%s,file_size=%d\n", dataPath, m.bigGrepLabels(), st.Size()); err != nil {
			return n, err
		}
		indexed[stem] = true
		n++
	}
	for _, entry := range entries {
		if shaName.MatchString(entry.Name()) && !indexed[entry.Name()] {
			dataPath := filepath.Join(dir, entry.Name())
			bedSet.Logger.Warn().Str("path", dataPath).Msg("staged binary has no usable metadata")
			return n, fmt.Errorf("staged binary has no usable metadata: %s", dataPath)
		}
	}
	return n, buf.Flush()
}

// wasLastAttemptedBatch checks whether a prior indexing attempt left its marker.
func (p *Pipeline) wasLastAttemptedBatch(dir string) (bool, error) {
	raw, err := os.ReadFile(p.lastAttempt())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read last indexing attempt %s: %w", p.lastAttempt(), err)
	}
	return string(raw) == dir, nil
}

// splitFailedBatch divides a failed batch into two smaller ready batches.
// It returns errCannotSplit for a single-binary batch or a batch that has
// already been split. The caller then moves it out of the ready-batch queue.
func splitFailedBatch(dir string) error {
	if strings.Contains(filepath.Base(dir), "-split") {
		return fmt.Errorf("%w: split directory %q failed again", errCannotSplit, dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var stems []string
	for _, e := range entries {
		if !e.IsDir() && shaName.MatchString(e.Name()) {
			stems = append(stems, e.Name())
		}
	}
	sort.Strings(stems)
	if len(stems) < 2 {
		return fmt.Errorf("%w: cannot split %s: fewer than two binaries", errCannotSplit, dir)
	}
	for i := 1; i <= 2; i++ {
		if err := os.Mkdir(dir+fmt.Sprintf("-split-part%d", i), 02775); err != nil {
			return err
		}
	}
	for i, stem := range stems {
		dest := dir + "-split-part1"
		if i >= len(stems)/2 {
			dest = dir + "-split-part2"
		}
		for _, file := range []string{stem, stem + metaSuffix} {
			old := filepath.Join(dir, file)
			if _, err := os.Stat(old); err != nil {
				if errors.Is(err, os.ErrNotExist) && file != stem {
					bedSet.Logger.Warn().Err(err).Str("path", old).Msg("metadata missing while splitting failed batch")
					continue
				}
				return fmt.Errorf("stat failed batch input %s: %w", old, err)
			}
			if err := os.Rename(old, filepath.Join(dest, file)); err != nil {
				return fmt.Errorf("move failed batch input %s: %w", old, err)
			}
		}
	}
	return os.Remove(dir)
}

// moveBatchToQuarantine moves a repeatedly failing batch to state/quarantine,
// outside the ready-batch queue. The original binary and metadata files remain
// on the staging volume for operator inspection and manual recovery.
func (p *Pipeline) moveBatchToQuarantine(dir string, reason error) error {
	quarantineRoot := filepath.Join(p.stateDir(), "quarantine")
	if err := os.MkdirAll(quarantineRoot, 02775); err != nil {
		return err
	}
	// Include the original date and batch name to avoid collisions across days.
	basename := filepath.Base(filepath.Dir(dir)) + "-" + filepath.Base(dir)
	var dest string
	for i := 0; ; i++ {
		dest = filepath.Join(quarantineRoot, basename)
		if i > 0 {
			dest += fmt.Sprintf("-%d", i)
		}
		_, err := os.Lstat(dest)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
	}
	if err := os.Rename(dir, dest); err != nil {
		return err
	}
	// A stale attempt marker must not affect the next ready batch.
	if err := os.Remove(p.lastAttempt()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("quarantined %s at %s but failed to clear attempt marker: %w", dir, dest, err)
	}
	bedSet.Logger.Error().Err(reason).Str("original", dir).Str("quarantine", dest).
		Msg("index batch quarantined after persistent indexing failure; files retained for manual recovery")
	return nil
}

// recoverFailedBatch splits a failed batch or removes it from the ready queue.
// Successful recovery produces no index; the next pass processes split batches.
func (p *Pipeline) recoverFailedBatch(dir string) error {
	if err := splitFailedBatch(dir); err != nil {
		if errors.Is(err, errCannotSplit) {
			if quarantineErr := p.moveBatchToQuarantine(dir, err); quarantineErr != nil {
				return quarantineErr
			}
			return nil // irreducible failures must not block all later batches
		}
		return err
	}
	bedSet.Logger.Warn().Str("path", dir).Msg("split failed index batch into two ready batches")
	// Clear the marker when split succeeds: the next directory has not failed.
	if err := os.Remove(p.lastAttempt()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil // another pass will pick up split directories
}

// Generate runs bgindex against one ready batch and publishes its output
// atomically on the local filesystem before removing the source batch.
func (p *Pipeline) Generate(ctx context.Context, dir string) (string, error) {
	if p.Config.SplitOnFailure {
		attempted, err := p.wasLastAttemptedBatch(dir)
		if err != nil {
			return "", err
		}
		if attempted {
			return "", p.recoverFailedBatch(dir)
		}
	}

	// A new index can occupy considerable space while its source binaries
	// remain on the PVC. Avoid repeatedly attempting the build when there is
	// insufficient working space; this is a temporary condition, not a broken
	// input batch, so do not update the persistent failure marker.
	if p.Config.MinFreeBytes > 0 {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return "", err
		}
		var inputSize int64
		for _, entry := range entries {
			if !entry.IsDir() && shaName.MatchString(entry.Name()) {
				info, err := entry.Info()
				if err != nil {
					return "", err
				}
				inputSize += info.Size()
			}
		}
		available, err := availableBytes(p.stateDir())
		if err != nil {
			return "", fmt.Errorf("check index PVC free space: %w", err)
		}
		if available < p.Config.MinFreeBytes || inputSize > available-p.Config.MinFreeBytes {
			return "", fmt.Errorf("insufficient free PVC space to build index %s: available %d, estimated workspace %d, reserve %d bytes", dir, available, inputSize, p.Config.MinFreeBytes)
		}
	}
	if err := os.WriteFile(p.lastAttempt(), []byte(dir), 0664); err != nil {
		return "", err
	}
	input, err := os.CreateTemp(p.stateDir(), "bgindex-input-")
	if err != nil {
		return "", err
	}
	defer func() {
		if err := input.Close(); err != nil {
			bedSet.Logger.Error().Err(err).Str("path", input.Name()).Msg("failed to close temporary index input")
		}
		if err := os.Remove(input.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			bedSet.Logger.Error().Err(err).Str("path", input.Name()).Msg("failed to remove temporary index input")
		}
	}()
	count, err := collectInput(dir, input)
	if err != nil {
		return "", err
	}
	if count == 0 {
		return "", fmt.Errorf("no valid metadata+binary pairs in %s", dir)
	}

	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return "", err
	}

	// Derive a conservative summary from the exact input passed to BigGrep.
	// A failure here must not produce a misleading sidecar.
	summary, err := summarizeInput(input.Name())
	if err != nil {
		return "", fmt.Errorf("summarize index input: %w", err)
	}

	indexBase, err := p.nextIndexBase()
	if err != nil {
		return "", err
	}

	// All indexes (including periodic snapshots) must have unique names.
	// Otherwise a newer periodic build can overwrite an older failed upload.
	// Writing to .hidden.bgi ensures readers never observe a partially built index.
	hidden := filepath.Join(p.bgiDir(), "."+filepath.Base(indexBase))

	defer func() {
		err := os.Remove(hidden + ".bgi")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			bedSet.Logger.Error().Err(err).Str("path", hidden+".bgi").Msg("failed to remove temporary index")
		}
	}()

	cctx, cancel := context.WithTimeout(ctx, p.Config.Timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, p.Config.BGIndexExecutable, "-p", hidden, "-z", "-L")
	cmd.Stdin = input

	out, err := cmd.CombinedOutput()

	if err != nil {
		return "", fmt.Errorf("bgindex failed for %s: %w: %s", dir, err, string(out))
	}
	final := indexBase + ".bgi"
	// Prepare the metadata before exposing the completed index. A failed
	// sidecar write must not leave a publishable index without its bounds.
	metaPath := strings.TrimSuffix(final, ".bgi") + ".meta.json"
	metadata, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return "", err
	}
	metadata = append(metadata, '\n')
	metaTmp, err := os.CreateTemp(p.bgiDir(), ".index-summary-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if err := os.Remove(metaTmp.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			bedSet.Logger.Error().Err(err).Str("path", metaTmp.Name()).Msg("failed to remove temporary metadata")
		}
	}()
	if _, err := metaTmp.Write(metadata); err != nil {
		if closeErr := metaTmp.Close(); closeErr != nil {
			bedSet.Logger.Error().Err(closeErr).Str("path", metaTmp.Name()).Msg("failed to close temporary metadata")
		}
		return "", err
	}
	if err := metaTmp.Sync(); err != nil {
		if closeErr := metaTmp.Close(); closeErr != nil {
			bedSet.Logger.Error().Err(closeErr).Str("path", metaTmp.Name()).Msg("failed to close temporary metadata")
		}
		return "", err
	}
	if err := metaTmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(metaTmp.Name(), metaPath); err != nil {
		return "", err
	}
	// Publish the index last: upload discovery only considers .bgi files.
	if err := os.Rename(hidden+".bgi", final); err != nil {
		if removeErr := os.Remove(metaPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			bedSet.Logger.Error().Err(removeErr).Str("path", metaPath).Msg("failed to remove metadata after index publication failure")
		}
		return "", err
	}
	// Do not delete originals until successful output exists.
	if err := os.RemoveAll(dir); err != nil {
		return final, err
	}
	if err := os.Remove(p.lastAttempt()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return final, err
	}
	return final, nil
}

// IndexReady processes staged batches; cloud publication is handled separately
// in normal operation, allowing failed uploads to be retried.
func (p *Pipeline) IndexReady(ctx context.Context, uploaded func(string) error) (int, error) {
	dirs, err := p.ReadyDirs()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, dir := range dirs {
		final, err := p.Generate(ctx, dir)
		if err != nil {
			return n, fmt.Errorf("index %s: %w", dir, err)
		}
		if final == "" {
			continue
		}
		bedSet.Logger.Info().
			Str("index", final).
			Msg("generated index")
		n++
		if uploaded != nil {
			if err := uploaded(final); err != nil {
				return n, fmt.Errorf("upload %s: %w", final, err)
			}
		}
	}
	return n, nil
}
