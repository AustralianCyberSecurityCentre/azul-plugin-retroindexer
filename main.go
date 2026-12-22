package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/plugin"
	bedSet "github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/settings"
	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/dispatcher"
	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/indexing"
	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/settings"
	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/storage"
)

func main() {
	if err := run(); err != nil {
		bedSet.Logger.Fatal().Err(err).Msg("Retroindexer failed")
	}
}

// run wires the dispatcher ingestor, index builder, and optional cloud publisher.
func run() error {
	mode := flag.String("mode", "all", "all (Go plugin ingestor + indexer), or index (index existing staging batches)")
	flush := flag.Bool("flush", false, "rotate current cache into ready batch and exit")
	flag.Parse()
	deployment := settings.FromEnv()
	cfg, err := indexing.FromSettings(deployment)
	if err != nil {
		return err
	}
	if !*flush {
		if *mode != "index" && *mode != "all" {
			return fmt.Errorf("unsupported mode %q", *mode)
		}
		if *mode == "all" && !cfg.StreamLabels["content"] {
			return fmt.Errorf("RETROINDEXER_STREAM_LABELS must include content in all mode")
		}
	}
	p, err := indexing.New(cfg)
	if err != nil {
		return err
	}
	if *flush {
		return p.Flush()
	}
	sc, err := storage.FromSettings(deployment)
	if err != nil {
		return err
	}
	publisher, err := storage.New(sc)
	if err != nil {
		return err
	}
	upload := func(path string) error {
		if publisher == nil {
			return fmt.Errorf("cloud storage disabled")
		}
		key, err := publisher.UploadFile(path)
		if err == nil {
			bedSet.Logger.Info().Str("path", path).Str("object_key", key).Msg("uploaded index")
		}
		return err
	}
	if publisher == nil {
		bedSet.Logger.Info().Str("root", cfg.Root).Msg("cloud storage disabled; retaining local indexes")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	// Build rotated batches first, then publish any completed indexes awaiting upload.
	indexTick := func() error {
		_, indexErr := p.IndexReady(ctx, nil)
		// Even after an indexing failure, retry publishing indexes from prior passes.
		if publisher != nil {
			n, syncErr := p.SyncUploads(publisher.Target(), upload, sc.KeepLocal)
			if syncErr != nil {
				if cfg.Once {
					return errors.Join(indexErr, fmt.Errorf("cloud publish: %w", syncErr))
				}
				bedSet.Logger.Error().Err(syncErr).Msg("cloud publication or local cleanup failed")
			} else if n > 0 {
				bedSet.Logger.Info().Int("count", n).Str("backend", sc.Backend).Bool("keep_local", sc.KeepLocal).Msg("published indexes")
			}
		}
		return indexErr
	}

	// Poll independently of incoming jobs so idle periods can still produce indexes.
	background := func() {
		for ctx.Err() == nil {
			if err := p.MaybePeriodic(); err != nil {
				bedSet.Logger.Error().Err(err).Msg("periodic staging failed")
			}
			if err := indexTick(); err != nil {
				bedSet.Logger.Error().Err(err).Msg("indexing failed")
			}
			if cfg.Once {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(cfg.Poll):
			}
		}
	}
	if *mode == "index" {
		if cfg.Once {
			if err := p.MaybePeriodic(); err != nil {
				return err
			}
			return indexTick()
		}
		background()
		return nil
	}
	// The native runner executes Dispatcher jobs; the background indexer uses the
	// same Pipeline and PVC directories. Indexing is not a second dispatcher plugin.
	go background()
	bedSet.Logger.Info().Msg("starting Retrohunt ingestor and background BigGrep indexer")
	reason := plugin.NewPluginRunner(&dispatcher.IngestPlugin{Pipeline: p}).Run()
	bedSet.Logger.Info().Str("reason", reason).Msg("Azul plugin runner exited")
	stop()
	return nil
}
