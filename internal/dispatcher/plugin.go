package dispatcher

import (
	"context"
	"os"

	"github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/events"
	"github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/plugin"
	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/indexing"
)

// IngestPlugin uses Azul's native Go plugin runner. This retains the normal
// Dispatcher task lifecycle, rather than independently polling events.
type IngestPlugin struct{ Pipeline *indexing.Pipeline }

func (p *IngestPlugin) GetName() string    { return "RetroindexerIngestor" }
func (p *IngestPlugin) GetVersion() string { return "0.3.0" }
func (p *IngestPlugin) GetDescription() string {
	return "Ingest binary content into Retrohunt BigGrep index batches"
}
func (p *IngestPlugin) GetFeatures() []events.PluginEntityFeature {
	return []events.PluginEntityFeature{}
}

// Bedrock subscribes this plugin to sourced/extracted content events; historic
// replay is opt-in through the pipeline configuration.
func (p *IngestPlugin) GetDefaultSettings() *plugin.PluginSettings {
	return plugin.NewDefaultPluginSettings().
		WithFilterAllowEventTypes([]events.BinaryAction{events.ActionSourced, events.ActionExtracted}).
		WithRequireHistoric(p.Pipeline.Config.RequireHistoric).
		WithFilterDataTypes(map[string][]string{"content": {}})
}

// Execute receives a Dispatcher job and stages its content for later indexing.
func (p *IngestPlugin) Execute(ctx context.Context, job *plugin.Job, input *plugin.PluginInputUtils) *plugin.PluginError {
	if ctx.Err() != nil {
		return plugin.NewPluginError(plugin.ErrorTimeout, "Cancelled", ctx.Err().Error())
	}
	src := job.GetSourceEvent()
	if src.Source.Name == "" {
		return plugin.NewPluginError(plugin.ErrorInput, "Missing source", "source event has no source name")
	}
	// This plugin only accepts content jobs; a disabled content label is a configuration error.
	if !p.Pipeline.Config.StreamLabels["content"] {
		return plugin.NewPluginError(plugin.ErrorException, "Content indexing disabled", "the content stream label must be enabled for the ingestor")
	}
	path, pluginErr := job.GetContentPath()
	if pluginErr != nil {
		return pluginErr
	}
	f, err := os.Open(path)
	if err != nil {
		return plugin.NewPluginError(plugin.ErrorException, "Cannot open input", err.Error())
	}
	defer func() {
		if err := f.Close(); err != nil {
			input.Logger.Error().Err(err).Str("path", path).Msg("failed to close content file")
		}
	}()
	// Partition by the format of the bytes being indexed. For example, a content
	// stream identified as executable/windows/pe64 belongs to the Windows partition
	// even if the event-wide file format is unknown. Fall back to the event format
	// when the content stream has no format of its own.
	format := src.Entity.FileFormat
	for _, stream := range src.Entity.Datastreams {
		if stream.Label == events.DataLabelContent && stream.FileFormat != "" {
			format = stream.FileFormat
			break
		}
	}
	added, err := p.Pipeline.AddStream(f, indexing.Metadata{StreamLabel: "content", StreamSource: src.Source.Name, FileFormat: format})
	if err != nil {
		return plugin.NewPluginError(plugin.ErrorException, "Failed to stage index content", err.Error())
	}
	if added {
		input.Logger.Info().Str("source", src.Source.Name).Msg("content staged for BigGrep indexing")
	}
	// The content is already staged. The background loop will retry rotation,
	// so a periodic staging failure should not mark this job as unsuccessful.
	if err := p.Pipeline.MaybePeriodic(); err != nil {
		input.Logger.Warn().Err(err).Msg("periodic index staging failed")
	}
	return nil
}
