package dispatcher

import (
	"context"
	"testing"

	"github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/events"
	"github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/plugin"
	"github.com/AustralianCyberSecurityCentre/azul-plugin-retroindexer/internal/indexing"
)

func TestExecuteRejectsMissingSourceAndDisabledContent(t *testing.T) {
	cases := []struct {
		name   string
		source string
		enable bool
		want   error
	}{
		{"missing source", "", true, plugin.ErrorInput},
		{"disabled content", "testing", false, plugin.ErrorException},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := events.BinaryEvent{}
			event.Source.Name = tc.source
			job, err := plugin.NewJob(nil, &event, events.PluginEntity{})
			if err != nil {
				t.Fatal(err)
			}
			defer job.Close()
			p := IngestPlugin{Pipeline: &indexing.Pipeline{
				Config: indexing.Config{StreamLabels: map[string]bool{"content": tc.enable}},
			}}
			got := p.Execute(context.Background(), &job, nil)
			if got == nil || got.GetInnerError() != tc.want {
				t.Fatalf("expected plugin error %v, got %v", tc.want, got)
			}
		})
	}
}
