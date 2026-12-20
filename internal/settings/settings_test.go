package settings

import "testing"

func TestExistingEnvironmentVariablesAndBedrockPrecedence(t *testing.T) {
	t.Setenv("RETROINDEXER_ROOT_PATH", "/legacy")
	t.Setenv("RETROINDEXER_S3_ENDPOINT", "legacy:9000")
	if got := FromEnv(); got.RootPath != "/legacy" || got.S3Endpoint != "legacy:9000" {
		t.Fatalf("legacy environment variables not loaded: root=%q endpoint=%q", got.RootPath, got.S3Endpoint)
	}
	t.Setenv("RETROINDEXER.ROOT_PATH", "/dotted")
	t.Setenv("RETROINDEXER__ROOT_PATH", "/canonical")
	t.Setenv("RETROINDEXER__S3_ENDPOINT", "canonical:9000")
	if got := FromEnv(); got.RootPath != "/canonical" || got.S3Endpoint != "canonical:9000" {
		t.Fatalf("Bedrock settings did not override legacy defaults: root=%q endpoint=%q", got.RootPath, got.S3Endpoint)
	}
}
