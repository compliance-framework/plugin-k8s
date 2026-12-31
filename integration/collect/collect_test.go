// Package collect has one test, which collects everything once from an emulator that is already running. harness run
// starts it, and says whether the plugin reads all that the emulator's scope has.
package collect

import (
	"os"
	"testing"

	"github.com/compliance-framework/plugin-k8s/integration/plugintest"
)

func TestCollectEverything(t *testing.T) {
	address := os.Getenv("EMU_URL")
	if address == "" {
		t.Skip("EMU_URL is not set: harness run starts this test, see the README")
	}
	program, err := plugintest.Build(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clusters := plugintest.Clusters(plugintest.Token("example", address, os.Getenv("EMU_TOKEN")))
	for name, config := range map[string]map[string]string{
		"the whole cluster": {"clusters": clusters, "resources": plugintest.Everything, "main_resources": `["namespaces"]`},
		"two namespaces":    {"clusters": clusters, "resources": plugintest.Everything, "main_resources": `["services"]`, "namespace_include": `["shop", "billing"]`},
	} {
		t.Run(name, func(t *testing.T) {
			got := plugintest.Run(t, program, config)
			if got.Err != nil {
				t.Fatal(got.Err)
			}
			if len(got.Inputs) == 0 {
				t.Fatal("the plugin sent no evidence")
			}
		})
	}
}
