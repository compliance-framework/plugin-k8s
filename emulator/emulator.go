// Package emulator is the emulator of the vendor's API for plugin-k8s. The plugin's tests import it, and
// cmd/ is its main package.
package emulator

import (
	"embed"

	"github.com/compliance-framework/ccf-plugin-harness/kit"

	"github.com/compliance-framework/plugin-k8s/emulator/handlers"
)

// Contract has the contract files.
//
//go:embed scope.json spec.lock harness.yaml spec scenarios
var Contract embed.FS

// Register adds the handlers to an emulator.
func Register(s *kit.Server) { handlers.Register(s) }
