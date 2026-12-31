// Command emulator serves the emulator of plugin-k8s.
package main

import (
	"github.com/compliance-framework/ccf-plugin-harness/kit"

	emulator "github.com/compliance-framework/plugin-k8s/emulator"
)

func main() { kit.Main(emulator.Contract, emulator.Register) }
