// Package plugintest runs the plugin as the agent does: built, in a process of its own, over gRPC.
package plugintest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
)

// folder is that of this file: go test runs each package in its own.
func folder() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(file)
}

// Build builds the plugin into a folder, and returns the program.
func Build(dir string) (string, error) {
	program := filepath.Join(dir, "plugin")
	cmd := exec.Command("go", "build", "-o", program, ".")
	cmd.Dir = filepath.Join(folder(), "..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("building the plugin: %w\n%s", err, out)
	}
	return program, nil
}

// Everything is the setting resources with all that the emulator has.
const Everything = `["nodes", "namespaces", "pods", "services", "deployments", "statefulsets", "daemonsets"]`

// Token is a cluster that the plugin reaches with an address and a token.
func Token(name, server, token string) map[string]string {
	return map[string]string{"name": name, "provider": "token", "server": server, "token": token}
}

// Clusters is the setting clusters.
func Clusters(clusters ...map[string]string) string {
	out, err := json.Marshal(clusters)
	if err != nil {
		panic(err) // texts always have a JSON form
	}
	return string(out)
}

// Result is what came of one run of the plugin.
type Result struct {
	// Inputs are what the plugin gave the policies, as JSON has it: one for each resource of the main types.
	Inputs []map[string]any
	// Evidence has the UUIDs of the evidence.
	Evidence []string
	// Err is the error that the plugin ended with.
	Err error
	// Output is all that left the plugin: its log, and the evidence as text.
	Output string
}

// Run starts the plugin with a configuration, has it collect once, and stops it. A plugin that does not start or refuses its
// configuration fails the test.
func Run(t testing.TB, program string, config map[string]string) Result {
	t.Helper()
	var log bytes.Buffer
	client := goplugin.NewClient(&goplugin.ClientConfig{
		HandshakeConfig:  runner.HandshakeConfig,
		Plugins:          runner.PluginMap,
		Cmd:              exec.Command(program), // it gets this process's environment, and with it the harness's proxy variables
		AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC},
		Logger:           hclog.NewNullLogger(),
		Stderr:           &log,
	})
	defer client.Kill()
	rpc, err := client.Client()
	if err != nil {
		t.Fatalf("starting the plugin: %v", err)
	}
	raw, err := rpc.Dispense("runner")
	if err != nil {
		t.Fatalf("asking the plugin for its runner: %v", err)
	}
	plugin := raw.(runner.Runner)
	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config}); err != nil {
		t.Fatalf("configuring the plugin: %v", err)
	}

	received := &receiver{}
	_, err = plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{filepath.Join(folder(), "policy")}}, received)
	client.Kill() // the log is complete then
	result := Result{Err: err, Output: log.String()}
	for _, e := range received.evidence {
		result.Output += "\n" + e.String()
		result.Evidence = append(result.Evidence, e.GetUUID())
		if input := e.GetPolicyEvaluation().GetInput(); input != nil {
			var read map[string]any
			if err := json.Unmarshal(input, &read); err != nil {
				t.Fatalf("reading the input of the policies: %v", err)
			}
			result.Inputs = append(result.Inputs, read)
		}
	}
	slices.Sort(result.Evidence)
	return result
}

// receiver takes the evidence in the agent's place.
type receiver struct {
	mu       sync.Mutex
	evidence []*proto.Evidence
}

func (r *receiver) CreateEvidence(_ context.Context, evidence []*proto.Evidence) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evidence = append(r.evidence, evidence...)
	return nil
}

func (r *receiver) UpsertRiskTemplates(context.Context, string, []*proto.RiskTemplate) error {
	return nil
}

func (r *receiver) UpsertSubjectTemplates(context.Context, []*proto.SubjectTemplate) error {
	return nil
}

// Of gives the input for a resource, or nil when the plugin sent none.
func (r Result) Of(cluster, name string) map[string]any {
	for _, input := range r.Inputs {
		if subject := input["subject"].(map[string]any); subject["cluster_name"] == cluster && subject["name"] == name {
			return input
		}
	}
	return nil
}
