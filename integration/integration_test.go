// Package integration runs the plugin against the emulator in emulator/, with the harness's proxy between them. Each test
// also fails when a request or an answer breaks the specification of Kubernetes, or when a request goes to another address.
package integration

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"

	emulator "github.com/compliance-framework/plugin-k8s/emulator"
	"github.com/compliance-framework/plugin-k8s/integration/plugintest"
)

var program string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "plugin")
		if err == nil {
			defer func() { _ = os.RemoveAll(dir) }()
			program, err = plugintest.Build(dir) // before Trap, which would keep go from downloading modules
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		kittest.Trap()
		return m.Run()
	}())
}

func start(t *testing.T, scenario string) *kittest.Env {
	t.Helper()
	return kittest.Start(t, emulator.Contract, emulator.Register, kittest.Scenario(scenario))
}

// run has the plugin read a cluster with a token. more are settings beside the cluster and the resources.
func run(t *testing.T, env *kittest.Env, more map[string]string) plugintest.Result {
	t.Helper()
	config := map[string]string{
		"clusters":       plugintest.Clusters(plugintest.Token("example", env.URL, env.Creds.Token)),
		"resources":      plugintest.Everything,
		"main_resources": `["deployments"]`,
	}
	maps.Copy(config, more)
	return plugintest.Run(t, program, config)
}

// names gives the resources of a type in the input of a policy, as NAMESPACE/NAME.
func names(t *testing.T, input map[string]any, plural string) []string {
	t.Helper()
	if input == nil {
		t.Fatal("the plugin sent nothing")
	}
	items, _ := input["context"].(map[string]any)["resources"].(map[string]any)[plural].([]any)
	var out []string
	for _, item := range items {
		metadata := item.(map[string]any)["metadata"].(map[string]any)
		name := fmt.Sprint(metadata["name"])
		if namespace, ok := metadata["namespace"].(string); ok {
			name = namespace + "/" + name
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// The policies get every object of every type, also when there are more than a client gets with the usual limit.
func TestEverythingIsCollected(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"baseline", "many"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			env := start(t, scenario)
			got := run(t, env, map[string]string{"main_resources": `["nodes"]`})
			if got.Err != nil {
				t.Fatal(got.Err)
			}
			input := got.Of("example", "node-a")
			for _, resource := range []string{"node", "namespace", "pod", "service", "deployment", "statefulset", "daemonset"} {
				want := slices.Sorted(maps.Keys(env.State()[resource]))
				if have := names(t, input, resource+"s"); !slices.Equal(have, want) {
					t.Errorf("the policies got %d of %d %ss: %v", len(have), len(want), resource, have)
				}
			}
		})
	}
}

func TestNamespaces(t *testing.T) {
	t.Parallel()
	billing := []string{"billing/ledger-1", "billing/ledger-2"}
	for name, more := range map[string]map[string]string{
		"included": {"namespace_include": `["billing"]`},
		"excluded": {"namespace_exclude": `["shop"]`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := run(t, start(t, "baseline"), more)
			if got.Err != nil {
				t.Fatal(got.Err)
			}
			if pods := names(t, got.Of("example", "ledger"), "pods"); !slices.Equal(pods, billing) || len(got.Inputs) != 1 {
				t.Errorf("the policies got the pods %v and %d deployments, want %v and 1", pods, len(got.Inputs), billing)
			}
		})
	}
}

// Nothing is sent for a cluster that could not be read, and the run ends with an error that names it.
func TestAClusterThatCannotBeRead(t *testing.T) {
	t.Parallel()
	for scenario, more := range map[string]map[string]string{
		"nodes-refused":     nil,
		"pods-refused":      nil,
		"group-unavailable": nil,
		"namespace-refused": {"namespace_include": `["shop", "billing"]`},
		"token-revoked":     nil,
		"server-error":      nil,
	} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			got := run(t, start(t, scenario), more)
			if got.Err == nil || !strings.Contains(got.Err.Error(), `"example"`) || len(got.Evidence) != 0 {
				t.Errorf("the plugin ended with %v and %d pieces of evidence, want an error that names the cluster, and none", got.Err, len(got.Evidence))
			}
		})
	}
}

// The other clusters are evaluated all the same. Their policies see that one is missing, and the run ends with an error.
func TestOneOfTwoClustersCannotBeRead(t *testing.T) {
	t.Parallel()
	good, bad := start(t, "baseline"), start(t, "pods-refused")
	got := run(t, good, map[string]string{"clusters": plugintest.Clusters(
		plugintest.Token("good", good.URL, good.Creds.Token), plugintest.Token("bad", bad.URL, bad.Creds.Token))})
	if got.Err == nil || !strings.Contains(got.Err.Error(), `"bad"`) || strings.Contains(got.Err.Error(), `"good"`) {
		t.Errorf("the plugin ended with %v, want an error that names the cluster bad alone", got.Err)
	}
	if got.Of("bad", "web") != nil {
		t.Error("evidence was sent for the cluster that could not be read")
	}
	input := got.Of("good", "web")
	if input == nil {
		t.Fatal("nothing was sent for the cluster that could be read")
	}
	clusters := input["fleet"].(map[string]any)["clusters"].(map[string]any)
	missing, there := clusters["bad"].(map[string]any)
	if resources, has := missing["resources"]; !there || !has || resources != nil {
		t.Errorf("the policies got %v for the cluster that could not be read, want resources that are null", clusters["bad"])
	}
	if clusters["good"].(map[string]any)["resources"] == nil {
		t.Error("the policies did not get the resources of the cluster that could be read")
	}
}

// secure puts a server with a certificate before an emulator, and returns its address and its authority. client-go sends no
// token of a kubeconfig without TLS.
func secure(t *testing.T, env *kittest.Env) (address, authority string) {
	t.Helper()
	to, err := url.Parse(env.URL)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(to))
	t.Cleanup(server.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	return server.URL, base64.StdEncoding.EncodeToString(ca)
}

func TestAServerWithItsOwnAuthority(t *testing.T) {
	t.Parallel()
	env := start(t, "baseline")
	address, authority := secure(t, env)
	file := filepath.Join(t.TempDir(), "config")
	config := fmt.Sprintf(`{"apiVersion": "v1", "kind": "Config", "current-context": "none",
		"contexts": [{"name": "emulator", "context": {"cluster": "c", "user": "u"}}],
		"clusters": [{"name": "c", "cluster": {"server": %q, "certificate-authority-data": %q}}],
		"users": [{"name": "u", "user": {"token": %q}}]}`, address, authority, env.Creds.Token)
	if err := os.WriteFile(file, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	withToken := plugintest.Token("example", address, env.Creds.Token)
	withToken["certificate_authority_data"] = authority
	for name, cluster := range map[string]map[string]string{
		"token":      withToken,
		"kubeconfig": {"name": "example", "provider": "kubeconfig", "kubeconfig": file, "context": "emulator"},
	} {
		t.Run(name, func(t *testing.T) {
			got := run(t, env, map[string]string{"clusters": plugintest.Clusters(cluster)})
			if got.Err != nil || got.Of("example", "web") == nil {
				t.Errorf("the plugin ended with %v and %d pieces of evidence", got.Err, len(got.Evidence))
			}
		})
	}
	got := run(t, env, map[string]string{"clusters": plugintest.Clusters(plugintest.Token("example", address, env.Creds.Token))})
	if got.Err == nil || !strings.Contains(got.Err.Error(), "certificate") {
		t.Errorf("without the authority the plugin ended with %v, want an error about the certificate", got.Err)
	}
}

// The token is nowhere in what leaves the plugin, whether the cluster takes it or not.
func TestTheTokenStaysInside(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"baseline", "token-revoked", "pods-refused"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			env := start(t, scenario)
			got := run(t, env, nil)
			if !strings.Contains(got.Output, "Kubernetes Plugin configured") {
				t.Fatal("the log of the plugin was not kept, so nothing can be said about it")
			}
			if strings.Contains(got.Output+fmt.Sprint(got.Err), env.Creds.Token) {
				t.Error("the token is in the log, in the evidence or in the error")
			}
		})
	}
}

// Two runs write to the same evidence streams.
func TestTheEvidenceKeepsItsIds(t *testing.T) {
	t.Parallel()
	env := start(t, "baseline")
	first, second := run(t, env, nil), run(t, env, nil)
	if len(first.Evidence) == 0 || !slices.Equal(first.Evidence, second.Evidence) {
		t.Errorf("the ids of the evidence are %v, and then %v", first.Evidence, second.Evidence)
	}
}
