// Package conformance drives the emulator with client-go, as the plugin does.
package conformance

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"

	emulator "github.com/compliance-framework/plugin-k8s/emulator"
)

type client struct {
	discovery *discovery.DiscoveryClient
	lists     dynamic.Interface
}

func newClient(e conformance.Endpoint) (*client, error) {
	config := &rest.Config{Host: e.URL, BearerToken: e.Auth.Token, Transport: e.Transport}
	d, err := discovery.NewDiscoveryClientForConfig(config)
	if err != nil {
		return nil, err
	}
	l, err := dynamic.NewForConfig(config)
	return &client{d, l}, err
}

// discover reads one of the lists that say what a cluster has.
func discover[T any, P interface {
	*T
	runtime.Object
}](path string) conformance.Call[*client] {
	return func(ctx context.Context, c *client, in conformance.Input) (conformance.Output, error) {
		out := P(new(T))
		request := c.discovery.RESTClient().Get().AbsPath(path)
		if in.Has("timeout") {
			timeout, err := time.ParseDuration(in.Query("timeout"))
			if err != nil {
				return conformance.Output{}, err
			}
			request = request.Timeout(timeout)
		}
		err := request.Do(ctx).Into(out)
		return conformance.Out(out, ""), err
	}
}

// list reads one page of a type, in the namespace of the call when it has one.
func list(group, resource string) conformance.Call[*client] {
	return func(ctx context.Context, c *client, in conformance.Input) (conformance.Output, error) {
		of := c.lists.Resource(schema.GroupVersionResource{Group: group, Version: "v1", Resource: resource})
		out, err := of.Namespace(in.Path("namespace")).List(ctx, metav1.ListOptions{
			LabelSelector: in.Query("labelSelector"), FieldSelector: in.Query("fieldSelector"),
			Limit: int64(in.Int("limit")), Continue: in.Query("continue"),
		})
		if err != nil {
			return conformance.Output{}, err
		}
		for _, item := range out.Items { // the items of the server have neither, and client-go puts them in
			unstructured.RemoveNestedField(item.Object, "kind")
			unstructured.RemoveNestedField(item.Object, "apiVersion")
		}
		return conformance.Out(out.UnstructuredContent(), out.GetContinue()), nil
	}
}

var bindings = map[string]conformance.Call[*client]{
	"getCoreAPIVersions":                    discover[metav1.APIVersions]("/api"),
	"getAPIVersions":                        discover[metav1.APIGroupList]("/apis"),
	"getCoreV1APIResources":                 discover[metav1.APIResourceList]("/api/v1"),
	"getAppsV1APIResources":                 discover[metav1.APIResourceList]("/apis/apps/v1"),
	"listCoreV1Node":                        list("", "nodes"),
	"listCoreV1Namespace":                   list("", "namespaces"),
	"listCoreV1PodForAllNamespaces":         list("", "pods"),
	"listCoreV1NamespacedPod":               list("", "pods"),
	"listCoreV1ServiceForAllNamespaces":     list("", "services"),
	"listCoreV1NamespacedService":           list("", "services"),
	"listAppsV1DeploymentForAllNamespaces":  list("apps", "deployments"),
	"listAppsV1NamespacedDeployment":        list("apps", "deployments"),
	"listAppsV1StatefulSetForAllNamespaces": list("apps", "statefulsets"),
	"listAppsV1NamespacedStatefulSet":       list("apps", "statefulsets"),
	"listAppsV1DaemonSetForAllNamespaces":   list("apps", "daemonsets"),
	"listAppsV1NamespacedDaemonSet":         list("apps", "daemonsets"),
}

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite[*client]{Contract: emulator.Contract, Register: emulator.Register, NewClient: newClient, Bindings: bindings})
}
