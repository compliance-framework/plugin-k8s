// Package handlers answers as the API server of a small cluster.
package handlers

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// kind is a type of resource that the emulator has.
type kind struct {
	resource string // its name in harness.yaml
	name     string // of its type
	version  string // the group and the version that its lists name
	all, one string // the operations that list it in the whole cluster, and in one namespace
}

func (k kind) namespaced() bool { return k.one != "" }

var kinds = []kind{
	{"namespace", "Namespace", "v1", "listCoreV1Namespace", ""},
	{"node", "Node", "v1", "listCoreV1Node", ""},
	{"pod", "Pod", "v1", "listCoreV1PodForAllNamespaces", "listCoreV1NamespacedPod"},
	{"service", "Service", "v1", "listCoreV1ServiceForAllNamespaces", "listCoreV1NamespacedService"},
	{"daemonset", "DaemonSet", "apps/v1", "listAppsV1DaemonSetForAllNamespaces", "listAppsV1NamespacedDaemonSet"},
	{"deployment", "Deployment", "apps/v1", "listAppsV1DeploymentForAllNamespaces", "listAppsV1NamespacedDeployment"},
	{"statefulset", "StatefulSet", "apps/v1", "listAppsV1StatefulSetForAllNamespaces", "listAppsV1NamespacedStatefulSet"},
}

// Register adds every handler.
func Register(s *kit.Server) {
	s.Handle("getCoreAPIVersions", func(r *kit.Request) (*kit.Response, error) {
		versions, ok := r.Store.Get("versions", "APIVersions")
		if !ok {
			return nil, kit.NotFound()
		}
		return kit.JSON(http.StatusOK, versions), nil
	})
	s.Handle("getAPIVersions", func(r *kit.Request) (*kit.Response, error) {
		return kit.JSON(http.StatusOK, kit.Object{"kind": "APIGroupList", "apiVersion": "v1", "groups": r.Store.List("group", "")}), nil
	})
	s.Handle("getCoreV1APIResources", types("core_type", "v1"))
	s.Handle("getAppsV1APIResources", types("apps_type", "apps/v1"))
	for _, k := range kinds {
		s.Handle(k.all, list(k))
		if k.namespaced() {
			s.Handle(k.one, list(k))
		}
	}
}

// types lists the types of a group.
func types(resource, version string) kit.Handler {
	return func(r *kit.Request) (*kit.Response, error) {
		body := kit.Object{"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": version, "resources": r.Store.List(resource, "")}
		return kit.JSON(http.StatusOK, body), nil
	}
}

// list answers with the objects of a type, by namespace and name. The items have no kind and no apiVersion, as those of the
// real server. A namespace that does not exist has an empty list, and is no error. A call that wants to watch gets the list too.
func list(k kind) kit.Handler {
	return func(r *kit.Request) (*kit.Response, error) {
		keep, err := selected(r)
		if err != nil {
			return nil, err
		}
		objects, err := stored(r, k)
		if err != nil {
			return nil, err
		}
		objects = slices.DeleteFunc(objects, func(o kit.Object) bool { return !keep(o) })

		metadata := kit.Object{"resourceVersion": "1000"}
		if limit := r.Query.Get("limit"); limit != "" && limit != "0" { // without it the server sends the whole list
			page, err := kit.Cut(r, objects)
			if err != nil {
				return nil, err
			}
			objects = page.Items
			if page.Next != "" {
				metadata["continue"] = page.Next
			}
		}
		items := make([]kit.Object, 0, len(objects))
		for _, o := range objects {
			items = append(items, r.Store.Public(k.resource, o))
		}
		return kit.JSON(http.StatusOK, kit.Object{"kind": k.name + "List", "apiVersion": k.version, "metadata": metadata, "items": items}), nil
	}
}

// stored gives the objects of a type in the cluster or in the namespace that the call names.
func stored(r *kit.Request, k kind) ([]kit.Object, error) {
	namespaces := []string{""}
	if k.namespaced() {
		if one := r.Path["namespace"]; one != "" {
			namespaces[0] = one
		} else {
			namespaces = nil
			for _, n := range r.Store.List("namespace", "") {
				namespaces = append(namespaces, fmt.Sprint(n["name"]))
			}
			slices.Sort(namespaces)
		}
	}
	var out []kit.Object
	for _, namespace := range namespaces {
		objects := []kit.Object{}
		if namespace == "" || exists(r, namespace) {
			objects = r.Store.List(k.resource, namespace)
		}
		slices.SortFunc(objects, func(a, b kit.Object) int { return cmp.Compare(text(a, "name"), text(b, "name")) })
		for _, o := range objects {
			if name := text(o, "name"); text(o, "metadata", "name") != name || text(o, "metadata", "namespace") != namespace {
				return nil, fmt.Errorf("the scenario has the %s %q in the namespace %q with other names in its metadata", k.resource, name, namespace)
			}
		}
		out = append(out, objects...)
	}
	return out, nil
}

func exists(r *kit.Request, namespace string) bool {
	_, ok := r.Store.Get("namespace", namespace)
	return ok
}

// selected tells which objects the selectors of a call let through. It knows = and != for labels, and for fields the name and
// the namespace. Any other selector is refused, so that no test takes a wrong list for a right one.
func selected(r *kit.Request) (func(kit.Object) bool, error) {
	type term struct {
		path  []string
		value string
		not   bool
	}
	if r.Query.Get("shardSelector") != "" {
		return nil, kit.Status(http.StatusBadRequest, "this emulator does not know shardSelector")
	}
	var terms []term
	for _, selector := range []string{"labelSelector", "fieldSelector"} {
		if r.Query.Get(selector) == "" {
			continue
		}
		for part := range strings.SplitSeq(r.Query.Get(selector), ",") {
			name, value, ok := strings.Cut(part, "=")
			name, not := strings.CutSuffix(name, "!")
			value = strings.TrimPrefix(value, "=")
			path := []string{"metadata", "labels", name}
			if selector == "fieldSelector" {
				path = strings.Split(name, ".")
				ok = ok && (name == "metadata.name" || name == "metadata.namespace")
			}
			if !ok || strings.ContainsAny(part, " ()") {
				return nil, kit.Status(http.StatusBadRequest, "this emulator does not know the "+selector+" "+part)
			}
			terms = append(terms, term{path, value, not})
		}
	}
	return func(o kit.Object) bool {
		for _, t := range terms {
			if (text(o, t.path...) == t.value) == t.not {
				return false
			}
		}
		return true
	}, nil
}

// text gives a field of an object, or nothing when it is not there.
func text(o kit.Object, path ...string) string {
	for _, name := range path[:len(path)-1] {
		o, _ = o[name].(kit.Object)
	}
	value, _ := o[path[len(path)-1]].(string)
	return value
}
