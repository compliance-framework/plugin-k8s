# Kubernetes API emulator

A small server that answers the calls this plugin makes to a Kubernetes API server, from a made-up cluster. It is meant for
testing the plugin without a cluster or a real token.

It is written with the kit of the CCF plugin harness
([ccf-plugin-harness](https://github.com/compliance-framework/ccf-plugin-harness)), at the version in `go.mod`. It is a Go
module of its own, so the plugin's build and tests do not include it.

## Running and checking it

At the root of the repo:

```shell
make emulator-run          # start it on a port of this machine
make emulator-conformance  # check its answers against the specification of Kubernetes
make integration-test      # run the plugin against it
```

The CI job `ci / emulator` runs all of this. `ci / policies` runs the plugin and this emulator with the scenarios of
[plugin-k8s-opres-policies](https://github.com/compliance-framework/plugin-k8s-opres-policies). To do the same with a checkout
of that repo beside this one:

```shell
go -C emulator tool harness policy test --repo "$PWD/../plugin-k8s-opres-policies" --plugin "$PWD"
```

## What it has

Nodes, namespaces, pods, services, deployments, stateful sets and daemon sets, in the whole cluster and in one namespace, and the
calls with which a client finds out what a cluster has. The specification is the one of Kubernetes v1.38.0, which has one file for
each group of the API: `api`, `core`, `groups` and `apps`.

The plugin can be told to collect any other type too. A test with one needs it here first: the operation in `scope.json` and
`spec/`, a resource in `harness.yaml`, a line in `handlers/`, its type in the baseline, and cases in `conformance/`.

## Layout

| Path | What it is |
|---|---|
| `handlers/` | The code that answers each operation |
| `harness.yaml` | Addresses, the form of errors, the pages, and which objects the emulator stores |
| `scenarios/` | The data and faults that the emulator can start with. The others extend `baseline.yaml` |
| `conformance/` | Checks of the answers, with client-go |
| `scope.json`, `spec/`, `spec.lock` | **Generated, do not edit.** The operations to cover, the part of the specification with its licence, and checksums |
| `../integration/` | Tests that run the built plugin against the emulator |
| `../e2e/` | The plugin's configuration for the harness, and `check.sh collect OUT`, which says whether the plugin reads everything that the emulator has |

## Scenarios

| Scenario | What it plays |
|---|---|
| `baseline` | Four nodes in two zones, and every deployment has a pod in each zone |
| `many` | More of everything, and more pods than the 500 that clients mostly ask for at a time |
| `nodes-refused`, `pods-refused` | The credential may not list the nodes, or the pods |
| `namespace-refused` | It may not list the pods of one namespace |
| `group-unavailable` | The cluster does not say which types the group `apps` has |
| `token-revoked`, `server-error` | The token is refused, or the API server fails |

In a scenario every object has its name twice, as `name` and in `metadata`, and its namespace as `parent` and in `metadata`. The
emulator refuses an object in which they differ.

## Known differences from Kubernetes

- **Discovery.** A current API server gives all groups and types in one answer when a client asks for that form. The
  specification does not have it, so the emulator gives the older form, one call for each group, which client-go takes too.
- **Errors** have no `reason`. Those of `/api` and `/apis` have a form of their own, because the specification has none there.
- **Selectors.** The emulator knows `=` and `!=` for labels, and the name and the namespace for fields. It refuses all others with 400.
- **Watching.** A call with `watch=true` gets the list.
- **Pages** do not expire, and `resourceVersion` changes nothing.
- **EKS.** The plugin's default sign-in asks AWS for the address and the token of a cluster. The harness cannot imitate AWS yet, so
  no test covers `provider: eks`.
