package fga

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/authz"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/inventory"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/k8s"
	"github.com/GeindreauQ/openfga-k8s-authz/model"
)

func TestDefaultModelParses(t *testing.T) {
	if _, err := ParseModel(model.Default); err != nil {
		t.Fatal(err)
	}
}

// Fait tourner le modèle sur un vrai OpenFGA :
//
//	docker run --rm -p 8080:8080 openfga/openfga run
//	OPENFGA_TEST_URL=http://localhost:8080 go test ./internal/fga
func TestModelOnOpenFGA(t *testing.T) {
	url := os.Getenv("OPENFGA_TEST_URL")
	if url == "" {
		t.Skip("OPENFGA_TEST_URL not set")
	}
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	opts := Options{APIURL: url, StoreName: fmt.Sprintf("test-%d", time.Now().UnixNano()), Model: model.Default}
	fga, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := fga.Ensure(ctx, opts, log); err != nil {
		t.Fatal(err)
	}
	// Une seconde fois : le store est retrouvé, le modèle n'est pas réécrit.
	again, _ := New(opts)
	if err := again.Ensure(ctx, opts, log); err != nil || again.StoreID() != fga.StoreID() {
		t.Fatalf("store not found again: %v", err)
	}

	expired := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	until := func(t string) *openfga.RelationshipCondition {
		return &openfga.RelationshipCondition{Name: "not_expired", Context: &map[string]any{"expires_at": t}}
	}
	_, err = fga.sdk.Write(ctx).Body(client.ClientWriteRequest{Writes: []client.ClientTupleKey{
		{User: "group:k8s_ro#member", Relation: "viewer", Object: "cluster:prod"},
		{User: "user:bob", Relation: "editor", Object: "project:cvat"},
		{User: "group:ops#member", Relation: "admin", Object: "namespace:oncall"},
		// Labels de namespaces (écrits par le réconciliateur).
		{User: "group:data#member", Relation: "editor", Object: "namespace_selector:env=dev"},
		// Par type de ressource et par objet.
		{User: "user:dan", Relation: "editor", Object: "resource:cvat/apps/deployments"},
		{User: "user:dan", Relation: "viewer", Object: "object:cvat/core/secrets/db-readonly"},
		{User: "user:erin", Relation: "viewer", Object: "resource:_cluster/core/nodes"},
		// Lister par label, partout.
		{User: "user:fay", Relation: "viewer", Object: "object_selector:team=billing"},
		// Accès temporaires.
		{User: "user:gus", Relation: "editor", Object: "namespace:oncall", Condition: until(later)},
		{User: "user:hal", Relation: "editor", Object: "namespace:oncall", Condition: until(expired)},
	}}).Execute()
	if err != nil {
		t.Fatal(err)
	}

	// Ce qu'écrit le réconciliateur pour ces namespaces.
	reconciler := &inventory.Reconciler{
		Source: fakeSource{
			{Name: "cvat", Labels: map[string]string{inventory.DefaultProjectLabel: "cvat", "env": "dev"}},
			{Name: "oncall"},
			{Name: "lab", Labels: map[string]string{"env": "dev", "kubernetes.io/metadata.name": "lab"}},
		},
		Store: fga, Cluster: "prod", ProjectLabel: inventory.DefaultProjectLabel,
		Log: log,
	}
	if err := reconciler.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}

	config := authz.Config{UserPrefix: "oidc:", GroupPrefix: "oidc:", Cluster: "prod"}
	type req struct {
		groups                                []string
		verb, namespace, group, resource, sub string
		name                                  string
		selector                              map[string][]string
	}
	ask := func(user string, r req) bool {
		t.Helper()
		attrs := &authz.ResourceAttributes{Verb: r.verb, Namespace: r.namespace, Group: r.group,
			Resource: r.resource, Subresource: r.sub, Name: r.name}
		if r.group == "" && r.resource == "rolebindings" {
			attrs.Group = "rbac.authorization.k8s.io"
		}
		if r.selector != nil {
			attrs.LabelSelector = &authz.LabelSelectorAttributes{}
			for k, v := range r.selector {
				attrs.LabelSelector.Requirements = append(attrs.LabelSelector.Requirements,
					authz.LabelSelectorRequirement{Key: k, Operator: "In", Values: v})
			}
		}
		plan, skipped := config.Translate(authz.ReviewSpec{User: "oidc:" + user, Groups: r.groups, ResourceAttributes: attrs})
		if skipped != "" {
			t.Fatalf("skipped: %s", skipped)
		}
		allowed, _, err := plan.Evaluate(ctx, fga)
		if err != nil {
			t.Fatal(err)
		}
		return allowed
	}
	ro, ops, data := []string{"oidc:k8s_ro"}, []string{"oidc:ops"}, []string{"oidc:data"}
	billing := map[string][]string{"team": {"billing"}}

	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"cluster viewer reads every namespace", ask("alice", req{groups: ro, verb: "list", namespace: "cvat", resource: "pods"}), true},
		{"cluster viewer reads across namespaces", ask("alice", req{groups: ro, verb: "list", resource: "pods"}), true},
		{"cluster viewer reads a named pod", ask("alice", req{groups: ro, verb: "get", namespace: "cvat", resource: "pods", name: "web-0"}), true},
		{"cluster viewer cannot read secrets", ask("alice", req{groups: ro, verb: "get", namespace: "cvat", resource: "secrets"}), false},
		{"cluster viewer cannot write", ask("alice", req{groups: ro, verb: "delete", namespace: "cvat", resource: "pods", name: "web-0"}), false},
		{"without the group, nothing", ask("alice", req{verb: "list", namespace: "cvat", resource: "pods"}), false},

		{"project label: editor execs", ask("bob", req{verb: "create", namespace: "cvat", resource: "pods", sub: "exec", name: "web-0"}), true},
		{"project label: editor reads secrets", ask("bob", req{verb: "get", namespace: "cvat", resource: "secrets"}), true},
		{"project label: editor is not admin", ask("bob", req{verb: "create", namespace: "cvat", resource: "rolebindings"}), false},
		{"project label: stays in its project", ask("bob", req{verb: "get", namespace: "oncall", resource: "pods"}), false},

		{"namespace admin by group", ask("carol", req{groups: ops, verb: "create", namespace: "oncall", resource: "rolebindings"}), true},
		{"namespace admin is not cluster admin", ask("carol", req{groups: ops, verb: "delete", resource: "nodes", name: "n1"}), false},

		{"namespace label: env=dev namespaces", ask("ivy", req{groups: data, verb: "patch", namespace: "lab", group: "apps", resource: "deployments"}), true},
		{"namespace label: also cvat (env=dev)", ask("ivy", req{groups: data, verb: "get", namespace: "cvat", resource: "secrets"}), true},
		{"namespace label: not oncall", ask("ivy", req{groups: data, verb: "get", namespace: "oncall", resource: "pods"}), false},

		{"resource type: deployments", ask("dan", req{verb: "patch", namespace: "cvat", group: "apps", resource: "deployments", name: "web"}), true},
		{"resource type: scale", ask("dan", req{verb: "update", namespace: "cvat", group: "apps", resource: "deployments", sub: "scale", name: "web"}), true},
		{"resource type: not pods", ask("dan", req{verb: "get", namespace: "cvat", resource: "pods"}), false},
		{"resource type: not in another namespace", ask("dan", req{verb: "get", namespace: "oncall", group: "apps", resource: "deployments"}), false},
		{"named object: that secret", ask("dan", req{verb: "get", namespace: "cvat", resource: "secrets", name: "db-readonly"}), true},
		{"named object: not another secret", ask("dan", req{verb: "get", namespace: "cvat", resource: "secrets", name: "db-admin"}), false},
		{"named object: not the list", ask("dan", req{verb: "list", namespace: "cvat", resource: "secrets"}), false},
		{"cluster viewer cannot read that secret", ask("alice", req{groups: ro, verb: "get", namespace: "cvat", resource: "secrets", name: "db-readonly"}), false},
		{"cluster viewer reads a named configmap", ask("alice", req{groups: ro, verb: "get", namespace: "cvat", resource: "configmaps", name: "app"}), true},
		{"cluster resource: nodes", ask("erin", req{verb: "list", resource: "nodes"}), true},
		{"cluster resource: one node", ask("erin", req{verb: "get", resource: "nodes", name: "n1"}), true},
		{"cluster resource: not pods", ask("erin", req{verb: "list", resource: "pods"}), false},

		{"label selector: list -l team=billing", ask("fay", req{verb: "list", resource: "pods", selector: billing}), true},
		{"label selector: watch in a namespace", ask("fay", req{verb: "watch", namespace: "cvat", resource: "pods", selector: billing}), true},
		{"label selector: not without it", ask("fay", req{verb: "list", resource: "pods"}), false},
		{"label selector: not another label", ask("fay", req{verb: "list", resource: "pods", selector: map[string][]string{"team": {"ops"}}}), false},
		{"label selector: not a get", ask("fay", req{verb: "get", namespace: "cvat", resource: "pods", name: "x", selector: billing}), false},
		{"label selector: never secrets", ask("fay", req{verb: "list", resource: "secrets", selector: billing}), false},

		{"temporary access: before expiry", ask("gus", req{verb: "delete", namespace: "oncall", resource: "pods", name: "x"}), true},
		{"temporary access: after expiry", ask("hal", req{verb: "delete", namespace: "oncall", resource: "pods", name: "x"}), false},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, c.got, c.want)
		}
	}

	// Le label de projet retiré : bob perd cvat ; oncall ne bouge pas.
	reconciler.Source = fakeSource{{Name: "cvat"}, {Name: "oncall"}, {Name: "lab", Labels: map[string]string{"env": "dev"}}}
	if err := reconciler.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if ask("bob", req{verb: "get", namespace: "cvat", resource: "pods"}) {
		t.Error("project label removed: bob still reads cvat")
	}
	if !ask("carol", req{groups: ops, verb: "get", namespace: "oncall", resource: "pods"}) {
		t.Error("direct grants must survive a sync")
	}

	// Inventaire des identités : accepté par le modèle, et sans effet sur
	// les droits (zed est seen_member de k8s_ro, viewer du cluster).
	observer := inventory.NewObserver(config, fga, log)
	go observer.Run(ctx)
	observer.Observe("oidc:zed", []string{"oidc:k8s_ro", "system:authenticated"})
	accounts := &inventory.ServiceAccounts{Source: saSource{{Namespace: "cvat", Name: "default"}}, Store: fga, Log: log}
	if err := accounts.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := fga.Read(ctx, "user:zed", "seen_member", "group:")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("identity not recorded: %v", got)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if sa, _ := fga.Read(ctx, "", "seen_member", "group:system/serviceaccounts/cvat"); len(sa) != 1 {
		t.Fatalf("service account not recorded: %v", sa)
	}
	if ask("zed", req{verb: "list", namespace: "cvat", resource: "pods"}) {
		t.Error("seen_member must not grant anything")
	}

	// Un groupe natif peut recevoir des droits (tuple contextuel).
	if err := fga.Apply(ctx, []authz.Tuple{{User: "group:system/authenticated#member", Relation: "viewer", Object: "namespace:lab"}}, nil); err != nil {
		t.Fatal(err)
	}
	if !ask("yan", req{groups: []string{"system:authenticated"}, verb: "get", namespace: "lab", resource: "pods"}) {
		t.Error("native group grant not applied")
	}
	if ask("yan", req{verb: "get", namespace: "lab", resource: "pods"}) {
		t.Error("native group grant without the group")
	}
}

type saSource []k8s.Object

func (s saSource) ListServiceAccounts(context.Context) ([]k8s.Object, string, error) {
	return s, "1", nil
}
func (s saSource) WatchServiceAccounts(ctx context.Context, rv string, _ func()) (string, error) {
	<-ctx.Done()
	return rv, nil
}

type fakeSource []k8s.Namespace

func (f fakeSource) ListNamespaces(context.Context) ([]k8s.Namespace, string, error) {
	return f, "1", nil
}

func (f fakeSource) WatchNamespaces(ctx context.Context, rv string, _ func()) (string, error) {
	<-ctx.Done()
	return rv, nil
}

func TestMissing(t *testing.T) {
	m, err := ParseModel(model.Default)
	if err != nil {
		t.Fatal(err)
	}
	if missing := Missing(m.GetTypeDefinitions(), m.GetConditions()); len(missing) != 0 {
		t.Fatalf("bundled model lacks %v", missing)
	}
	// Le modèle v1 (sans resource, object, sélecteurs ni condition).
	v1 := `model
  schema 1.1
type user
type group
  relations
    define member: [user]
type cluster
  relations
    define viewer: [user]
    define can_read: viewer
`
	m, err = ParseModel(v1)
	if err != nil {
		t.Fatal(err)
	}
	if missing := Missing(m.GetTypeDefinitions(), m.GetConditions()); len(missing) < 5 {
		t.Fatalf("got %v", missing)
	}
}
