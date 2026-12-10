package authz

import (
	"reflect"
	"testing"
)

var config = Config{UserPrefix: "oidc:", GroupPrefix: "oidc:", Cluster: "prod"}

func request(verb, namespace, resource, subresource string) ReviewSpec {
	group := ""
	if resource == "deployments" {
		group = "apps"
	}
	if resource == "rolebindings" || resource == "clusterroles" {
		group = "rbac.authorization.k8s.io"
	}
	return ReviewSpec{
		User:   "oidc:alice",
		Groups: []string{"oidc:k8s_ro", "system:authenticated"},
		ResourceAttributes: &ResourceAttributes{
			Verb: verb, Namespace: namespace, Group: group, Resource: resource, Subresource: subresource,
		},
	}
}

func TestTranslateRelations(t *testing.T) {
	tests := []struct {
		name     string
		spec     ReviewSpec
		relation string
		object   string
	}{
		{"read in a namespace", request("list", "cvat", "pods", ""), CanRead, "resource:cvat/core/pods"},
		{"read across namespaces", request("list", "", "pods", ""), CanRead, "resource:_cluster/core/pods"},
		{"logs are read", request("get", "cvat", "pods", "log"), CanRead, "resource:cvat/core/pods"},
		{"secrets", request("get", "cvat", "secrets", ""), CanReadSecrets, "resource:cvat/core/secrets"},
		{"write", request("patch", "cvat", "deployments", ""), CanWrite, "resource:cvat/apps/deployments"},
		{"scale is a write", request("update", "cvat", "deployments", "scale"), CanWrite, "resource:cvat/apps/deployments"},
		{"exec", request("create", "cvat", "pods", "exec"), CanExec, "resource:cvat/core/pods"},
		{"port-forward", request("create", "cvat", "pods", "portforward"), CanExec, "resource:cvat/core/pods"},
		{"service proxy", request("get", "cvat", "services", "proxy"), CanExec, "resource:cvat/core/services"},
		{"service account token", request("create", "cvat", "serviceaccounts", "token"), CanAdmin, "resource:cvat/core/serviceaccounts"},
		{"rbac write", request("create", "cvat", "rolebindings", ""), CanAdmin, "resource:cvat/rbac.authorization.k8s.io/rolebindings"},
		{"rbac bind", request("bind", "cvat", "clusterroles", ""), CanAdmin, "resource:cvat/rbac.authorization.k8s.io/clusterroles"},
		{"rbac read", request("list", "cvat", "rolebindings", ""), CanRead, "resource:cvat/rbac.authorization.k8s.io/rolebindings"},
		{"cluster-wide write", request("delete", "", "nodes", ""), CanAdmin, "resource:_cluster/core/nodes"},
		{"kubelet proxy", request("get", "", "nodes", "proxy"), CanAdmin, "resource:_cluster/core/nodes"},
		{"one namespace", request("get", "cvat", "namespaces", ""), CanRead, "namespace:cvat"},
		{"namespace list", request("list", "", "namespaces", ""), CanRead, "resource:_cluster/core/namespaces"},
		{"namespace delete", request("delete", "cvat", "namespaces", ""), CanAdmin, "object:_cluster/core/namespaces/cvat"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.spec.ResourceAttributes.Resource == "namespaces" {
				tt.spec.ResourceAttributes.Name = tt.spec.ResourceAttributes.Namespace
			}
			plan, skipped := config.Translate(tt.spec)
			check := plan.Check
			if skipped != "" {
				t.Fatalf("skipped: %s", skipped)
			}
			if check.Relation != tt.relation || check.Object != tt.object {
				t.Fatalf("got %s %s, want %s %s", check.Relation, check.Object, tt.relation, tt.object)
			}
		})
	}
}

func TestTranslateContextualTuples(t *testing.T) {
	spec := request("get", "cvat", "pods", "")
	spec.Groups = []string{"oidc:authentik Admins", "oidc:k8s_ro", "system:authenticated", "oidc:bad#group"}

	plan, _ := config.Translate(spec)
	check := plan.Check

	want := []Tuple{
		{"namespace:cvat", "namespace", "resource:cvat/core/pods"},
		{"cluster:prod", "cluster", "namespace:cvat"},
		{"user:alice", "member", "group:authentik_Admins"},
		{"user:alice", "member", "group:k8s_ro"},
		{"user:alice", "member", "group:system/authenticated"},
	}
	if check.User != "user:alice" || !reflect.DeepEqual(check.Contextual, want) {
		t.Fatalf("got %+v", check)
	}

	// v1beta1 : champ group.
	spec = request("list", "", "pods", "")
	spec.Groups, spec.GroupV1beta1 = nil, []string{"oidc:k8s_ro"}
	plan, _ = config.Translate(spec)
	check = plan.Check
	if len(check.Contextual) != 2 || check.Contextual[1].Object != "group:k8s_ro" {
		t.Fatalf("cluster check: %+v", check.Contextual)
	}
}

func TestTranslateSkips(t *testing.T) {
	tests := map[string]ReviewSpec{
		"service account": {User: "system:serviceaccount:cvat:default", ResourceAttributes: &ResourceAttributes{Verb: "get", Resource: "pods"}},
		"node":            {User: "system:node:n1", ResourceAttributes: &ResourceAttributes{Verb: "get", Resource: "pods"}},
		"non-resource":    {User: "oidc:alice", NonResourceAttributes: &NonResourceAttributes{Path: "/metrics", Verb: "get"}},
		"impersonate":     {User: "oidc:alice", ResourceAttributes: &ResourceAttributes{Verb: "impersonate", Resource: "users"}},
		"invalid user":    {User: "oidc:a b", ResourceAttributes: &ResourceAttributes{Verb: "get", Resource: "pods"}},
	}
	for name, spec := range tests {
		t.Run(name, func(t *testing.T) {
			if _, skipped := config.Translate(spec); skipped == "" {
				t.Fatal("expected no opinion")
			}
		})
	}
}

func TestTranslateNamedObject(t *testing.T) {
	spec := request("get", "cvat", "secrets", "")
	spec.ResourceAttributes.Name = "db-readonly"
	plan, _ := config.Translate(spec)
	want := []Tuple{
		{"resource:cvat/core/secrets", "resource", "object:cvat/core/secrets/db-readonly"},
		{"namespace:cvat", "namespace", "resource:cvat/core/secrets"},
		{"cluster:prod", "cluster", "namespace:cvat"},
		{"user:alice", "member", "group:k8s_ro"},
		{"user:alice", "member", "group:system/authenticated"},
	}
	if plan.Check.Object != "object:cvat/core/secrets/db-readonly" || !reflect.DeepEqual(plan.Check.Contextual, want) {
		t.Fatalf("got %+v", plan.Check)
	}

	// Un nom qui n'est pas un identifiant OpenFGA : vérifié sur le type.
	spec.ResourceAttributes.Name = "system:node"
	plan, _ = config.Translate(spec)
	if plan.Check.Object != "resource:cvat/core/secrets" {
		t.Fatalf("got %s", plan.Check.Object)
	}
}

func TestTranslateSelectors(t *testing.T) {
	spec := request("list", "", "pods", "")
	spec.ResourceAttributes.LabelSelector = &LabelSelectorAttributes{Requirements: []LabelSelectorRequirement{
		{Key: "team", Operator: "In", Values: []string{"billing"}},
		{Key: "tier", Operator: "In", Values: []string{"web", "api"}},
		{Key: "env", Operator: "NotIn", Values: []string{"prod"}},
		{Key: "bad key", Operator: "In", Values: []string{"x"}},
	}}
	plan, _ := config.Translate(spec)
	var got [][]string
	for _, alt := range plan.Selectors {
		var objects []string
		for _, c := range alt {
			objects = append(objects, c.Object)
		}
		got = append(got, objects)
	}
	want := [][]string{{"object_selector:team=billing"}, {"object_selector:tier=web", "object_selector:tier=api"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}

	// Ni sur un get, ni sur les Secrets (can_read_secrets).
	spec.ResourceAttributes.Verb = "get"
	if plan, _ := config.Translate(spec); plan.Selectors != nil {
		t.Fatal("selectors on get")
	}
	spec.ResourceAttributes.Verb, spec.ResourceAttributes.Resource = "list", "secrets"
	if plan, _ := config.Translate(spec); plan.Selectors != nil {
		t.Fatal("selectors on secrets")
	}
}
