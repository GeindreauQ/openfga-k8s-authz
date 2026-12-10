package inventory

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/authz"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/k8s"
)

var cfg = authz.Config{UserPrefix: "oidc:", GroupPrefix: "oidc:", Cluster: "c"}

func TestObserverRecordsAndPrunes(t *testing.T) {
	store := &memStore{tuples: map[authz.Tuple]bool{
		{User: "user:alice", Relation: "seen_member", Object: "group:old-team"}: true,
		{User: "user:bob", Relation: "seen_member", Object: "group:old-team"}:   true,
	}}
	o := NewObserver(cfg, store, quiet)
	err := o.record(context.Background(), identity{user: "alice", groups: []string{"oidc:k8s ro", "system:authenticated", "other:x"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[authz.Tuple]bool{
		{User: "auth_way:oidc", Relation: "auth_way", Object: "user:alice"}:                       true,
		{User: "user:alice", Relation: "seen_member", Object: "group:k8s_ro"}:                     true,
		{User: "user:alice", Relation: "seen_member", Object: "group:system/authenticated"}:       true,
		{User: "auth_way:oidc", Relation: "auth_way", Object: "group:k8s_ro"}:                     true,
		{User: "auth_way:kubernetes", Relation: "auth_way", Object: "group:system/authenticated"}: true,
		{User: "user:bob", Relation: "seen_member", Object: "group:old-team"}:                     true, // un autre utilisateur
	}
	if !reflect.DeepEqual(store.tuples, want) {
		t.Fatalf("got %v", store.tuples)
	}
}

func TestObserverSkipsKnownAndForeignUsers(t *testing.T) {
	store := &memStore{tuples: map[authz.Tuple]bool{}}
	o := NewObserver(cfg, store, quiet)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go o.Run(ctx)

	o.Observe("system:serviceaccount:cvat:default", nil) // pas un utilisateur OIDC
	o.Observe("oidc:alice", []string{"oidc:k8s_ro"})
	waitFor(t, func() bool { return len(store.snapshot()) == 3 })
	writes := store.applies()

	o.Observe("oidc:alice", []string{"oidc:k8s_ro"}) // déjà enregistré
	time.Sleep(100 * time.Millisecond)
	if store.applies() != writes {
		t.Fatal("same identity written twice")
	}
	o.Observe("oidc:alice", []string{"oidc:ops"}) // groupes changés
	waitFor(t, func() bool {
		return store.snapshot()[authz.Tuple{User: "user:alice", Relation: "seen_member", Object: "group:ops"}]
	})
	if store.snapshot()[authz.Tuple{User: "user:alice", Relation: "seen_member", Object: "group:k8s_ro"}] {
		t.Fatal("stale membership kept")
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

func TestServiceAccounts(t *testing.T) {
	alice := authz.Tuple{User: "user:alice", Relation: "seen_member", Object: "group:system/authenticated"}
	gone := "user:system/serviceaccount/old/sa"
	store := &memStore{tuples: map[authz.Tuple]bool{
		{User: "auth_way:kubernetes", Relation: "auth_way", Object: gone}:                               true,
		{User: gone, Relation: "seen_member", Object: "group:system/serviceaccounts"}:                   true,
		{User: gone, Relation: "seen_member", Object: "group:system/serviceaccounts/old"}:               true,
		{User: "auth_way:kubernetes", Relation: "auth_way", Object: "group:system/serviceaccounts/old"}: true,
		alice: true,
	}}
	r := &ServiceAccounts{Source: saSource{{Namespace: "cvat", Name: "default"}}, Store: store, Log: quiet}
	if err := r.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	sa := "user:system/serviceaccount/cvat/default"
	want := map[authz.Tuple]bool{
		{User: "auth_way:kubernetes", Relation: "auth_way", Object: sa}:                                  true,
		{User: sa, Relation: "seen_member", Object: "group:system/serviceaccounts"}:                      true,
		{User: sa, Relation: "seen_member", Object: "group:system/serviceaccounts/cvat"}:                 true,
		{User: "auth_way:kubernetes", Relation: "auth_way", Object: "group:system/serviceaccounts"}:      true,
		{User: "auth_way:kubernetes", Relation: "auth_way", Object: "group:system/serviceaccounts/cvat"}: true,
		alice: true, // pas un compte de service : intouché
	}
	if !reflect.DeepEqual(store.tuples, want) {
		t.Fatalf("got %v", store.tuples)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("condition not met")
}
