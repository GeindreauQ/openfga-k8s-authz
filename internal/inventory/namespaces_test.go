package inventory

import (
	"context"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/authz"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/k8s"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestDesired(t *testing.T) {
	r := &Reconciler{Cluster: "c", ProjectLabel: DefaultProjectLabel}
	got := r.Desired([]k8s.Namespace{
		{Name: "app", Labels: map[string]string{
			DefaultProjectLabel:                  "shop",
			"env":                                "dev",
			"kubernetes.io/metadata.name":        "app",
			"pod-security.kubernetes.io/enforce": "baseline",
			"example.com/team":                   "billing",
			"bad":                                "a b",
		}},
		{Name: "bad#name"},
	})
	want := []authz.Tuple{
		{User: "cluster:c", Relation: "cluster", Object: "namespace:app"},
		{User: "namespace_selector:env=dev", Relation: "selector", Object: "namespace:app"},
		{User: "namespace_selector:example.com/team=billing", Relation: "selector", Object: "namespace:app"},
		{User: "project:shop", Relation: "project", Object: "namespace:app"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}

	r.SelectorLabels = []string{"example.com/team"}
	if got := r.Desired([]k8s.Namespace{{Name: "app", Labels: map[string]string{"env": "dev", "example.com/team": "x"}}}); len(got) != 2 {
		t.Fatalf("allow-list: %v", got)
	}
}

// Store en mémoire.
type memStore struct {
	mu     sync.Mutex
	tuples map[authz.Tuple]bool
	writes int
}

func (m *memStore) Read(_ context.Context, user, relation, object string) ([]authz.Tuple, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []authz.Tuple
	for t := range m.tuples {
		if (user == "" || t.User == user) && (relation == "" || t.Relation == relation) &&
			(t.Object == object || strings.HasSuffix(object, ":") && strings.HasPrefix(t.Object, object)) {
			out = append(out, t)
		}
	}
	return out, nil
}

func (m *memStore) snapshot() map[authz.Tuple]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[authz.Tuple]bool, len(m.tuples))
	for t := range m.tuples {
		out[t] = true
	}
	return out
}

func (m *memStore) applies() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.writes
}

func (m *memStore) Apply(_ context.Context, writes, deletes []authz.Tuple) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	for _, t := range writes {
		m.tuples[t] = true
	}
	for _, t := range deletes {
		delete(m.tuples, t)
	}
	return nil
}

type source struct {
	mu     sync.Mutex
	ns     []k8s.Namespace
	events chan struct{}
}

func (s *source) ListNamespaces(context.Context) ([]k8s.Namespace, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]k8s.Namespace(nil), s.ns...), "1", nil
}

func (s *source) WatchNamespaces(ctx context.Context, rv string, changed func()) (string, error) {
	for {
		select {
		case <-ctx.Done():
			return rv, nil
		case <-s.events:
			changed()
		}
	}
}

func TestReconcile(t *testing.T) {
	grant := authz.Tuple{User: "user:bob", Relation: "editor", Object: "namespace:old"}
	store := &memStore{tuples: map[authz.Tuple]bool{
		{User: "cluster:c", Relation: "cluster", Object: "namespace:old"}:      true,
		{User: "project:p", Relation: "project", Object: "namespace:old"}:      true,
		{User: "project:x", Relation: "project", Object: "namespace:keep"}:     true,
		{User: "cluster:other", Relation: "cluster", Object: "namespace:keep"}: true,
		grant: true,
	}}
	src := &source{ns: []k8s.Namespace{{Name: "keep", Labels: map[string]string{DefaultProjectLabel: "p"}}}}
	r := &Reconciler{Source: src, Store: store, Cluster: "c", ProjectLabel: DefaultProjectLabel, Log: quiet}
	if err := r.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := map[authz.Tuple]bool{
		{User: "cluster:c", Relation: "cluster", Object: "namespace:keep"}: true,
		{User: "project:p", Relation: "project", Object: "namespace:keep"}: true,
		grant: true, // un droit n'est jamais retiré
	}
	if !reflect.DeepEqual(store.tuples, want) {
		t.Fatalf("got %v", store.tuples)
	}

	// Déjà aligné : aucune écriture.
	before := store.writes
	if err := r.Reconcile(context.Background()); err != nil || store.writes != before {
		t.Fatalf("writes %d -> %d, %v", before, store.writes, err)
	}
}

func TestRunFollowsWatch(t *testing.T) {
	store := &memStore{tuples: map[authz.Tuple]bool{}}
	src := &source{events: make(chan struct{})}
	r := &Reconciler{Source: src, Store: store, Cluster: "c", ProjectLabel: DefaultProjectLabel, Resync: time.Hour, Log: quiet}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)

	src.mu.Lock()
	src.ns = []k8s.Namespace{{Name: "new"}}
	src.mu.Unlock()
	src.events <- struct{}{}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got, _ := store.Read(ctx, "", "", "namespace:new"); len(got) == 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("namespace not synced after a watch event")
}
