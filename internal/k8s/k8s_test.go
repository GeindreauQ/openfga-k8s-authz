package k8s

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestListAndWatch(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" || r.URL.Path != "/api/v1/namespaces" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		q := r.URL.Query()
		switch {
		case q.Get("watch") == "true" && q.Get("resourceVersion") == "old":
			fmt.Fprint(w, `{"type":"ERROR","object":{"kind":"Status","code":410,"message":"too old"}}`)
		case q.Get("watch") == "true":
			fmt.Fprint(w, `{"type":"ADDED","object":{"metadata":{"name":"c","resourceVersion":"11"}}}
{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"12"}}}
{"type":"DELETED","object":{"metadata":{"name":"a","resourceVersion":"13"}}}
`)
		case q.Get("continue") == "":
			fmt.Fprint(w, `{"metadata":{"resourceVersion":"9","continue":"p2"},"items":[{"metadata":{"name":"a","labels":{"env":"dev"}}}]}`)
		default:
			fmt.Fprint(w, `{"metadata":{"resourceVersion":"10"},"items":[{"metadata":{"name":"b"}}]}`)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, token, nil)
	ctx := context.Background()

	ns, rv, err := c.ListNamespaces(ctx)
	if err != nil || len(ns) != 2 || ns[0].Labels["env"] != "dev" || ns[1].Name != "b" || rv != "10" {
		t.Fatalf("list: %v %q %v", ns, rv, err)
	}

	events := 0
	rv, err = c.WatchNamespaces(ctx, rv, func() { events++ })
	if err != nil || events != 2 || rv != "13" {
		t.Fatalf("watch: %d events, rv %q, %v", events, rv, err)
	}

	if _, err := c.WatchNamespaces(ctx, "old", func() {}); !errors.Is(err, ErrGone) {
		t.Fatalf("expected ErrGone, got %v", err)
	}

	if _, _, err := New(srv.URL, "", nil).ListNamespaces(ctx); err == nil {
		t.Fatal("expected an error without token")
	}
}
