package authz

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeChecker struct {
	allowed bool
	err     error
	got     *Check
}

func (f *fakeChecker) Check(_ context.Context, check Check) (bool, error) {
	f.got = &check
	return f.allowed, f.err
}

func review(t *testing.T, checker Checker, body string) Status {
	t.Helper()
	h := &Handler{Config: config, Checker: checker, Timeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out SubjectAccessReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.APIVersion != "authorization.k8s.io/v1" || out.Kind != "SubjectAccessReview" || out.Status == nil {
		t.Fatalf("bad response: %s", rec.Body)
	}
	return *out.Status
}

const execInCvat = `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{
	"user":"oidc:alice","groups":["oidc:k8s_ro"],
	"resourceAttributes":{"namespace":"cvat","verb":"create","resource":"pods","subresource":"exec","name":"x"}}}`

func TestHandlerAllows(t *testing.T) {
	checker := &fakeChecker{allowed: true}
	status := review(t, checker, execInCvat)
	if !status.Allowed || status.Denied {
		t.Fatalf("got %+v", status)
	}
	if checker.got.String() != "user:alice can_exec object:cvat/core/pods/x" {
		t.Fatalf("check %s", checker.got)
	}
}

func TestHandlerNeverDenies(t *testing.T) {
	for name, checker := range map[string]*fakeChecker{
		"no relation": {},
		"error":       {err: errors.New("connection refused")},
	} {
		t.Run(name, func(t *testing.T) {
			status := review(t, checker, execInCvat)
			if status.Allowed || status.Denied {
				t.Fatalf("got %+v", status)
			}
			if (checker.err != nil) != (status.EvaluationError != "") {
				t.Fatalf("evaluation error %q", status.EvaluationError)
			}
		})
	}

	checker := &fakeChecker{allowed: true}
	status := review(t, checker, strings.Replace(execInCvat, "oidc:alice", "system:serviceaccount:cvat:default", 1))
	if status.Allowed || checker.got != nil {
		t.Fatal("service accounts must not reach OpenFGA")
	}
}

func TestHandlerRejectsGarbage(t *testing.T) {
	h := &Handler{Config: config, Checker: &fakeChecker{}, Timeout: time.Second}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(`{"kind":"Pod"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
}

// Répond selon l'objet vérifié.
type objectChecker map[string]bool

func (o objectChecker) Check(_ context.Context, c Check) (bool, error) { return o[c.Object], nil }

func TestHandlerSelectorAlternative(t *testing.T) {
	body := `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{
	"user":"oidc:alice","resourceAttributes":{"verb":"list","resource":"pods",
	"labelSelector":{"requirements":[{"key":"tier","operator":"In","values":["web","api"]}]}}}}`

	status := review(t, objectChecker{"object_selector:tier=web": true}, body)
	if status.Allowed {
		t.Fatal("one value of two must not be enough")
	}
	status = review(t, objectChecker{"object_selector:tier=web": true, "object_selector:tier=api": true}, body)
	if !status.Allowed || !strings.Contains(status.Reason, "object_selector:tier=api") {
		t.Fatalf("got %+v", status)
	}
}
