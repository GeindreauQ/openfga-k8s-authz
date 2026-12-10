package inventory

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/authz"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/k8s"
)

// Identités et groupes natifs (préfixes après réécriture des ":" en "/").
const (
	AuthWayOIDC       = "auth_way:oidc"
	AuthWayKubernetes = "auth_way:kubernetes"
	saUserPrefix      = "user:system/serviceaccount/"
	saGroup           = "group:system/serviceaccounts"
)

type ServiceAccountSource interface {
	ListServiceAccounts(ctx context.Context) ([]k8s.Object, string, error)
	WatchServiceAccounts(ctx context.Context, rv string, changed func()) (string, error)
}

// ServiceAccounts recopie les comptes de service du cluster, identités
// natives, comme le fait Kubernetes pour ses groupes :
//
//	auth_way:kubernetes  auth_way     user:system/serviceaccount/<ns>/<nom>
//	user:…               seen_member  group:system/serviceaccounts
//	user:…               seen_member  group:system/serviceaccounts/<ns>
//	auth_way:kubernetes  auth_way     group:system/serviceaccounts[/<ns>]
//
// Ces tuples lui appartiennent : il ajoute ce qui manque, retire ce qui ne
// correspond plus. Les comptes de service ne passent pas par le webhook
// (matchConditions) : ces tuples ne servent qu'à l'inventaire.
type ServiceAccounts struct {
	Source ServiceAccountSource
	Store  Store
	Resync time.Duration
	Log    *slog.Logger
}

func (s *ServiceAccounts) Desired(accounts []k8s.Object) []authz.Tuple {
	var out []authz.Tuple
	namespaces := map[string]bool{}
	for _, sa := range accounts {
		user := "user:" + authz.NativeID("system:serviceaccount:"+sa.Namespace+":"+sa.Name)
		if !validID.MatchString(strings.TrimPrefix(user, "user:")) {
			continue
		}
		nsGroup := saGroup + "/" + sa.Namespace
		namespaces[nsGroup] = true
		out = append(out,
			authz.Tuple{User: AuthWayKubernetes, Relation: "auth_way", Object: user},
			authz.Tuple{User: user, Relation: "seen_member", Object: saGroup},
			authz.Tuple{User: user, Relation: "seen_member", Object: nsGroup},
		)
	}
	if len(accounts) > 0 {
		out = append(out, authz.Tuple{User: AuthWayKubernetes, Relation: "auth_way", Object: saGroup})
	}
	for _, g := range slices.Sorted(mapKeys(namespaces)) {
		out = append(out, authz.Tuple{User: AuthWayKubernetes, Relation: "auth_way", Object: g})
	}
	return out
}

func (s *ServiceAccounts) Reconcile(ctx context.Context) error {
	accounts, _, err := s.Source.ListServiceAccounts(ctx)
	if err != nil {
		return err
	}
	// Ce qui existe : comptes de service et groupes rattachés à
	// auth_way:kubernetes, et les membres de ces groupes.
	var current []authz.Tuple
	groups := map[string]bool{}
	for _, objectType := range []string{"user:", "group:"} {
		tuples, err := s.Store.Read(ctx, AuthWayKubernetes, "auth_way", objectType)
		if err != nil {
			return err
		}
		for _, t := range tuples {
			switch {
			case strings.HasPrefix(t.Object, saUserPrefix):
				current = append(current, t)
			case t.Object == saGroup || strings.HasPrefix(t.Object, saGroup+"/"):
				current = append(current, t)
				groups[t.Object] = true
			}
		}
	}
	for _, t := range s.Desired(accounts) {
		if t.Relation == "seen_member" {
			groups[t.Object] = true
		}
	}
	for _, g := range slices.Sorted(mapKeys(groups)) {
		tuples, err := s.Store.Read(ctx, "", "seen_member", g)
		if err != nil {
			return err
		}
		current = append(current, tuples...)
	}
	written, deleted, err := apply(ctx, s.Store, s.Desired(accounts), current)
	if err == nil && written+deleted > 0 {
		s.Log.Info("service accounts synced", "service_accounts", len(accounts), "written", written, "deleted", deleted)
	}
	return err
}

func (s *ServiceAccounts) Run(ctx context.Context) {
	follow(ctx, "serviceaccounts", s.Source.ListServiceAccounts, s.Source.WatchServiceAccounts, s.Reconcile, s.Resync, s.Log)
}

// apply écrit ce qui manque de desired dans current et retire le reste.
func apply(ctx context.Context, store Store, desired, current []authz.Tuple) (int, int, error) {
	want := map[authz.Tuple]bool{}
	for _, t := range desired {
		want[t] = true
	}
	have := map[authz.Tuple]bool{}
	for _, t := range current {
		have[t] = true
	}
	var writes, deletes []authz.Tuple
	for t := range want {
		if !have[t] {
			writes = append(writes, t)
		}
	}
	for t := range have {
		if !want[t] {
			deletes = append(deletes, t)
		}
	}
	if len(writes)+len(deletes) == 0 {
		return 0, 0, nil
	}
	sortTuples(writes)
	sortTuples(deletes)
	return len(writes), len(deletes), store.Apply(ctx, writes, deletes)
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}
