// Package inventory recopie dans OpenFGA ce que le webhook sait du cluster et
// de ses utilisateurs, pour que les droits posés sur un projet ou un label
// s'appliquent et que tout apparaisse dans l'Explorer :
//
//   - Namespaces  : namespaces, leur projet et leurs labels ;
//   - ServiceAccounts : comptes de service (identités natives) et leurs groupes ;
//   - Observer    : utilisateurs OIDC vus dans les requêtes et leurs groupes.
//
// Namespaces :
//
//	cluster:<cluster>                  cluster   namespace:<ns>   pour chaque namespace
//	project:<p>                        project   namespace:<ns>   label openfga.rebac.io/project=<p>
//	namespace_selector:<clé>=<valeur>  selector  namespace:<ns>   pour chaque label retenu
//
// Ces trois relations appartiennent au réconciliateur : il ajoute ce qui
// manque et retire le reste. Les droits (viewer, editor, admin) ne sont
// jamais touchés.
package inventory

import (
	"context"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/authz"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/k8s"
)

// DefaultProjectLabel rattache un namespace à un projet.
const DefaultProjectLabel = "openfga.rebac.io/project"

// Relations du type namespace tenues par le réconciliateur.
var owned = []string{"cluster", "project", "selector"}

var validID = regexp.MustCompile(`^[^\s:#]{1,200}$`)

type Source interface {
	ListNamespaces(ctx context.Context) ([]k8s.Namespace, string, error)
	WatchNamespaces(ctx context.Context, rv string, changed func()) (string, error)
}

type Store interface {
	Read(ctx context.Context, user, relation, object string) ([]authz.Tuple, error)
	Apply(ctx context.Context, writes, deletes []authz.Tuple) error
}

type Reconciler struct {
	Source  Source
	Store   Store
	Cluster string
	// Label de rattachement au projet (DefaultProjectLabel).
	ProjectLabel string
	// Labels recopiés en namespace_selector. Vide : tous, sauf ceux de
	// Kubernetes (*kubernetes.io/*, *k8s.io/*) et le label de projet.
	SelectorLabels []string
	// Resynchronisation complète périodique (rattrape un événement manqué).
	Resync time.Duration
	Log    *slog.Logger
}

// Desired calcule les tuples attendus pour ces namespaces.
func (r *Reconciler) Desired(namespaces []k8s.Namespace) []authz.Tuple {
	var out []authz.Tuple
	for _, ns := range namespaces {
		if !validID.MatchString(ns.Name) {
			continue
		}
		object := "namespace:" + ns.Name
		out = append(out, authz.Tuple{User: "cluster:" + r.Cluster, Relation: "cluster", Object: object})
		for _, key := range slices.Sorted(maps.Keys(ns.Labels)) {
			value := ns.Labels[key]
			switch {
			case key == r.ProjectLabel:
				if value != "" && validID.MatchString(value) {
					out = append(out, authz.Tuple{User: "project:" + value, Relation: "project", Object: object})
				}
			case r.selected(key):
				if id := key + "=" + value; validID.MatchString(id) {
					out = append(out, authz.Tuple{User: "namespace_selector:" + id, Relation: "selector", Object: object})
				}
			}
		}
	}
	return out
}

func (r *Reconciler) selected(key string) bool {
	if len(r.SelectorLabels) > 0 {
		return slices.Contains(r.SelectorLabels, key)
	}
	domain, _, found := strings.Cut(key, "/")
	if !found {
		return true
	}
	for _, reserved := range []string{"kubernetes.io", "k8s.io"} {
		if domain == reserved || strings.HasSuffix(domain, "."+reserved) {
			return false
		}
	}
	return true
}

// Reconcile aligne OpenFGA sur les namespaces du cluster.
func (r *Reconciler) Reconcile(ctx context.Context) error {
	namespaces, _, err := r.Source.ListNamespaces(ctx)
	if err != nil {
		return err
	}
	desired := map[authz.Tuple]bool{}
	for _, t := range r.Desired(namespaces) {
		desired[t] = true
	}

	// Namespaces à relire : ceux du cluster, et ceux qu'OpenFGA rattache
	// encore au cluster (supprimés depuis). OpenFGA ne lit pas « toutes les
	// relations project » d'un coup : on relit chaque namespace.
	objects := map[string]bool{}
	for _, ns := range namespaces {
		if validID.MatchString(ns.Name) {
			objects["namespace:"+ns.Name] = true
		}
	}
	known, err := r.Store.Read(ctx, "cluster:"+r.Cluster, "cluster", "namespace:")
	if err != nil {
		return err
	}
	for _, t := range known {
		objects[t.Object] = true
	}
	current := map[authz.Tuple]bool{}
	for _, object := range slices.Sorted(maps.Keys(objects)) {
		tuples, err := r.Store.Read(ctx, "", "", object)
		if err != nil {
			return err
		}
		for _, t := range tuples {
			if slices.Contains(owned, t.Relation) {
				current[t] = true
			}
		}
	}

	var writes, deletes []authz.Tuple
	for t := range desired {
		if !current[t] {
			writes = append(writes, t)
		}
	}
	for t := range current {
		if !desired[t] {
			deletes = append(deletes, t)
		}
	}
	if len(writes) == 0 && len(deletes) == 0 {
		return nil
	}
	sortTuples(writes)
	sortTuples(deletes)
	if err := r.Store.Apply(ctx, writes, deletes); err != nil {
		return err
	}
	for _, t := range deletes {
		r.Log.Info("namespace link removed", "tuple", t.User+" "+t.Relation+" "+t.Object)
	}
	r.Log.Info("namespaces synced", "namespaces", len(namespaces), "written", len(writes), "deleted", len(deletes))
	return nil
}

// Run réconcilie au démarrage, à chaque changement de namespace et toutes
// les Resync, jusqu'à l'arrêt du contexte.
func (r *Reconciler) Run(ctx context.Context) {
	follow(ctx, "namespaces", r.Source.ListNamespaces, r.Source.WatchNamespaces, r.Reconcile, r.Resync, r.Log)
}

func sortTuples(ts []authz.Tuple) {
	slices.SortFunc(ts, func(a, b authz.Tuple) int {
		return strings.Compare(a.Object+"#"+a.Relation+"@"+a.User, b.Object+"#"+b.Relation+"@"+b.User)
	})
}
