package inventory

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/authz"
)

// Observer recopie les utilisateurs OIDC vus dans les requêtes et les
// groupes de leur jeton :
//
//	auth_way:oidc        auth_way     user:alice
//	user:alice           seen_member  group:k8s_ro                 (groupe de l'IdP)
//	user:alice           seen_member  group:system/authenticated   (groupe natif)
//	auth_way:oidc        auth_way     group:k8s_ro
//	auth_way:kubernetes  auth_way     group:system/authenticated
//
// L'écriture se fait en tâche de fond, hors du chemin de la décision, et
// seulement quand les groupes d'un utilisateur changent. Les seen_member qui
// ne figurent plus dans le jeton sont retirés.
type Observer struct {
	Config authz.Config
	Store  Store
	Log    *slog.Logger

	queue chan identity
	mu    sync.Mutex
	seen  map[string]string // utilisateur -> groupes déjà enregistrés
}

type identity struct {
	user   string
	groups []string
}

func NewObserver(config authz.Config, store Store, log *slog.Logger) *Observer {
	return &Observer{Config: config, Store: store, Log: log, queue: make(chan identity, 256), seen: map[string]string{}}
}

// Observe note une identité sans bloquer (file pleine : ignorée, elle
// reviendra à la requête suivante).
func (o *Observer) Observe(user string, groups []string) {
	id, ok := o.Config.UserID(user)
	if !ok {
		return
	}
	g := slices.Clone(groups)
	slices.Sort(g)
	o.mu.Lock()
	known := o.seen[id] == strings.Join(g, "\n")
	o.mu.Unlock()
	if known {
		return
	}
	select {
	case o.queue <- identity{user: id, groups: g}:
	default:
	}
}

func (o *Observer) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-o.queue:
			key := strings.Join(id.groups, "\n")
			o.mu.Lock()
			known := o.seen[id.user] == key
			o.mu.Unlock()
			if known {
				continue
			}
			if err := o.record(ctx, id); err != nil {
				o.Log.Warn("identity not recorded", "user", id.user, "error", err)
				continue
			}
			o.mu.Lock()
			o.seen[id.user] = key
			o.mu.Unlock()
		}
	}
}

func (o *Observer) record(ctx context.Context, id identity) error {
	user := "user:" + id.user
	desired := []authz.Tuple{{User: AuthWayOIDC, Relation: "auth_way", Object: user}}
	var groups []authz.Tuple
	for _, g := range id.groups {
		gid, native, ok := o.Config.GroupID(g)
		if !ok {
			continue
		}
		way := AuthWayOIDC
		if native {
			way = AuthWayKubernetes
		}
		desired = append(desired, authz.Tuple{User: user, Relation: "seen_member", Object: "group:" + gid})
		groups = append(groups, authz.Tuple{User: way, Relation: "auth_way", Object: "group:" + gid})
	}

	ways, err := o.Store.Read(ctx, "", "auth_way", user)
	if err != nil {
		return err
	}
	memberships, err := o.Store.Read(ctx, user, "seen_member", "group:")
	if err != nil {
		return err
	}
	written, deleted, err := apply(ctx, o.Store, desired, append(ways, memberships...))
	if err != nil {
		return err
	}
	// Le moyen d'authentification d'un groupe ne dépend pas de ses membres :
	// écrit s'il manque, jamais retiré ici.
	if len(groups) > 0 {
		if err := o.Store.Apply(ctx, groups, nil); err != nil {
			return err
		}
	}
	if written+deleted > 0 {
		o.Log.Info("identity recorded", "user", id.user, "groups", len(groups), "written", written, "deleted", deleted)
	}
	return nil
}
