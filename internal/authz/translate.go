package authz

import (
	"fmt"
	"regexp"
	"strings"
)

// Relations du modèle (model/kubernetes.fga), vérifiées sur un objet nommé,
// un type de ressource, un namespace ou le cluster.
const (
	CanRead        = "can_read"
	CanReadSecrets = "can_read_secrets"
	CanWrite       = "can_write"
	CanExec        = "can_exec"
	CanAdmin       = "can_admin"
)

// Portée des ressources cluster-wide (et des requêtes sur tous les
// namespaces) dans les identifiants resource: et object:.
const ClusterScope = "_cluster"

// OpenFGA limite le nombre de tuples contextuels d'un Check (100 par défaut) :
// trois sont réservés aux liens object -> resource -> namespace -> cluster.
const maxGroups = 97

// Nombre maximal de Check de sélecteur (object_selector) pour une requête.
const maxSelectorChecks = 8

// Un identifiant d'objet OpenFGA ne contient ni blanc, ni ":", ni "#".
var validID = regexp.MustCompile(`^[^\s:#]{1,200}$`)

// Config décrit quelles requêtes le webhook traite et comment il nomme les
// objets.
type Config struct {
	// Préfixe des utilisateurs traités (--oidc-username-prefix). Les autres,
	// comptes de service et composants système compris, ne sont jamais
	// évalués.
	UserPrefix string
	// Préfixe des groupes retenus (--oidc-groups-prefix).
	GroupPrefix string
	// Identifiant de l'objet cluster dans OpenFGA (cluster:<Cluster>).
	Cluster string
}

type Tuple struct {
	User     string
	Relation string
	Object   string
}

// Check est une question posée à OpenFGA.
type Check struct {
	User       string
	Relation   string
	Object     string
	Contextual []Tuple
}

func (c Check) String() string {
	return fmt.Sprintf("%s %s %s", c.User, c.Relation, c.Object)
}

// Plan regroupe les questions qui peuvent autoriser une requête : le Check
// principal, puis, pour un list ou un watch filtré par label, des
// alternatives. Une alternative autorise si tous ses Check sont positifs
// (critère « team in (a, b) » : il faut a et b).
type Plan struct {
	Check     Check
	Selectors [][]Check
}

var (
	readVerbs  = set("get", "list", "watch")
	writeVerbs = set("create", "update", "patch", "delete", "deletecollection")
	rbacKinds  = set("roles", "rolebindings", "clusterroles", "clusterrolebindings")
)

// Translate traduit une requête en Plan. Sans Plan, elle renvoie la raison
// pour laquelle le webhook n'a pas d'avis (l'apiserver passe alors à
// l'autorisateur suivant, ou refuse).
func (c Config) Translate(spec ReviewSpec) (Plan, string) {
	if !strings.HasPrefix(spec.User, c.UserPrefix) || c.UserPrefix == "" {
		return Plan{}, "user not handled"
	}
	name, ok := c.UserID(spec.User)
	if !ok {
		return Plan{}, "user name not usable as an OpenFGA id"
	}
	attrs := spec.ResourceAttributes
	if attrs == nil {
		return Plan{}, "non-resource request"
	}

	relation, scope := relationFor(attrs)
	if relation == "" {
		return Plan{}, fmt.Sprintf("verb %q on %s not handled", attrs.Verb, resourceName(attrs))
	}
	namespace := attrs.Namespace
	if scope == clusterScope {
		namespace = ""
	}
	if namespace != "" && !validID.MatchString(namespace) {
		return Plan{}, "namespace not usable as an OpenFGA id"
	}

	user := "user:" + name
	var groups []Tuple
	for _, group := range spec.AllGroups() {
		if len(groups) == maxGroups {
			break
		}
		if id, _, ok := c.GroupID(group); ok {
			groups = append(groups, Tuple{user, "member", "group:" + id})
		}
	}

	check := Check{User: user, Relation: relation}
	check.Object, check.Contextual = c.target(attrs, namespace)
	check.Contextual = append(check.Contextual, groups...)

	plan := Plan{Check: check}
	if relation == CanRead && (attrs.Verb == "list" || attrs.Verb == "watch") {
		plan.Selectors = selectorChecks(user, groups, attrs.LabelSelector)
	}
	return plan, ""
}

// target renvoie l'objet vérifié, le plus précis possible, et les tuples
// contextuels qui le rattachent à son namespace et au cluster :
//
//	object:<ns>/<groupe>/<ressource>/<nom>  si la requête nomme un objet
//	resource:<ns>/<groupe>/<ressource>      sinon
//	namespace:<ns>                          pour lire un namespace
func (c Config) target(a *ResourceAttributes, namespace string) (string, []Tuple) {
	cluster := "cluster:" + c.Cluster
	if a.Group == "" && a.Resource == "namespaces" && a.Subresource == "" && namespace != "" {
		ns := "namespace:" + namespace
		return ns, []Tuple{{cluster, "cluster", ns}}
	}

	scope, group := namespace, a.Group
	if scope == "" {
		scope = ClusterScope
	}
	if group == "" {
		group = "core"
	}
	resource := "resource:" + scope + "/" + group + "/" + a.Resource
	var links []Tuple
	if namespace == "" {
		links = []Tuple{{cluster, "cluster", resource}}
	} else {
		ns := "namespace:" + namespace
		links = []Tuple{{ns, "namespace", resource}, {cluster, "cluster", ns}}
	}

	// Les noms qui ne font pas un identifiant (system:… par exemple) sont
	// vérifiés au niveau du type de ressource.
	id := scope + "/" + group + "/" + a.Resource + "/" + a.Name
	if a.Name == "" || !validID.MatchString(id) {
		return resource, links
	}
	object := "object:" + id
	return object, append([]Tuple{{resource, "resource", object}}, links...)
}

// selectorChecks traduit les critères « clé in (valeurs) » d'un list ou d'un
// watch en Check sur object_selector:<clé>=<valeur>. Chaque critère est une
// alternative : les objets renvoyés le respectent tous.
func selectorChecks(user string, groups []Tuple, selector *LabelSelectorAttributes) [][]Check {
	if selector == nil {
		return nil
	}
	var out [][]Check
	budget := maxSelectorChecks
	for _, req := range selector.Requirements {
		if req.Operator != "In" || len(req.Values) == 0 || len(req.Values) > budget {
			continue
		}
		var all []Check
		for _, v := range req.Values {
			id := req.Key + "=" + v
			if !validID.MatchString(id) {
				all = nil
				break
			}
			all = append(all, Check{User: user, Relation: CanRead, Object: "object_selector:" + id, Contextual: groups})
		}
		if all != nil {
			out = append(out, all)
			budget -= len(all)
		}
	}
	return out
}

// GroupID donne l'identifiant OpenFGA d'un groupe et dit s'il est natif :
//
//	"oidc:authentik Admins"  -> authentik_Admins      (IdP : préfixe retiré, blancs en "_")
//	"system:authenticated"   -> system/authenticated  (Kubernetes : ":" en "/")
//
// Les autres groupes sont ignorés.
func (c Config) GroupID(group string) (id string, native bool, ok bool) {
	if strings.HasPrefix(group, "system:") {
		id = NativeID(group)
		return id, true, validID.MatchString(id)
	}
	name, ok := strings.CutPrefix(group, c.GroupPrefix)
	if !ok || c.GroupPrefix == "" {
		return "", false, false
	}
	name = strings.Join(strings.Fields(name), "_")
	return name, false, validID.MatchString(name)
}

// NativeID réécrit un nom Kubernetes en identifiant OpenFGA, qui refuse ":"
// pour un utilisateur : system:serviceaccount:cvat:default devient
// system/serviceaccount/cvat/default.
func NativeID(name string) string {
	return strings.ReplaceAll(name, ":", "/")
}

// UserID donne l'identifiant d'un utilisateur traité (préfixe retiré).
func (c Config) UserID(user string) (string, bool) {
	name, ok := strings.CutPrefix(user, c.UserPrefix)
	if !ok || c.UserPrefix == "" || !validID.MatchString(name) {
		return "", false
	}
	return name, true
}

type scope int

const (
	requestScope scope = iota // le namespace de la requête (vide : cluster)
	clusterScope              // toujours le cluster
)

// relationFor associe le verbe et la ressource à une relation du modèle, sur
// les mêmes paliers que les ClusterRoles view, edit et admin de Kubernetes.
func relationFor(a *ResourceAttributes) (string, scope) {
	verb, read, write := a.Verb, readVerbs[a.Verb], writeVerbs[a.Verb]
	core := a.Group == ""
	rbac := a.Group == "rbac.authorization.k8s.io" && rbacKinds[a.Resource]

	switch {
	// Un namespace se lit dans son propre namespace ; le créer, le modifier
	// ou le supprimer touche le cluster.
	case core && a.Resource == "namespaces" && a.Subresource == "":
		if read && a.Name != "" {
			return CanRead, requestScope
		}
		if read {
			return CanRead, clusterScope
		}
		if write {
			return CanAdmin, clusterScope
		}
		return "", requestScope

	// Proxy du kubelet : exec dans tous les pods du nœud.
	case core && a.Resource == "nodes" && a.Subresource == "proxy":
		return CanAdmin, clusterScope

	// Shell, attach, port-forward, proxy, conteneurs de debug.
	case core && a.Resource == "pods" && (a.Subresource == "exec" || a.Subresource == "attach" ||
		a.Subresource == "portforward" || a.Subresource == "proxy" || a.Subresource == "ephemeralcontainers"):
		if read || write {
			return CanExec, requestScope
		}
	case core && a.Resource == "services" && a.Subresource == "proxy":
		if read || write {
			return CanExec, requestScope
		}

	// Émettre un jeton, c'est prendre l'identité du compte de service.
	case core && a.Resource == "serviceaccounts" && a.Subresource == "token":
		if write {
			return CanAdmin, requestScope
		}

	// bind et escalate sont vérifiés par l'apiserver quand on crée un
	// binding ou un rôle plus large que ses propres droits.
	case rbac && (verb == "bind" || verb == "escalate"):
		return CanAdmin, requestScope
	case rbac && write:
		return CanAdmin, requestScope

	case core && a.Resource == "secrets" && read:
		return CanReadSecrets, requestScope
	}

	switch {
	case read:
		return CanRead, requestScope
	case write && a.Namespace == "":
		// Écriture d'une ressource cluster-wide (CRD, webhook, nœud…).
		return CanAdmin, requestScope
	case write:
		return CanWrite, requestScope
	}
	// impersonate, approve, sign, use… : jamais accordés par OpenFGA.
	return "", requestScope
}

func resourceName(a *ResourceAttributes) string {
	name := a.Resource
	if a.Subresource != "" {
		name += "/" + a.Subresource
	}
	if a.Group != "" {
		name += "." + a.Group
	}
	return name
}

func set(values ...string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}
