# openfga-k8s-authz

Webhook d'autorisation de `kube-apiserver` adossé à [OpenFGA](https://openfga.dev).
Il traduit chaque `SubjectAccessReview` en `Check` OpenFGA, ce qui permet
d'attribuer des droits Kubernetes par relations (« l'équipe qui possède le
projet CVAT administre ses namespaces ») plutôt que par RoleBindings.

```
kube-apiserver : Node → RBAC → Webhook ──SubjectAccessReview──► openfga-k8s-authz ──Check──► OpenFGA
                                       ◄── allowed / pas d'avis ──┘
```

## Ce que le webhook décide

- **Il n'ajoute que des droits.** Un `Check` positif autorise. Tout le reste
  est un « pas d'avis », jamais un refus : relation absente, requête non
  traitée, OpenFGA injoignable. Placé après RBAC, il ne retire donc rien, et
  une panne ramène au RBAC seul.
- **Utilisateurs OIDC uniquement** (`USER_PREFIX`, `oidc:` par défaut). Les
  comptes de service, les nœuds et les composants système ne sont jamais
  évalués.
- **Groupes** : le claim `groups` du jeton arrive dans la requête. Il est
  envoyé en tuples contextuels (`user:alice member group:k8s_ro`), donc il n'y
  a rien à synchroniser depuis l'IdP. Les blancs deviennent des `_` :
  `oidc:authentik Admins` donne `group:authentik_Admins`. Les groupes natifs
  ajoutés par Kubernetes en font partie, `:` devenant `/` :
  `system:authenticated` donne `group:system/authenticated`.
- **Objet vérifié, au plus précis** : l'objet nommé s'il y en a un, sinon le
  type de ressource. Ses liens vers le namespace et le cluster partent en
  tuples contextuels, donc un droit posé plus haut s'applique :

  | Requête | Objet vérifié |
  |---|---|
  | `get deploy/web -n cvat` | `object:cvat/apps/deployments/web` |
  | `list pods -n cvat` | `resource:cvat/core/pods` |
  | `list pods -A`, `get node/n1` | `resource:_cluster/core/pods`, `object:_cluster/core/nodes/n1` |
  | `get namespace/cvat` | `namespace:cvat` |

  Le groupe d'API vide s'écrit `core`. Un nom qui ne fait pas un identifiant
  OpenFGA (`system:…`) est vérifié sur le type de ressource.
- **Sélecteurs de labels** (Kubernetes 1.34+, `AuthorizeWithSelectors`) : un
  `list` ou un `watch` filtré par `-l team=billing` est aussi accordé à qui a
  `viewer` sur `object_selector:team=billing`. Pour `-l 'tier in (web,api)'`,
  il faut les deux valeurs. Jamais pour les Secrets.
- **Accès temporaires** : un tuple peut porter la condition `not_expired`
  avec une date `expires_at`. Le webhook envoie l'heure de la décision.

### Verbes et relations

Les paliers suivent les ClusterRoles `view`, `edit` et `admin` de Kubernetes.

| Requête | Relation vérifiée |
|---|---|
| `get`, `list`, `watch` (logs compris) | `can_read` |
| lecture des `secrets` | `can_read_secrets` |
| `create`, `update`, `patch`, `delete`, `deletecollection` | `can_write` |
| `pods/exec`, `attach`, `portforward`, `proxy`, `ephemeralcontainers`, `services/proxy` | `can_exec` |
| écriture RBAC, verbes `bind` et `escalate`, `serviceaccounts/token` | `can_admin` |
| écriture d'une ressource cluster-wide, d'un namespace, `nodes/proxy` | `can_admin` sur le cluster |
| `impersonate`, `approve`, `sign`, requêtes non-ressource | jamais (pas d'avis) |

Une requête sans namespace (ressource cluster-wide, ou `list -A`) remonte
au cluster plutôt qu'à un namespace.

## Modèle

Voir [`model/kubernetes.fga`](model/kubernetes.fga). Les trois paliers,
`viewer`, `editor` et `admin`, s'accordent à un `user` ou à un
`group#member`, sans limite de durée ou jusqu'à une date, sur :

| Objet | Portée |
|---|---|
| `cluster:<CLUSTER_NAME>` | tout le cluster |
| `project:<p>` | les namespaces labellisés `openfga.rebac.io/project=<p>` |
| `namespace_selector:<clé>=<valeur>` | les namespaces qui portent ce label |
| `namespace:<ns>` | un namespace |
| `resource:<ns>/<groupe>/<ressource>` | un type de ressource dans un namespace (`_cluster` : cluster-wide) |
| `object:<ns>/<groupe>/<ressource>/<nom>` | un objet ; `viewer` y donne la lecture d'un Secret |
| `object_selector:<clé>=<valeur>` | `viewer` seulement : `list` et `watch` filtrés par ce label |
| `group:<nom>` | `group:system/authenticated` : groupe natif, comme ceux de l'IdP |

```
# group:k8s_ro#member         viewer  cluster:prod                          tout lire, sauf les Secrets
# group:cvat-admins#member    admin   project:cvat                         admin des namespaces du projet
# group:data#member           editor  namespace_selector:env=dev           éditer tous les namespaces env=dev
# user:alice                  editor  resource:cvat/apps/deployments       ne toucher qu'aux Deployments
# user:bob                    viewer  object:cvat/core/secrets/db-readonly lire ce seul Secret
# user:carol                  viewer  object_selector:team=billing         kubectl get pods -A -l team=billing
# user:dan  (not_expired, expires_at: "2026-12-01T00:00:00Z")
#                             admin   namespace:oncall                     astreinte, jusqu'au 1er décembre
```

Au démarrage, le store `OPENFGA_STORE_NAME` est créé s'il n'existe pas. Le
modèle embarqué y est écrit si le store n'en a aucun, ou si le dernier ne
définit pas tout ce qu'utilise le webhook (store d'une version précédente).
Sinon, on le modifie dans OpenFGA (OpenFGA Explorer) : le webhook ne
l'écrase pas et vérifie toujours avec le dernier modèle.

### Inventaire des identités

Pour que l'Explorer liste les utilisateurs et leurs groupes, le webhook
recopie les identités qu'il connaît, chacune rattachée à son moyen
d'authentification, une entité unique par moyen (`auth_way:oidc`,
`auth_way:kubernetes`) :

```
auth_way:oidc        auth_way     user:alice                              utilisateur OIDC vu dans une requête
user:alice           seen_member  group:k8s_ro                            groupe de son dernier jeton
user:alice           seen_member  group:system/authenticated              groupe natif
auth_way:oidc        auth_way     group:k8s_ro
auth_way:kubernetes  auth_way     group:system/authenticated
auth_way:kubernetes  auth_way     user:system/serviceaccount/cvat/default compte de service du cluster
user:system/serviceaccount/cvat/default  seen_member  group:system/serviceaccounts/cvat
```

- **`seen_member` n'accorde rien.** Les droits passent par `member`, envoyé
  à chaque requête depuis le jeton. Un utilisateur retiré d'un groupe dans
  l'IdP perd donc l'accès dès son prochain jeton, même si l'inventaire le
  montre encore jusqu'à sa requête suivante.
- **Utilisateurs OIDC** (`RECORD_IDENTITIES`, actif par défaut) : écrits en
  tâche de fond, hors du chemin de la décision, et seulement quand les
  groupes d'un utilisateur changent. Les groupes qui ne figurent plus dans
  le jeton sont retirés.
- **Comptes de service** (`SYNC_SERVICE_ACCOUNTS`) : suivis par list +
  watch (droits `list` et `watch` sur `serviceaccounts`). Ils ne passent pas
  par le webhook ; ces tuples ne servent qu'à l'inventaire.
- OpenFGA refuse `:` dans l'identifiant d'un utilisateur, d'où
  `user:system/serviceaccount/<ns>/<nom>`.

### Synchronisation des namespaces

Avec `SYNC_NAMESPACES=true`, le webhook suit les namespaces du cluster
(list + watch, et une resynchronisation complète toutes les
`SYNC_INTERVAL`), puis tient à jour dans OpenFGA :

```
cluster:<CLUSTER_NAME>             cluster   namespace:<ns>   chaque namespace
project:<p>                        project   namespace:<ns>   label openfga.rebac.io/project=<p>
namespace_selector:<clé>=<valeur>  selector  namespace:<ns>   chaque label retenu
```

Il possède ces trois relations : il ajoute ce qui manque, retire ce qui ne
correspond plus (namespace supprimé, label changé), et ne touche jamais aux
droits. Sont retenus tous les labels sauf ceux de Kubernetes
(`*kubernetes.io/*`, `*k8s.io/*`), ou seulement ceux de `SELECTOR_LABELS`.
Il lui faut `list` et `watch` sur `namespaces` (ClusterRole).

## Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `OPENFGA_API_URL` | `http://openfga:8080` | API HTTP d'OpenFGA |
| `OPENFGA_STORE_ID` | | store utilisé ; vide : retrouvé (ou créé) par nom |
| `OPENFGA_STORE_NAME` | `kubernetes` | nom du store |
| `OPENFGA_API_TOKEN` | | clé pré-partagée (`authn.method: preshared`) |
| `OIDC_TOKEN_URL` | | émetteur de jetons (`authn.method: oidc`), grant `client_credentials` |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | | client OAuth2 |
| `OIDC_USERNAME`, `OIDC_PASSWORD` | | compte de service Authentik et son app password, à la place du secret |
| `OIDC_SCOPE` | | scopes demandés |
| `MODEL_FILE` | modèle embarqué | DSL écrit dans un store vide ou incomplet |
| `CLUSTER_NAME` | `cluster` | identifiant de l'objet `cluster` |
| `USER_PREFIX`, `GROUP_PREFIX` | `oidc:` | préfixes `--oidc-username-prefix` et `--oidc-groups-prefix` de l'apiserver |
| `CHECK_TIMEOUT` | `2s` | délai d'une décision (tous ses Checks) |
| `SYNC_NAMESPACES` | `false` | synchronise les namespaces (dans le cluster) |
| `PROJECT_LABEL` | `openfga.rebac.io/project` | label de rattachement au projet |
| `SELECTOR_LABELS` | | labels recopiés en `namespace_selector`, séparés par des virgules ; vide : tous sauf ceux de Kubernetes |
| `SYNC_SERVICE_ACCOUNTS` | `false` | inventaire des comptes de service (dans le cluster) |
| `RECORD_IDENTITIES` | `true` | inventaire des utilisateurs OIDC vus dans les requêtes |
| `SYNC_INTERVAL` | `10m` | resynchronisation complète |
| `ADDR` | `:8443` | adresse d'écoute |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | | certificat servi, relu quand il change |
| `DEBUG` | | journalise aussi les Checks négatifs |

Points d'entrée : `POST /authorize`, `GET /healthz`, et `GET /readyz` (prêt
une fois le store résolu).

## Côté kube-apiserver

Configuration structurée (`--authorization-config`). Le webhook ne reçoit que
les requêtes d'utilisateurs OIDC qui portent sur des ressources ; s'il ne
répond pas, l'apiserver n'en tient pas compte.

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  - type: Node
    name: node
  - type: RBAC
    name: rbac
  - type: Webhook
    name: openfga
    webhook:
      timeout: 3s
      subjectAccessReviewVersion: v1
      matchConditionSubjectAccessReviewVersion: v1
      authorizedTTL: 30s
      unauthorizedTTL: 10s
      failurePolicy: NoOpinion
      connectionInfo:
        type: KubeConfigFile
        kubeConfigFile: /etc/rancher/rke2/openfga-authz/kubeconfig
      matchConditions:
        - expression: "request.user.startsWith('oidc:')"
        - expression: "has(request.resourceAttributes)"
```

Le webhook se déploie comme un Deployment ordinaire (image construite par le
`Dockerfile`), exposé en HTTPS au `kube-apiserver` via le kubeconfig ci-dessus.

## Développement

```bash
go test ./...
# Tests du modèle sur un vrai OpenFGA :
docker run --rm -p 8080:8080 openfga/openfga:v1.22.1 run
OPENFGA_TEST_URL=http://localhost:8080 go test ./...
```

Recette sur un vrai cluster (utilisateurs jetables `oidc:test-*`, nettoyés à
la fin) : `KUBECONFIG=… python3 scripts/e2e-cluster.py`.

La CI (`.github/workflows/ci.yml`) vérifie le formatage, lance `go vet` et
les tests contre un OpenFGA en service, puis publie l'image multi-arch
(amd64, arm64) sur `ghcr.io/geindreauq/openfga-k8s-authz` : tag au SHA court
et `latest` depuis `main`, `X.Y.Z` et `X.Y` depuis un tag `vX.Y.Z`. L'image
porte un SBOM et une provenance, est scannée par Trivy et signée par cosign :

```bash
cosign verify ghcr.io/geindreauq/openfga-k8s-authz:latest \
  --certificate-identity-regexp '^https://github.com/GeindreauQ/openfga-k8s-authz/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
