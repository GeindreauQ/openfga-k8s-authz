#!/usr/bin/env python3
"""Recette du webhook sur un vrai cluster.

Écrit des droits pour des utilisateurs jetables oidc:test-*, pose deux labels
de test, rejoue de vraies requêtes kubectl en impersonation (kube-apiserver →
webhook → OpenFGA), puis retire tout, même en cas d'échec.

La configuration (URL du jeton, store, nom du cluster) est lue sur le
Deployment du webhook ; le mot de passe de son compte de service est lu dans
son Secret et n'est jamais affiché.

    KUBECONFIG=~/.kube/config python3 scripts/e2e-cluster.py

Variables : NAMESPACE (openfga), DEPLOYMENT (openfga-authz),
PROJECT_NS (default), SELECTOR_NS (demo), TARGET_NS (cvat).
"""
import base64, datetime as dt, json, os, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

NS = os.environ.get("NAMESPACE", "openfga")
DEPLOY = os.environ.get("DEPLOYMENT", "openfga-authz")
PROJECT_NS = os.environ.get("PROJECT_NS", "default")
SELECTOR_NS = os.environ.get("SELECTOR_NS", "demo")
TARGET_NS = os.environ.get("TARGET_NS", "cvat")
PORT = 18080
FGA = f"http://127.0.0.1:{PORT}"


def kubectl(*args, check=True):
    r = subprocess.run(["kubectl", *args], capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"kubectl {' '.join(args)}: {r.stderr.strip()}")
    return r


def deployment_env():
    spec = json.loads(kubectl("-n", NS, "get", "deploy", DEPLOY, "-o", "json").stdout)
    env = {}
    for e in spec["spec"]["template"]["spec"]["containers"][0]["env"]:
        if "value" in e:
            env[e["name"]] = e["value"]
        elif "secretKeyRef" in e.get("valueFrom", {}):
            env[e["name"]] = e["valueFrom"]["secretKeyRef"]
    return env


def access_token(env):
    ref = env["OIDC_PASSWORD"]
    raw = kubectl("-n", NS, "get", "secret", ref["name"], "-o", "jsonpath={.data." + ref["key"].replace(".", "\\.") + "}").stdout
    form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": env["OIDC_CLIENT_ID"],
                                   "username": env["OIDC_USERNAME"], "password": base64.b64decode(raw).decode()}).encode()
    with urllib.request.urlopen(urllib.request.Request(env["OIDC_TOKEN_URL"], data=form)) as r:
        return json.load(r)["access_token"]


class FGAClient:
    def __init__(self, token):
        self.token = token
        self.store = None

    def call(self, method, path, body=None):
        req = urllib.request.Request(FGA + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise SystemExit(f"OpenFGA {method} {path}: {e.code} {e.read()[:300]!r}")

    def use(self, name):
        stores = self.call("GET", "/stores?page_size=100")["stores"]
        self.store = next(s["id"] for s in stores if s["name"] == name)

    def write(self, writes=(), deletes=()):
        body = {}
        if writes:
            body["writes"] = {"tuple_keys": list(writes), "on_duplicate": "ignore"}
        if deletes:
            body["deletes"] = {"tuple_keys": list(deletes), "on_missing": "ignore"}
        return self.call("POST", f"/stores/{self.store}/write", body)

    def read(self, object_):
        return [t["key"] for t in self.call("POST", f"/stores/{self.store}/read", {"tuple_key": {"object": object_}}).get("tuples", [])]


results = []


# Pour une ressource cluster-wide, « kubectl auth can-i » envoie le namespace
# courant si on ne passe pas -A ; une vraie requête n'en porte pas.
def expect(name, wanted, args, user, groups=()):
    cmd = [*args, f"--as=oidc:{user}", *[f"--as-group=oidc:{g}" for g in groups]]
    r = kubectl(*cmd, check=False)
    out = (r.stdout + r.stderr).strip()
    if args[:2] == ("auth", "can-i"):
        # Un avertissement (ressource cluster-wide) peut précéder la réponse.
        got = "yes" in out.splitlines()
    else:
        got = r.returncode == 0
    results.append(got == wanted)
    detail = "" if got == wanted else "  ← " + (out.splitlines()[-1][:140] if out else "")
    print(f"  {'ok  ' if got == wanted else 'FAIL'} {name:52} attendu {'oui' if wanted else 'non'}{detail}")


def key(user, relation, object_, condition=None):
    k = {"user": user, "relation": relation, "object": object_}
    if condition:
        k["condition"] = condition
    return k


def main():
    env = deployment_env()
    cluster = "cluster:" + env.get("CLUSTER_NAME", "cluster")
    project_label = env.get("PROJECT_LABEL", "openfga.rebac.io/project")
    pf = subprocess.Popen(["kubectl", "-n", NS, "port-forward", "svc/openfga", f"{PORT}:8080"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tuples = []
    fga = None
    try:
        time.sleep(3)
        fga = FGAClient(access_token(env))
        fga.use(env.get("OPENFGA_STORE_NAME", "kubernetes"))
        node = kubectl("get", "nodes", "-o", "jsonpath={.items[0].metadata.name}").stdout
        now = dt.datetime.now(dt.timezone.utc)
        until = lambda s: {"name": "not_expired", "context": {"expires_at": (now + dt.timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%SZ")}}
        tuples = [
            key("group:test-ro#member", "viewer", cluster),
            key("group:test-proj-ed#member", "editor", "project:test-proj"),
            key("user:test-ivy", "editor", "namespace_selector:openfga-test=campaign"),
            key("user:test-dan", "editor", f"resource:{TARGET_NS}/apps/deployments"),
            key("user:test-dan2", "viewer", f"object:{TARGET_NS}/core/secrets/db-readonly"),
            key("user:test-erin", "viewer", "resource:_cluster/core/nodes"),
            key("user:test-fay", "viewer", "object_selector:team=billing"),
            key("group:test-ops#member", "admin", f"namespace:{SELECTOR_NS}"),
            key("user:test-gus", "editor", f"namespace:{SELECTOR_NS}", until(30)),
            key("user:test-hal", "editor", f"namespace:{SELECTOR_NS}", until(3600)),
        ]
        # Restes d'une exécution interrompue (une condition différente ferait échouer l'écriture).
        fga.write(deletes=[{k: t[k] for k in ("user", "relation", "object")} for t in tuples])
        fga.write(writes=tuples)
        kubectl("label", "ns", PROJECT_NS, f"{project_label}=test-proj", "--overwrite")
        kubectl("label", "ns", SELECTOR_NS, "openfga-test=campaign", "--overwrite")
        print(f"{len(tuples)} droits de test écrits, labels posés ; synchronisation…")
        time.sleep(6)

        ci = ("auth", "can-i")
        print("\naccès temporaires")
        expect("hal (expire dans 1 h)", True, (*ci, "delete", "pods", "-n", SELECTOR_NS), "test-hal")
        expect("gus avant expiration (30 s)", True, (*ci, "delete", "pods", "-n", SELECTOR_NS), "test-gus")
        expired_at = time.monotonic() + 30

        print("\nviewer du cluster (groupe OIDC)")
        expect(f"lit les pods de {TARGET_NS}", True, (*ci, "get", "pods", "-n", TARGET_NS), "test-alice", ["test-ro"])
        expect("liste les pods de tout le cluster", True, (*ci, "list", "pods", "-A"), "test-alice", ["test-ro"])
        expect("ne lit pas les Secrets", False, (*ci, "get", "secrets", "-n", TARGET_NS), "test-alice", ["test-ro"])
        expect("ne supprime pas de pod", False, (*ci, "delete", "pods", "-n", TARGET_NS), "test-alice", ["test-ro"])
        expect("sans le groupe : rien", False, (*ci, "get", "pods", "-n", TARGET_NS), "test-alice")
        expect(f"vrai kubectl get pods -n {TARGET_NS}", True, ("get", "pods", "-n", TARGET_NS), "test-alice", ["test-ro"])

        print(f"\nprojet par label ({project_label} sur {PROJECT_NS})")
        expect(f"exec dans {PROJECT_NS}", True, (*ci, "create", "pods/exec", "-n", PROJECT_NS), "test-bob", ["test-proj-ed"])
        expect(f"lit les Secrets de {PROJECT_NS}", True, (*ci, "get", "secrets", "-n", PROJECT_NS), "test-bob", ["test-proj-ed"])
        expect(f"pas d'exec dans {TARGET_NS}", False, (*ci, "create", "pods/exec", "-n", TARGET_NS), "test-bob", ["test-proj-ed"])
        expect("pas de RoleBinding (pas admin)", False, (*ci, "create", "rolebindings", "-n", PROJECT_NS), "test-bob", ["test-proj-ed"])

        print(f"\nnamespace_selector (openfga-test=campaign sur {SELECTOR_NS})")
        expect(f"patch deployments dans {SELECTOR_NS}", True, (*ci, "patch", "deployments", "-n", SELECTOR_NS), "test-ivy")
        expect(f"rien dans {TARGET_NS}", False, (*ci, "get", "pods", "-n", TARGET_NS), "test-ivy")

        print(f"\ntype de ressource (resource:{TARGET_NS}/apps/deployments)")
        expect("scale d'un deployment", True, (*ci, "update", "deployments/scale", "-n", TARGET_NS), "test-dan")
        expect("patch d'un deployment nommé", True, (*ci, "patch", "deployment/web", "-n", TARGET_NS), "test-dan")
        expect("pas les pods", False, (*ci, "get", "pods", "-n", TARGET_NS), "test-dan")
        expect(f"pas les deployments de {SELECTOR_NS}", False, (*ci, "get", "deployments", "-n", SELECTOR_NS), "test-dan")

        print(f"\nobjet nommé (object:{TARGET_NS}/core/secrets/db-readonly)")
        expect("lit ce Secret", True, (*ci, "get", "secret/db-readonly", "-n", TARGET_NS), "test-dan2")
        expect("pas un autre Secret", False, (*ci, "get", "secret/db-admin", "-n", TARGET_NS), "test-dan2")
        expect("pas la liste des Secrets", False, (*ci, "list", "secrets", "-n", TARGET_NS), "test-dan2")

        print("\nressource cluster-wide (resource:_cluster/core/nodes)")
        expect("liste les nœuds", True, (*ci, "list", "nodes", "-A"), "test-erin")
        expect(f"lit le nœud {node}", True, (*ci, "get", f"node/{node}", "-A"), "test-erin")
        expect("vrai kubectl get nodes", True, ("get", "nodes"), "test-erin")
        expect("pas les pods", False, (*ci, "list", "pods", "-A"), "test-erin")

        print("\nsélecteur de labels (object_selector:team=billing), vraies requêtes")
        expect("kubectl get pods -A -l team=billing", True, ("get", "pods", "-A", "-l", "team=billing"), "test-fay")
        expect(f"kubectl get pods -n {TARGET_NS} -l team=billing", True, ("get", "pods", "-n", TARGET_NS, "-l", "team=billing"), "test-fay")
        expect("kubectl get pods -A (sans filtre)", False, ("get", "pods", "-A"), "test-fay")
        expect("kubectl get pods -A -l team=ops", False, ("get", "pods", "-A", "-l", "team=ops"), "test-fay")
        expect("kubectl get secrets -A -l team=billing", False, ("get", "secrets", "-A", "-l", "team=billing"), "test-fay")

        print(f"\nadmin d'un namespace (groupe, {SELECTOR_NS})")
        expect("crée un RoleBinding", True, (*ci, "create", "rolebindings", "-n", SELECTOR_NS), "test-carol", ["test-ops"])
        expect("émet un jeton de compte de service", True, (*ci, "create", "serviceaccounts/token", "-n", SELECTOR_NS), "test-carol", ["test-ops"])
        expect("pas admin du cluster", False, (*ci, "delete", "nodes", "-A"), "test-carol", ["test-ops"])
        expect("ne crée pas de namespace", False, (*ci, "create", "namespaces", "-A"), "test-carol", ["test-ops"])
        expect("impersonate : jamais", False, (*ci, "impersonate", "users"), "test-carol", ["test-ops"])

        print("\naccès temporaire expiré")
        # Expiration, puis cache de l'apiserver (authorizedTTL 30 s).
        time.sleep(max(0, expired_at + 35 - time.monotonic()))
        expect("gus après expiration", False, (*ci, "delete", "pods", "-n", SELECTOR_NS), "test-gus")

        print("\nretrait du label de projet")
        kubectl("label", "ns", PROJECT_NS, f"{project_label}-")
        time.sleep(45)
        expect(f"bob perd {PROJECT_NS}", False, (*ci, "create", "pods/exec", "-n", PROJECT_NS), "test-bob", ["test-proj-ed"])
    finally:
        kubectl("label", "ns", PROJECT_NS, f"{project_label}-", check=False)
        kubectl("label", "ns", SELECTOR_NS, "openfga-test-", check=False)
        if fga and fga.store:
            fga.write(deletes=[{k: t[k] for k in ("user", "relation", "object")} for t in tuples])
            time.sleep(4)
            left = [t for o in (f"namespace:{PROJECT_NS}", f"namespace:{SELECTOR_NS}") for t in fga.read(o) if "test" in t["user"]]
            print(f"\nnettoyage : droits et labels de test retirés ; restes : {left or 'aucun'}")
        pf.terminate()

    print(f"\n{sum(results)}/{len(results)} cas conformes")
    sys.exit(0 if results and all(results) else 1)


main()
