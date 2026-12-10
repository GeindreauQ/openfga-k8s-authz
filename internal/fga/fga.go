// Package fga relie le webhook à un store OpenFGA.
package fga

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"
	"github.com/openfga/go-sdk/credentials"
	"github.com/openfga/language/pkg/go/transformer"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/authz"
)

type Options struct {
	APIURL string
	// Authentification auprès d'OpenFGA : jeton statique (clé pré-partagée)
	// ou jetons OAuth2 émis par l'IdP (authn.method: oidc).
	APIToken string
	OAuth    *ClientCredentials
	// Store utilisé, par identifiant ; vide : retrouvé par StoreName.
	StoreID   string
	StoreName string
	// DSL du modèle écrit dans un store qui n'en a pas encore, ou dont le
	// dernier modèle ne définit pas tout ce que le webhook utilise (store
	// d'une version précédente). Sinon, le modèle se modifie dans OpenFGA
	// (Explorer) : le webhook ne l'écrase pas et vérifie avec le dernier.
	Model string
}

type Client struct {
	sdk *client.OpenFgaClient
}

func New(opts Options) (*Client, error) {
	config := &client.ClientConfiguration{ApiUrl: opts.APIURL, StoreId: opts.StoreID}
	if opts.OAuth != nil {
		config.HTTPClient = &http.Client{Transport: opts.OAuth}
	} else if opts.APIToken != "" {
		config.Credentials = &credentials.Credentials{
			Method: credentials.CredentialsMethodApiToken,
			Config: &credentials.Config{ApiToken: opts.APIToken},
		}
	}
	sdk, err := client.NewSdkClient(config)
	if err != nil {
		return nil, err
	}
	return &Client{sdk: sdk}, nil
}

// Ensure retrouve (ou crée) le store, puis y écrit le modèle s'il n'en a
// aucun ou si le dernier ne couvre pas ce que le webhook utilise.
func (c *Client) Ensure(ctx context.Context, opts Options, log *slog.Logger) error {
	if opts.StoreID == "" {
		id, err := c.findStore(ctx, opts.StoreName)
		if err != nil {
			return err
		}
		if id == "" {
			created, err := c.sdk.CreateStore(ctx).Body(client.ClientCreateStoreRequest{Name: opts.StoreName}).Execute()
			if err != nil {
				return fmt.Errorf("create store %q: %w", opts.StoreName, err)
			}
			id = created.GetId()
			log.Info("store created", "name", opts.StoreName, "id", id)
		}
		if err := c.sdk.SetStoreId(id); err != nil {
			return err
		}
	}

	latest, err := c.sdk.ReadLatestAuthorizationModel(ctx).Execute()
	if err != nil {
		return fmt.Errorf("read latest model: %w", err)
	}
	if m := latest.AuthorizationModel; m != nil {
		missing := Missing(m.GetTypeDefinitions(), m.GetConditions())
		if len(missing) == 0 {
			log.Info("store ready", "store", c.StoreID(), "model", m.GetId())
			return nil
		}
		log.Warn("model lacks what the webhook uses, writing the bundled one", "model", m.GetId(), "missing", missing)
	}
	if opts.Model == "" {
		return fmt.Errorf("store %s has no authorization model", c.StoreID())
	}
	model, err := ParseModel(opts.Model)
	if err != nil {
		return err
	}
	written, err := c.sdk.WriteAuthorizationModel(ctx).Body(model).Execute()
	if err != nil {
		return fmt.Errorf("write model: %w", err)
	}
	log.Info("model written", "store", c.StoreID(), "model", written.GetAuthorizationModelId())
	return nil
}

func (c *Client) StoreID() string {
	id, _ := c.sdk.GetStoreId()
	return id
}

func (c *Client) findStore(ctx context.Context, name string) (string, error) {
	var token string
	for {
		opts := client.ClientListStoresOptions{Name: &name}
		if token != "" {
			opts.ContinuationToken = &token
		}
		resp, err := c.sdk.ListStores(ctx).Options(opts).Execute()
		if err != nil {
			return "", fmt.Errorf("list stores: %w", err)
		}
		for _, store := range resp.GetStores() {
			if store.GetName() == name {
				return store.GetId(), nil
			}
		}
		token = resp.GetContinuationToken()
		if token == "" {
			return "", nil
		}
	}
}

// Check implémente authz.Checker, avec le dernier modèle du store.
func (c *Client) Check(ctx context.Context, check authz.Check) (bool, error) {
	body := client.ClientCheckRequest{User: check.User, Relation: check.Relation, Object: check.Object}
	for _, t := range check.Contextual {
		body.ContextualTuples = append(body.ContextualTuples, client.ClientContextualTupleKey{
			User: t.User, Relation: t.Relation, Object: t.Object,
		})
	}
	// Heure de la décision, pour la condition not_expired (accès temporaires).
	now := map[string]any{"current_time": time.Now().UTC().Format(time.RFC3339)}
	body.Context = &now
	resp, err := c.sdk.Check(ctx).Body(body).Execute()
	if err != nil {
		return false, err
	}
	return resp.GetAllowed(), nil
}

// ParseModel convertit un modèle DSL en requête WriteAuthorizationModel.
func ParseModel(dsl string) (openfga.WriteAuthorizationModelRequest, error) {
	var model openfga.WriteAuthorizationModelRequest
	raw, err := transformer.TransformDSLToJSON(dsl)
	if err != nil {
		return model, fmt.Errorf("parse model: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), &model); err != nil {
		return model, fmt.Errorf("decode model: %w", err)
	}
	return model, nil
}

// Ce que le webhook et le réconciliateur utilisent : types, relations et
// condition. Un modèle modifié dans l'Explorer peut ajouter des types ou des
// relations, pas en retirer ceux-ci.
var required = map[string][]string{
	"auth_way":           nil,
	"user":               {"auth_way"},
	"group":              {"member", "seen_member", "auth_way"},
	"cluster":            {"can_read", "can_read_secrets", "can_write", "can_exec", "can_admin"},
	"project":            {"viewer"},
	"namespace_selector": {"viewer"},
	"namespace":          {"cluster", "project", "selector", "can_read", "can_read_secrets", "can_write", "can_exec", "can_admin"},
	"resource":           {"namespace", "cluster", "can_read", "can_read_secrets", "can_write", "can_exec", "can_admin"},
	"object":             {"resource", "can_read", "can_read_secrets", "can_write", "can_exec", "can_admin"},
	"object_selector":    {"can_read"},
}

const requiredCondition = "not_expired"

// Missing liste ce qu'un modèle ne définit pas parmi ce qu'utilise le webhook.
func Missing(types []openfga.TypeDefinition, conditions map[string]openfga.Condition) []string {
	defined := map[string]map[string]bool{}
	for _, t := range types {
		relations := map[string]bool{}
		for name := range t.GetRelations() {
			relations[name] = true
		}
		defined[t.GetType()] = relations
	}
	var missing []string
	for _, typ := range slices.Sorted(maps.Keys(required)) {
		relations, ok := defined[typ]
		if !ok {
			missing = append(missing, typ)
			continue
		}
		for _, rel := range required[typ] {
			if !relations[rel] {
				missing = append(missing, typ+"#"+rel)
			}
		}
	}
	if _, ok := conditions[requiredCondition]; !ok {
		missing = append(missing, "condition "+requiredCondition)
	}
	return missing
}

// Read lit les tuples qui correspondent au filtre (user ou relation vides :
// tous ; object peut se réduire au type, "namespace:", si user est donné).
func (c *Client) Read(ctx context.Context, user, relation, object string) ([]authz.Tuple, error) {
	var body client.ClientReadRequest
	if user != "" {
		body.User = &user
	}
	if relation != "" {
		body.Relation = &relation
	}
	body.Object = &object
	var out []authz.Tuple
	var token string
	for {
		opts := client.ClientReadOptions{}
		if token != "" {
			opts.ContinuationToken = &token
		}
		resp, err := c.sdk.Read(ctx).Body(body).Options(opts).Execute()
		if err != nil {
			return nil, fmt.Errorf("read %s %s %s: %w", user, relation, object, err)
		}
		for _, t := range resp.GetTuples() {
			k := t.GetKey()
			out = append(out, authz.Tuple{User: k.GetUser(), Relation: k.GetRelation(), Object: k.GetObject()})
		}
		token = resp.GetContinuationToken()
		if token == "" {
			return out, nil
		}
	}
}

// Apply écrit et supprime des tuples, par lots de 100 (limite d'OpenFGA),
// en ignorant ceux qui existent déjà ou ont déjà disparu.
func (c *Client) Apply(ctx context.Context, writes, deletes []authz.Tuple) error {
	const batch = 100
	for len(writes) > 0 || len(deletes) > 0 {
		var body client.ClientWriteRequest
		n := 0
		for ; n < batch && len(writes) > 0; n++ {
			t := writes[0]
			writes = writes[1:]
			body.Writes = append(body.Writes, client.ClientTupleKey{User: t.User, Relation: t.Relation, Object: t.Object})
		}
		for ; n < batch && len(deletes) > 0; n++ {
			t := deletes[0]
			deletes = deletes[1:]
			body.Deletes = append(body.Deletes, client.ClientTupleKeyWithoutCondition{User: t.User, Relation: t.Relation, Object: t.Object})
		}
		opts := client.ClientWriteOptions{Conflict: client.ClientWriteConflictOptions{
			OnDuplicateWrites: client.CLIENT_WRITE_REQUEST_ON_DUPLICATE_WRITES_IGNORE,
			OnMissingDeletes:  client.CLIENT_WRITE_REQUEST_ON_MISSING_DELETES_IGNORE,
		}}
		if _, err := c.sdk.Write(ctx).Body(body).Options(opts).Execute(); err != nil {
			return fmt.Errorf("write tuples: %w", err)
		}
	}
	return nil
}
