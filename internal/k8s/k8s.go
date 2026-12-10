// Package k8s lit et suit des listes d'objets (namespaces, comptes de
// service) depuis un pod, avec le jeton de son compte de service.
// Volontairement minimal : pas de client-go pour list et watch.
package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// ErrGone : la version de départ du watch est trop ancienne, il faut relister.
var ErrGone = errors.New("resource version too old")

// Object : ce que le webhook retient d'un objet Kubernetes.
type Object struct {
	Namespace string // vide pour un objet cluster-wide
	Name      string
	Labels    map[string]string
}

// Namespace est un Object cluster-wide.
type Namespace = Object

// Chemins des listes suivies.
const (
	NamespacesPath      = "/api/v1/namespaces"
	ServiceAccountsPath = "/api/v1/serviceaccounts"
)

type Client struct {
	base      string
	http      *http.Client
	tokenFile string
}

// InCluster configure le client depuis l'environnement d'un pod.
func InCluster() (*Client, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not running in a cluster (KUBERNETES_SERVICE_HOST unset)")
	}
	ca, err := os.ReadFile(serviceAccountDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("no certificate in the service account CA")
	}
	return New("https://"+net.JoinHostPort(host, port), serviceAccountDir+"/token",
		&http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}), nil
}

// New crée un client vers base ; le jeton est relu à chaque requête (jeton
// projeté, renouvelé par le kubelet). tokenFile vide : sans authentification.
func New(base, tokenFile string, transport http.RoundTripper) *Client {
	return &Client{base: strings.TrimSuffix(base, "/"), tokenFile: tokenFile, http: &http.Client{Transport: transport}}
}

type rawObject struct {
	Metadata struct {
		Namespace       string            `json:"namespace"`
		Name            string            `json:"name"`
		Labels          map[string]string `json:"labels"`
		ResourceVersion string            `json:"resourceVersion"`
	} `json:"metadata"`
}

func (c *Client) ListNamespaces(ctx context.Context) ([]Namespace, string, error) {
	return c.List(ctx, NamespacesPath)
}

func (c *Client) WatchNamespaces(ctx context.Context, rv string, changed func()) (string, error) {
	return c.Watch(ctx, NamespacesPath, rv, changed)
}

func (c *Client) ListServiceAccounts(ctx context.Context) ([]Object, string, error) {
	return c.List(ctx, ServiceAccountsPath)
}

func (c *Client) WatchServiceAccounts(ctx context.Context, rv string, changed func()) (string, error) {
	return c.Watch(ctx, ServiceAccountsPath, rv, changed)
}

// List renvoie tous les objets de path (/api/v1/namespaces…) et la version
// de la liste (point de départ d'un watch).
func (c *Client) List(ctx context.Context, path string) ([]Object, string, error) {
	var out []Object
	cont := ""
	for {
		q := url.Values{"limit": {"500"}}
		if cont != "" {
			q.Set("continue", cont)
		}
		var list struct {
			Metadata struct {
				ResourceVersion string `json:"resourceVersion"`
				Continue        string `json:"continue"`
			} `json:"metadata"`
			Items []rawObject `json:"items"`
		}
		resp, err := c.get(ctx, path+"?"+q.Encode())
		if err != nil {
			return nil, "", err
		}
		err = json.NewDecoder(resp.Body).Decode(&list)
		resp.Body.Close()
		if err != nil {
			return nil, "", fmt.Errorf("decode %s: %w", path, err)
		}
		for _, item := range list.Items {
			m := item.Metadata
			out = append(out, Object{Namespace: m.Namespace, Name: m.Name, Labels: m.Labels})
		}
		if list.Metadata.Continue == "" {
			return out, list.Metadata.ResourceVersion, nil
		}
		cont = list.Metadata.Continue
	}
}

// Watch suit path depuis rv et appelle changed à chaque ajout, modification
// ou suppression. Il rend la main à la fin du watch (délai côté serveur,
// coupure) avec la dernière version vue, ou ErrGone.
func (c *Client) Watch(ctx context.Context, path, rv string, changed func()) (string, error) {
	q := url.Values{
		"watch":               {"true"},
		"resourceVersion":     {rv},
		"allowWatchBookmarks": {"true"},
		"timeoutSeconds":      {"600"},
	}
	resp, err := c.get(ctx, path+"?"+q.Encode())
	if err != nil {
		return rv, err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	for {
		var event struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := dec.Decode(&event); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return rv, nil
			}
			return rv, fmt.Errorf("watch %s: %w", path, err)
		}
		if event.Type == "ERROR" {
			var status struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(event.Object, &status)
			if status.Code == http.StatusGone {
				return rv, ErrGone
			}
			return rv, fmt.Errorf("watch %s: %s", path, status.Message)
		}
		var obj rawObject
		if err := json.Unmarshal(event.Object, &obj); err == nil && obj.Metadata.ResourceVersion != "" {
			rv = obj.Metadata.ResourceVersion
		}
		if event.Type != "BOOKMARK" {
			changed()
		}
	}
}

func (c *Client) get(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.tokenFile != "" {
		token, err := os.ReadFile(c.tokenFile)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusGone {
		resp.Body.Close()
		return nil, ErrGone
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
	}
	return resp, nil
}
