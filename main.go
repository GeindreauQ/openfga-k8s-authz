// openfga-k8s-authz : webhook d'autorisation de kube-apiserver adossé à
// OpenFGA. Voir README.md.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/authz"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/fga"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/inventory"
	"github.com/GeindreauQ/openfga-k8s-authz/internal/k8s"
	"github.com/GeindreauQ/openfga-k8s-authz/model"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel()}))
	if err := run(log); err != nil {
		log.Error("exiting", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	opts := fga.Options{
		APIURL:    env("OPENFGA_API_URL", "http://openfga:8080"),
		APIToken:  os.Getenv("OPENFGA_API_TOKEN"),
		StoreID:   os.Getenv("OPENFGA_STORE_ID"),
		StoreName: env("OPENFGA_STORE_NAME", "kubernetes"),
		Model:     model.Default,
	}
	if tokenURL := os.Getenv("OIDC_TOKEN_URL"); tokenURL != "" {
		opts.OAuth = &fga.ClientCredentials{
			TokenURL:     tokenURL,
			ClientID:     os.Getenv("OIDC_CLIENT_ID"),
			ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
			Username:     os.Getenv("OIDC_USERNAME"),
			Password:     os.Getenv("OIDC_PASSWORD"),
			Scope:        os.Getenv("OIDC_SCOPE"),
		}
	}
	if path := os.Getenv("MODEL_FILE"); path != "" {
		dsl, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		opts.Model = string(dsl)
	}
	if _, err := fga.ParseModel(opts.Model); err != nil {
		return err
	}
	client, err := fga.New(opts)
	if err != nil {
		return err
	}
	timeout, err := time.ParseDuration(env("CHECK_TIMEOUT", "2s"))
	if err != nil {
		return err
	}
	config := authz.Config{
		UserPrefix:  env("USER_PREFIX", "oidc:"),
		GroupPrefix: env("GROUP_PREFIX", "oidc:"),
		Cluster:     env("CLUSTER_NAME", "cluster"),
	}
	syncers, err := inventorySync(client, config.Cluster, log)
	if err != nil {
		return err
	}
	var observer *inventory.Observer
	if flag("RECORD_IDENTITIES", true) {
		observer = inventory.NewObserver(config, client, log)
		syncers = append(syncers, observer.Run)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Le store est résolu en tâche de fond : tant qu'il ne l'est pas, le pod
	// n'est pas prêt et /authorize n'a pas d'avis.
	var ready atomic.Bool
	go func() {
		for delay := time.Second; ; delay = min(2*delay, time.Minute) {
			err := client.Ensure(ctx, opts, log)
			if err == nil {
				ready.Store(true)
				for _, run := range syncers {
					go run(ctx)
				}
				return
			}
			log.Warn("OpenFGA not ready", "error", err, "retry_in", delay.String())
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}()

	handler := &authz.Handler{Config: config, Checker: client, Timeout: timeout, Log: log}
	if observer != nil {
		handler.Observer = observer
	}
	mux := http.NewServeMux()
	mux.Handle("POST /authorize", notReady(&ready, handler))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "OpenFGA store not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	server := &http.Server{
		Addr:              env("ADDR", ":8443"),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	certFile, keyFile := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
	if certFile != "" {
		certs := &certReloader{certFile: certFile, keyFile: keyFile}
		if _, err := certs.get(nil); err != nil {
			return err
		}
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.get}
	}

	errs := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", server.Addr, "tls", certFile != "")
		if certFile != "" {
			errs <- server.ListenAndServeTLS("", "")
		} else {
			errs <- server.ListenAndServe()
		}
	}()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// inventorySync prépare la recopie du cluster dans OpenFGA, dans le cluster
// seulement : namespaces (SYNC_NAMESPACES) et comptes de service
// (SYNC_SERVICE_ACCOUNTS).
func inventorySync(store inventory.Store, cluster string, log *slog.Logger) ([]func(context.Context), error) {
	namespaces, accounts := flag("SYNC_NAMESPACES", false), flag("SYNC_SERVICE_ACCOUNTS", false)
	if !namespaces && !accounts {
		return nil, nil
	}
	source, err := k8s.InCluster()
	if err != nil {
		return nil, err
	}
	resync, err := time.ParseDuration(env("SYNC_INTERVAL", "10m"))
	if err != nil {
		return nil, err
	}
	var runs []func(context.Context)
	if namespaces {
		var labels []string
		for _, l := range strings.Split(os.Getenv("SELECTOR_LABELS"), ",") {
			if l = strings.TrimSpace(l); l != "" {
				labels = append(labels, l)
			}
		}
		runs = append(runs, (&inventory.Reconciler{
			Source:         source,
			Store:          store,
			Cluster:        cluster,
			ProjectLabel:   env("PROJECT_LABEL", inventory.DefaultProjectLabel),
			SelectorLabels: labels,
			Resync:         resync,
			Log:            log,
		}).Run)
	}
	if accounts {
		runs = append(runs, (&inventory.ServiceAccounts{Source: source, Store: store, Resync: resync, Log: log}).Run)
	}
	return runs, nil
}

func flag(key string, fallback bool) bool {
	if v, err := strconv.ParseBool(os.Getenv(key)); err == nil {
		return v
	}
	return fallback
}

// notReady répond « pas d'avis » tant que le store n'est pas résolu.
func notReady(ready *atomic.Bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ready.Load() {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "OpenFGA store not ready", http.StatusServiceUnavailable)
	})
}

// certReloader relit le certificat quand le fichier change (renouvellement
// par cert-manager, sans redémarrer le pod).
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	modTime           time.Time
}

func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, err := os.Stat(c.certFile)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	if c.cert == nil || info.ModTime().After(c.modTime) {
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			if c.cert != nil {
				return c.cert, nil
			}
			return nil, err
		}
		c.cert, c.modTime = &cert, info.ModTime()
	}
	return c.cert, nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func logLevel() slog.Level {
	if debug, _ := strconv.ParseBool(os.Getenv("DEBUG")); debug {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}
