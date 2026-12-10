package inventory

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/GeindreauQ/openfga-k8s-authz/internal/k8s"
)

type listFunc func(ctx context.Context) ([]k8s.Object, string, error)
type watchFunc func(ctx context.Context, rv string, changed func()) (string, error)

// follow appelle reconcile au démarrage, à chaque changement de la liste
// suivie (regroupés sur une seconde) et toutes les resync, jusqu'à l'arrêt
// du contexte. Les échecs sont retentés avec un délai croissant.
func follow(ctx context.Context, what string, list listFunc, watch watchFunc, reconcile func(context.Context) error, resync time.Duration, log *slog.Logger) {
	dirty := make(chan struct{}, 1)
	mark := func() {
		select {
		case dirty <- struct{}{}:
		default:
		}
	}
	go watchLoop(ctx, what, list, watch, mark, log)

	mark()
	ticker := time.NewTicker(resync)
	defer ticker.Stop()
	retry := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-dirty:
			// Regroupe une rafale (création d'un objet puis de ses labels).
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
		if err := reconcile(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("sync failed", "what", what, "error", err, "retry_in", retry.String())
			time.AfterFunc(retry, mark)
			retry = min(2*retry, time.Minute)
			continue
		}
		retry = time.Second
	}
}

func watchLoop(ctx context.Context, what string, list listFunc, watch watchFunc, changed func(), log *slog.Logger) {
	rv := ""
	delay := time.Second
	for ctx.Err() == nil {
		if rv == "" {
			_, version, err := list(ctx)
			if err != nil {
				log.Warn("list failed", "what", what, "error", err, "retry_in", delay.String())
				sleep(ctx, delay)
				delay = min(2*delay, time.Minute)
				continue
			}
			rv = version
		}
		next, err := watch(ctx, rv, changed)
		switch {
		case errors.Is(err, k8s.ErrGone):
			// Trop ancien : on repart d'une liste, et d'une réconciliation.
			rv = ""
			changed()
		case err != nil:
			log.Warn("watch failed", "what", what, "error", err, "retry_in", delay.String())
			sleep(ctx, delay)
			delay = min(2*delay, time.Minute)
		default:
			rv = next
			delay = time.Second
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
