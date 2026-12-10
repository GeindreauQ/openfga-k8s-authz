package authz

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// Checker pose un Check à OpenFGA.
type Checker interface {
	Check(ctx context.Context, check Check) (bool, error)
}

// Handler répond aux SubjectAccessReview de kube-apiserver
// (--authorization-webhook-config-file).
//
// Il n'ajoute que des droits : un Check positif autorise, tout le reste
// (Check négatif, requête non traitée, erreur) est un « pas d'avis », jamais
// un refus. Placé après RBAC, il ne peut donc rien retirer, et une panne
// d'OpenFGA ramène au seul RBAC.
type Handler struct {
	Config  Config
	Checker Checker
	Timeout time.Duration
	Log     *slog.Logger
	// Optionnel : reçoit l'utilisateur et les groupes de chaque requête
	// (inventaire des identités), sans bloquer.
	Observer interface {
		Observe(user string, groups []string)
	}
}

const maxBody = 1 << 20

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var review SubjectAccessReview
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&review); err != nil {
		http.Error(w, "invalid SubjectAccessReview: "+err.Error(), http.StatusBadRequest)
		return
	}
	if review.Kind != "SubjectAccessReview" {
		http.Error(w, "expected a SubjectAccessReview", http.StatusBadRequest)
		return
	}

	review.Status = h.decide(r.Context(), review.Spec)
	review.Spec = ReviewSpec{}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(review)
}

func (h *Handler) decide(ctx context.Context, spec ReviewSpec) *Status {
	if h.Observer != nil {
		h.Observer.Observe(spec.User, spec.AllGroups())
	}
	plan, skipped := h.Config.Translate(spec)
	if skipped != "" {
		return &Status{Reason: "openfga: " + skipped}
	}
	ctx, cancel := context.WithTimeout(ctx, h.Timeout)
	defer cancel()
	allowed, reason, err := plan.Evaluate(ctx, h.Checker)
	switch {
	case allowed:
		h.Log.Info("allowed", "check", reason, "user", spec.User)
		return &Status{Allowed: true, Reason: "openfga: " + reason}
	case err != nil:
		h.Log.Warn("check failed", "check", plan.Check.String(), "error", err)
		return &Status{Reason: "openfga: check failed", EvaluationError: err.Error()}
	default:
		h.Log.Debug("no relation", "check", plan.Check.String())
		return &Status{Reason: "openfga: no relation " + plan.Check.String()}
	}
}

// Evaluate pose le Check principal puis, s'il est négatif, les alternatives
// par sélecteur (list / watch filtré par label) : une alternative dont tous
// les Check sont positifs suffit. reason décrit ce qui a autorisé. Une
// erreur du Check principal arrête tout ; celle d'une alternative l'écarte.
func (p Plan) Evaluate(ctx context.Context, checker Checker) (allowed bool, reason string, err error) {
	ok, err := checker.Check(ctx, p.Check)
	if err != nil || ok {
		return ok, p.Check.String(), err
	}
alternatives:
	for _, alternative := range p.Selectors {
		var reasons []string
		for _, c := range alternative {
			ok, err := checker.Check(ctx, c)
			if err != nil || !ok {
				continue alternatives
			}
			reasons = append(reasons, c.String())
		}
		if len(reasons) > 0 {
			return true, strings.Join(reasons, ", "), nil
		}
	}
	return false, "", nil
}
