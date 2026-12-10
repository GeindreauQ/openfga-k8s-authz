// Package authz traduit les SubjectAccessReview de kube-apiserver en Check
// OpenFGA.
package authz

// Sous-ensemble de authorization.k8s.io SubjectAccessReview, en v1 comme en
// v1beta1 : les deux versions ne diffèrent que par le nom du champ des
// groupes (groups en v1, group en v1beta1).
type SubjectAccessReview struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Spec       ReviewSpec `json:"spec"`
	Status     *Status    `json:"status,omitempty"`
}

type ReviewSpec struct {
	ResourceAttributes    *ResourceAttributes    `json:"resourceAttributes,omitempty"`
	NonResourceAttributes *NonResourceAttributes `json:"nonResourceAttributes,omitempty"`
	User                  string                 `json:"user,omitempty"`
	Groups                []string               `json:"groups,omitempty"`
	GroupV1beta1          []string               `json:"group,omitempty"`
	UID                   string                 `json:"uid,omitempty"`
}

type ResourceAttributes struct {
	Namespace   string `json:"namespace,omitempty"`
	Verb        string `json:"verb,omitempty"`
	Group       string `json:"group,omitempty"`
	Version     string `json:"version,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Subresource string `json:"subresource,omitempty"`
	Name        string `json:"name,omitempty"`
	// Sélecteur de labels d'un list ou d'un watch (AuthorizeWithSelectors,
	// Kubernetes 1.34+).
	LabelSelector *LabelSelectorAttributes `json:"labelSelector,omitempty"`
}

type LabelSelectorAttributes struct {
	RawSelector  string                     `json:"rawSelector,omitempty"`
	Requirements []LabelSelectorRequirement `json:"requirements,omitempty"`
}

// Critère déjà analysé par l'apiserver : « team=a » arrive en In [a].
type LabelSelectorRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

type NonResourceAttributes struct {
	Path string `json:"path,omitempty"`
	Verb string `json:"verb,omitempty"`
}

type Status struct {
	Allowed         bool   `json:"allowed"`
	Denied          bool   `json:"denied,omitempty"`
	Reason          string `json:"reason,omitempty"`
	EvaluationError string `json:"evaluationError,omitempty"`
}

// AllGroups renvoie les groupes, quelle que soit la version de la requête.
func (s ReviewSpec) AllGroups() []string {
	if len(s.Groups) > 0 {
		return s.Groups
	}
	return s.GroupV1beta1
}
