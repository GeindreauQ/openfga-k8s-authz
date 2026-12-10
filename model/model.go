// Package model embarque le modèle par défaut (kubernetes.fga).
package model

import _ "embed"

//go:embed kubernetes.fga
var Default string
