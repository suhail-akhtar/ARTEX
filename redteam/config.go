// Package redteam holds the domain logic of the opt-in ARTEX Red module:
// rules of engagement (RoE), target scope matching, risk classification and
// the policy engine that decides whether a proposed adversary-emulation
// action may run.
//
// The module is off unless ARTEX_RED_TEAM=on. Its storage, HTTP routes and
// documentation live in separate files (db/red_team.go, server/red_team.go,
// docs/RED_TEAM.md) so the default ARTEX pentest profile is unchanged when the
// module is disabled.
//
// Author: Suhail Akhtar — Enhancement: opt-in authorized adversary-emulation control plane.
package redteam

import (
	"errors"
	"os"
	"strings"
)

const (
	// ModuleName identifies the optional module in API responses and logs.
	ModuleName = "artex-red"
	// EnvMode is the environment variable that enables the module.
	EnvMode = "ARTEX_RED_TEAM"

	// ModeOff is the default: no red-team API route is served.
	ModeOff = "off"
	// ModeOn enables the authenticated red-team API routes.
	ModeOn = "on"
)

// Config is the module switch read from the environment.
type Config struct {
	Mode    string `json:"mode"`
	Enabled bool   `json:"enabled"`
}

// FromEnv reads ARTEX_RED_TEAM. Empty and "off" keep the module disabled;
// "on" enables it; any other value is an error so a typo cannot silently turn
// an offensive module on (or leave an operator believing it is on).
func FromEnv() (Config, error) {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvMode))); v {
	case "", ModeOff:
		return Config{Mode: ModeOff, Enabled: false}, nil
	case ModeOn:
		return Config{Mode: ModeOn, Enabled: true}, nil
	default:
		return Config{}, errors.New(EnvMode + " must be off or on")
	}
}
