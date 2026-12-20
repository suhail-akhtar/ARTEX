package server

import (
	"log"
	"strconv"
	"strings"
)

// The assistant is the built-in Auto agent: the one conversation partner that
// operates the platform from chat. This file holds its limits; the state digest,
// page context and risk-classed tools live beside it (assistant_*.go).

const (
	assistantAgentKey = "auto"

	// assistantDefaultMaxTurns bounds one assistant turn to this many model
	// steps. Auto used to run unbounded (max_turns 0), and every step replays
	// the whole conversation.
	assistantDefaultMaxTurns = 25

	// assistantTurnTokenCapKey is the settings key of the per-turn token cap of
	// the assistant: input plus output tokens of every model call of one turn.
	// Missing = assistantDefaultTurnTokenCap; 0 = no cap.
	assistantTurnTokenCapKey     = "assistant_turn_token_cap"
	assistantDefaultTurnTokenCap = 400_000
)

// assistantTurnTokenCap is the ChatAgent turn-cap resolver: the assistant gets
// the configured cap, every other chat agent none.
func (s *Server) assistantTurnTokenCap(agentKey string) int {
	if agentKey != assistantAgentKey || s.m.pg == nil {
		return 0
	}
	v, ok, err := s.m.pg.GetSetting(assistantTurnTokenCapKey)
	if err != nil || !ok {
		return assistantDefaultTurnTokenCap
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return assistantDefaultTurnTokenCap
	}
	return n
}

// seedAssistantTurnLimit gives the assistant a default step budget ONCE
// (guarded by a settings flag). Only an unbounded row is changed, so a limit the
// operator already chose stays, and setting 0 again later is respected.
func (s *Server) seedAssistantTurnLimit() {
	const flag = "assistant_turn_limit_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE agents SET max_turns=$1 WHERE key=$2 AND max_turns=0`, assistantDefaultMaxTurns, assistantAgentKey); err != nil {
		log.Printf("[assistant] default turn limit failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
