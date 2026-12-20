package intercept

import "slices"

// PlatformActionTools are the platform tools whose effect reaches past the
// conversation or task that calls them: spawn_task starts a new engagement
// against a target the agent chose, and delete_assets_by_host removes assets
// from the library every task shares, with no undo. Target content an agent
// reads can ask for either, so each call waits for an operator. The approval
// comes from the built-in ask rules seeded in db ("[built-in] Platform action:
// ..."), on the same path as the persistence tools: Turbo and user allow rules
// cannot skip it, and a matching deny rule still wins.
var PlatformActionTools = []string{"spawn_task", "delete_assets_by_host"}

// IsPlatformActionTool reports whether name is one of PlatformActionTools.
func IsPlatformActionTool(name string) bool {
	return slices.Contains(PlatformActionTools, name)
}

// MatchPlatformAction decides a call of a platform action tool from the loaded
// rules, with the contract of MatchPersistence.
func (i *Interceptor) MatchPlatformAction(toolName string, input []byte) (Decision, bool) {
	if !IsPlatformActionTool(toolName) {
		return Decision{}, false
	}
	return i.matchBuiltinHumanApproval(toolName, input)
}
