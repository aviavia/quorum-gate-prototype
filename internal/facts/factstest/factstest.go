// Package factstest gives tests a complete set of facts for a target, of
// the harmless kind: an old, expired copy with many others remaining, an
// empty vault, a plan whose resources another plan also backs up, a disabled
// key nothing uses. It is for tests only.
package factstest

import (
	"context"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
)

// Harmless returns every fact listed for the target's kind, with values
// under which the example rules allow the action. It returns nil for a
// target that has no fact list.
func Harmless(resourceARN string) facts.Facts {
	kind, ok := facts.KindOf(resourceARN)
	if !ok {
		return nil
	}
	f := facts.Facts{"requester_usual_hours": "yes", "requester_first_seen_days_ago": "400", "requests_by_requester_last_hour": "1",
		"gated_requests_in_account_last_24h": "2", "environment_tag": "dev"}
	var more map[string]string
	switch kind {
	case facts.RecoveryPoint:
		more = map[string]string{"resource_type": "EFS", "age_days": "97", "past_retention": "yes", "is_newest_for_resource": "no",
			"others_remaining": "30", "same_vault_deletions_last_24h": "1"}
	case facts.Vault:
		more = map[string]string{"recovery_points_held": "0", "plans_writing_to_it": "0", "locked": "no", "age_days": "200"}
	case facts.Plan:
		more = map[string]string{"resources_backed_up_last_30d": "4", "last_job_days_ago": "1", "resources_also_backed_up_by_another_plan": "4", "age_days": "300"}
	case facts.Key:
		more = map[string]string{"key_state": "Disabled", "backup_vaults_encrypted_with_it": "0", "recovery_points_encrypted_with_it": "0", "last_used_days_ago": "200", "age_days": "500"}
	}
	for k, v := range more {
		f[k] = v
	}
	return f
}

// Source reads Harmless facts for every action.
var Source facts.Source = facts.SourceFunc(func(_ context.Context, a action.RawAction) (facts.Facts, error) {
	return Harmless(a.ResourceARN), nil
})
