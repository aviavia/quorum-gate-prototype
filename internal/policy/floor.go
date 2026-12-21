package policy

import (
	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
)

// Four refusals no rules file can loosen (accepted 2026-12-20). They are
// checked here, in code, before the customer's rules are read. A rules
// file can only add to them.
//
//   - Never the only copy: a recovery point is not deleted unless at least
//     one other copy of its resource remains. What counts as remaining is
//     settled by the fact readers: complete, made by a backup plan, older
//     than a day and not about to expire.
//   - A vault only when empty.
//   - Never a key behind a backup vault: a key that any backup vault is
//     encrypted with is not disabled and not scheduled for deletion.
//     Either one makes every copy in that vault unreadable.
//   - Never a key behind a recovery point: the same for a key that any
//     recovery point is encrypted with. Copies of disks and databases are
//     encrypted with the key of the resource they came from, which need
//     not be any vault's key.
//
// A fact that is absent is a refusal, as everywhere.
const (
	FloorOnlyCopy   = "fixed:never-the-only-copy"
	FloorEmptyVault = "fixed:a-vault-only-when-empty"
	FloorVaultKey   = "fixed:never-a-key-behind-a-backup-vault"
	FloorCopyKey    = "fixed:never-a-key-behind-a-recovery-point"
)

// floor returns the name of the fixed refusal that applies to this action
// with these facts, or "" when none does.
func floor(a action.RawAction, f facts.Facts) string {
	num := func(name string) (int64, bool) {
		v, ok := f[name]
		if !ok {
			return 0, false
		}
		return facts.Number(name, v)
	}
	switch a.Operation {
	case "backup:DeleteRecoveryPoint":
		if others, ok := num("others_remaining"); !ok || others < 1 {
			return FloorOnlyCopy
		}
	case "backup:DeleteBackupVault":
		if held, ok := num("recovery_points_held"); !ok || held != 0 {
			return FloorEmptyVault
		}
	case "kms:DisableKey", action.OpScheduleKeyDeletion:
		if vaults, ok := num("backup_vaults_encrypted_with_it"); !ok || vaults != 0 {
			return FloorVaultKey
		}
		if points, ok := num("recovery_points_encrypted_with_it"); !ok || points != 0 {
			return FloorCopyKey
		}
	}
	return ""
}
