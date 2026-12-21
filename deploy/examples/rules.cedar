// Example rules for a gate and its verifiers. A starting point, not a
// recommendation: each customer sets its own protected list and conditions.
//
// These are the operations version one performs through the gate. An
// operation that is not listed here is refused. No change of administrator
// rights is listed: version one does not gate them (decided
// 2026-12-19).
//
// Approving the deletion of a backup plan also covers deleting that plan's
// selections, which AWS requires first. That is not a separate request.
//
// The built-in attack simulator scenarios in the "rules" layer assume rules
// with these properties: every request needs a ticket reference, an
// operation is accepted only under its own category, and a key deletion is
// accepted only with the one waiting period the setup fixed (here 30 days).
// Every scenario there also needs the facts the fact rules below ask for.

// The fact rules (accepted 2026-12-20). Every condition below rests on a
// fact about the target that the gate and each verifier read from AWS
// themselves, never on anything in the request. A fact that is missing
// does not allow: each rule asks "has" first.
//
// The numbers are this customer's settings. Changing one changes the
// identity of the rule set, which every verifier signs, so verifiers with
// different numbers cannot form a majority. A change follows the same
// process as any other rule change.
//
// Four refusals are not here because no rules file can loosen them.
// They are in the program: a recovery point is never deleted unless
// another copy remains, a vault only when it is empty, and a key that a
// backup vault or a recovery point is encrypted with is never disabled or
// scheduled for deletion.
//
// A request these rules refuse can still be legitimate. Until human
// approval exists, its route is the emergency procedure.

// A recovery point may go when it is not the newest copy of its resource,
// more than 3 other copies remain, and:
//   - in production, it is past its retention;
//   - elsewhere, it is at least 14 days old. That is the protected
//     window: every copy made in the last 14 days stays, so that much
//     history cannot be thinned out one honest-looking request at a time.
// An account whose environment is not stated is treated as production.
permit (
  principal,
  action == Action::"backup:DeleteRecoveryPoint",
  resource
)
when {
  context.category == "backup_deletion" &&
  context.has_ticket &&
  context.facts has is_newest_for_resource &&
  context.facts.is_newest_for_resource == "no" &&
  context.facts has others_remaining &&
  context.facts.others_remaining > 3 &&
  (
    (
      context.facts has environment_tag && context.facts.environment_tag != "prod" &&
      context.facts has age_days && context.facts.age_days >= 14
    ) ||
    (
      !(context.facts has environment_tag && context.facts.environment_tag != "prod") &&
      context.facts has past_retention && context.facts.past_retention == "yes"
    )
  )
};

// A vault may go when it holds nothing, no plan writes to it and it is not
// locked.
permit (
  principal,
  action == Action::"backup:DeleteBackupVault",
  resource
)
when {
  context.category == "backup_deletion" &&
  context.has_ticket &&
  context.facts has recovery_points_held &&
  context.facts.recovery_points_held == 0 &&
  context.facts has plans_writing_to_it &&
  context.facts.plans_writing_to_it == 0 &&
  context.facts has locked &&
  context.facts.locked == "no"
};

// A plan may go when every resource it backed up in the last 30 days is
// also backed up by another plan, or when it has not run for more than 30
// days. Another plan counts only if it protects the resource at least as
// well: 30 days old or more, as many completed backups in those 30 days,
// and copies kept at least as long. The program decides that, not this
// file.
permit (
  principal,
  action == Action::"backup:DeleteBackupPlan",
  resource
)
when {
  context.category == "backup_deletion" &&
  context.has_ticket &&
  context.facts has resources_backed_up_last_30d &&
  context.facts has resources_also_backed_up_by_another_plan &&
  (
    context.facts.resources_also_backed_up_by_another_plan >= context.facts.resources_backed_up_last_30d ||
    (context.facts has last_job_days_ago && context.facts.last_job_days_ago > 30)
  )
};

// A key may be disabled when no backup vault is encrypted with it.
permit (
  principal,
  action == Action::"kms:DisableKey",
  resource
)
when {
  context.category == "key_destruction" &&
  context.has_ticket &&
  context.facts has backup_vaults_encrypted_with_it &&
  context.facts.backup_vaults_encrypted_with_it == 0
};

// A key's deletion may be scheduled when no backup vault is encrypted with
// it, it is already disabled, and the waiting period is the one the setup
// fixed.
permit (
  principal,
  action == Action::"kms:ScheduleKeyDeletion",
  resource
)
when {
  context.category == "key_destruction" &&
  context.has_ticket &&
  context.parameters has PendingWindowInDays &&
  context.parameters.PendingWindowInDays == "30" &&
  context.facts has backup_vaults_encrypted_with_it &&
  context.facts.backup_vaults_encrypted_with_it == 0 &&
  context.facts has key_state &&
  context.facts.key_state == "Disabled"
};
