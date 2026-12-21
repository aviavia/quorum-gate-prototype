package rolepin

import (
	"encoding/json"
	"errors"
	"sort"
)

// GatedActions lists every AWS action the gate performs, sorted: each
// operation in Operations and the actions its approval also covers. These
// are the actions the organisation-wide rule takes away from everyone else.
func GatedActions() []string {
	seen := map[string]bool{}
	for op, spec := range ops {
		seen[op] = true
		for _, a := range spec.also {
			seen[a] = true
		}
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// OrgRule is the organisation-wide rule of setup step 3
// (the architecture): a service control policy that denies the
// gated actions to every principal in the accounts it is attached to,
// administrators included, except the gate's privileged role.
//
// The exception names the role in any account, because one rule serves
// every member account; it matches the role's exact name, with no
// wildcard after it. AWS's own service-linked roles are outside any such
// rule, which is why the neighbouring operations that would let AWS delete
// a backup are blocked separately.
func OrgRule(gateRoleName string) ([]byte, error) {
	if !roleRe.MatchString(gateRoleName) {
		return nil, errors.New("invalid role name")
	}
	return json.MarshalIndent(map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{{
			"Sid":      "OnlyTheGateRole",
			"Effect":   "Deny",
			"Action":   GatedActions(),
			"Resource": "*",
			"Condition": map[string]any{
				"ArnNotLike": map[string]string{"aws:PrincipalArn": "arn:aws:iam::*:role/" + gateRoleName},
			},
		}},
	}, "", "  ")
}
