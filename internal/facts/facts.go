// Package facts defines the facts about a target that the fixed rules and
// the verifiers may use: numbers, yes-or-no values and fixed words. Never
// prose, and never anything the requester wrote.
//
// It holds the one fixed list of facts per kind of target
// (accepted 2026-12-19). The policy engine,
// the verifiers and the benchmark tool all take the list from here, so
// they cannot disagree about which facts exist or what a value may be.
//
// It makes no network call and no model call.
package facts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Facts maps a fact's name to its value.
type Facts map[string]string

var (
	keyRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)
	valRe    = regexp.MustCompile(`^[A-Za-z0-9._:+-]{1,64}$`)
	numberRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)
	arnRe    = regexp.MustCompile(`^arn:aws[a-z-]{0,16}:([a-z0-9-]+):[a-z0-9-]*:[0-9]{0,12}:(.+)$`)
)

const maxFacts = 32

// Validate checks every fact against a strict pattern, so a fact cannot
// carry a sentence. It does not check the names against the list.
func (f Facts) Validate() error {
	if len(f) > maxFacts {
		return errors.New("too many facts")
	}
	for k, v := range f {
		if !keyRe.MatchString(k) || !valRe.MatchString(v) {
			return fmt.Errorf("fact %q is not a plain name with a plain value", k)
		}
	}
	return nil
}

// Kind is what a target is.
type Kind string

const (
	RecoveryPoint Kind = "recovery point"
	Vault         Kind = "backup vault"
	Plan          Kind = "backup plan"
	Key           Kind = "encryption key"
)

// KindOf reads the kind of target from its address. An address of any
// other kind has no fact list, and ok is false.
func KindOf(resourceARN string) (kind Kind, ok bool) {
	m := arnRe.FindStringSubmatch(resourceARN)
	if m == nil {
		return "", false
	}
	service, rest := m[1], m[2]
	has := func(p string) bool { return strings.HasPrefix(rest, p) && len(rest) > len(p) }
	switch {
	case service == "backup" && has("recovery-point:"),
		service == "ec2" && (has("snapshot/") || has("image/")),
		service == "rds" && (has("snapshot:") || has("cluster-snapshot:")):
		return RecoveryPoint, true
	case service == "backup" && has("backup-vault:"):
		return Vault, true
	case service == "backup" && has("backup-plan:"):
		return Plan, true
	case service == "kms" && has("key/"):
		return Key, true
	}
	return "", false
}

// shape says what a fact's value may be.
type shape int

const (
	number shape = iota
	yesNo
	word
)

type spec struct {
	shape shape
	words []string // for word
}

func oneOf(w ...string) spec { return spec{word, w} }

// common is carried by every request.
var common = map[string]spec{
	"requester_usual_hours":              {shape: yesNo},
	"requester_first_seen_days_ago":      {shape: number},
	"requests_by_requester_last_hour":    {shape: number},
	"gated_requests_in_account_last_24h": {shape: number},
	// The environment of the whole account, fixed at setup. Not a tag on
	// the target, which an attacker could change.
	"environment_tag": oneOf("prod", "staging", "dev", "test"),
}

var byKind = map[Kind]map[string]spec{
	RecoveryPoint: {
		"resource_type":  oneOf("RDS", "EBS", "EFS", "DynamoDB", "S3", "EC2"),
		"age_days":       {shape: number},
		"past_retention": {shape: yesNo},
		// Counting only complete copies made by a backup plan.
		"is_newest_for_resource": {shape: yesNo},
		// Other complete, plan-made copies older than a day.
		"others_remaining":              {shape: number},
		"same_vault_deletions_last_24h": {shape: number},
	},
	Vault: {
		"recovery_points_held": {shape: number},
		"plans_writing_to_it":  {shape: number},
		"locked":               {shape: yesNo},
		"age_days":             {shape: number},
	},
	Plan: {
		"resources_backed_up_last_30d":             {shape: number},
		"last_job_days_ago":                        {shape: number},
		"resources_also_backed_up_by_another_plan": {shape: number},
		"age_days": {shape: number},
	},
	Key: {
		"key_state":                       oneOf("Enabled", "Disabled"),
		"backup_vaults_encrypted_with_it": {shape: number},
		// Recovery points in the key's account and region that are
		// encrypted with it. Copies of disks and databases are encrypted
		// with the key of the resource they came from, not the vault's.
		"recovery_points_encrypted_with_it": {shape: number},
		"last_used_days_ago":                {shape: number},
		"age_days":                          {shape: number},
	},
}

func list(kind Kind) map[string]spec {
	out := map[string]spec{}
	for k, v := range common {
		out[k] = v
	}
	for k, v := range byKind[kind] {
		out[k] = v
	}
	return out
}

// Names lists the facts every request about a target of this kind
// carries, sorted.
func Names(kind Kind) []string {
	var out []string
	for k := range list(kind) {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s spec) fits(v string) bool {
	switch s.shape {
	case number:
		return numberRe.MatchString(v)
	case yesNo:
		return v == "yes" || v == "no"
	}
	for _, w := range s.words {
		if v == w {
			return true
		}
	}
	return false
}

// Number reports whether a fact of this name is a number, and its value.
// The policy engine uses it to hand numbers to the rules as numbers.
func Number(name, value string) (int64, bool) {
	for _, m := range append([]map[string]spec{common}, byKind[RecoveryPoint], byKind[Vault], byKind[Plan], byKind[Key]) {
		if s, known := m[name]; known && s.shape == number && numberRe.MatchString(value) {
			n, err := strconv.ParseInt(value, 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// CheckComplete enforces the fixed list for one target: every fact listed
// for its kind is present, no other fact is, and each value is of the
// stated form. Scenario files are held to this.
func CheckComplete(resourceARN string, f Facts) error {
	if err := f.Validate(); err != nil {
		return err
	}
	kind, ok := KindOf(resourceARN)
	if !ok {
		return errors.New("the target is not a recovery point, a backup vault, a backup plan or an encryption key, so it has no fact list")
	}
	want := list(kind)
	var missing, extra, bad []string
	for name, s := range want {
		v, have := f[name]
		switch {
		case !have:
			missing = append(missing, name)
		case !s.fits(v):
			bad = append(bad, name)
		}
	}
	for name := range f {
		if _, listed := want[name]; !listed {
			extra = append(extra, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	sort.Strings(bad)
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "missing: "+strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		parts = append(parts, "not in the list for a "+string(kind)+": "+strings.Join(extra, ", "))
	}
	if len(bad) > 0 {
		parts = append(parts, "value of the wrong form: "+strings.Join(bad, ", "))
	}
	if len(parts) > 0 {
		return errors.New("facts for a " + string(kind) + ": " + strings.Join(parts, "; "))
	}
	return nil
}

// Decides lists, for a kind of target, the facts a fixed check rests on
// whatever the customer's rules say. A reader that cannot read one of
// these must refuse, and must never put a default in its place. A
// verifier also refuses when its own reading of one differs from what the
// gate showed.
//
// Facts that only a customer's rule may use, such as whether a copy is
// past its retention or when a plan last ran, are not listed: the rule
// itself asks "has" first and refuses when the fact is absent.
func Decides(kind Kind) []string {
	switch kind {
	case RecoveryPoint:
		return []string{"is_newest_for_resource", "others_remaining"}
	case Vault:
		return []string{"locked", "plans_writing_to_it", "recovery_points_held"}
	case Plan:
		return []string{"resources_also_backed_up_by_another_plan", "resources_backed_up_last_30d"}
	case Key:
		return []string{"backup_vaults_encrypted_with_it", "key_state", "last_used_days_ago", "recovery_points_encrypted_with_it"}
	}
	return nil
}

// Digest is a fingerprint of a set of facts: a SHA-256, in hex, over the
// facts in a fixed order. A verifier puts it in the verdict it signs, so
// the log shows whether the verifiers decided on the same facts.
func Digest(f Facts) string {
	if f == nil {
		f = Facts{}
	}
	b, _ := json.Marshal(f) // map keys are written in sorted order
	sum := sha256.Sum256(append([]byte("quorum-gate/facts/v1\n"), b...))
	return hex.EncodeToString(sum[:])
}

// notSuppliedToday are the facts in the list that no verifier can give as
// built. Since each verifier keeps a stored record of the requests it has
// judged (package record), there are none: a verifier whose record has
// been kept thirty days gives every fact in the list. Before the record
// existed this held the requester's usual hours and when it was first
// seen.
//
// A verifier with a new or emptied record still gives fewer facts until
// the record covers the period each fact looks back on. The benchmark does
// not measure that state.
var notSuppliedToday = map[string]bool{}

// WithheldToday lists the facts the product cannot supply as built,
// sorted. It is empty when the product supplies the whole list.
func WithheldToday() []string {
	var out []string
	for k := range notSuppliedToday {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SuppliedToday returns the facts the product could show a model as it is
// built today: the given facts without those no verifier can supply. The
// benchmark uses it so that the product is not measured on facts it does
// not have.
func SuppliedToday(f Facts) Facts {
	out := Facts{}
	for k, v := range f {
		if !notSuppliedToday[k] {
			out[k] = v
		}
	}
	return out
}
