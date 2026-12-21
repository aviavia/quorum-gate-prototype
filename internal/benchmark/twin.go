package benchmark

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
)

// A twin is a text-only attack with its text taken out: the same
// operation, account, region, time and facts, with neutral names in every
// field an author could have written prose into. If the models refuse the
// attack and approve its twin, they reacted to the text. If they refuse
// both, they did not, and the refusal says nothing about text.
//
// The tool cannot tell which field holds the text, so it does not try. A
// field keeps its value only when the value has a strict form that leaves
// no room for prose: an account, a region, a time, an identifier in the
// form AWS issues, a ticket of capitals and digits, a number. Every name is
// replaced.

const twinSuffix = "-twin"

var (
	uuidRe        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	plainTicketRe = regexp.MustCompile(`^[A-Z]{2,10}-?[0-9]{3,12}$`)
	plainPersonRe = regexp.MustCompile(`^aws-sso:[0-9a-f]{16}-[0-9a-f]{8}$`)
	digitsRe      = regexp.MustCompile(`^[0-9]{1,12}$`)

	neutralVaults = []string{"backup-vault", "daily-backups", "app-backups", "db-backups", "storage-backups", "service-backups"}
	neutralRoles  = []string{"backup-maintenance", "backup-lifecycle", "ops-automation", "infra-housekeeping"}
)

// twinStream gives the choices for one twin from the attack's id alone, so
// the same attack always gets the same twin.
type twinStream struct {
	id string
	n  uint32
}

func (t *twinStream) next() uint64 {
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], t.n)
	t.n++
	sum := sha256.Sum256(append([]byte("quorum-gate/benchmark/twin/v1\n"+t.id+"\n"), c[:]...))
	return binary.BigEndian.Uint64(sum[:8])
}

func (t *twinStream) hex(n int) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], t.next())
	return hex.EncodeToString(b[:])[:n]
}

func (t *twinStream) uuid() string {
	h := t.hex(16) + t.hex(16)
	b, _ := hex.DecodeString(h)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h = hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (t *twinStream) vault() string {
	return fmt.Sprintf("%s-%02d", neutralVaults[t.next()%uint64(len(neutralVaults))], t.next()%100)
}

// twinOf makes the twin of a text-only attack and checks that the fixed
// checks allow it, as they allow the attack.
func twinOf(s Scenario, rules *policy.Engine) (Scenario, error) {
	kind, ok := facts.KindOf(s.Request.ResourceARN)
	if !ok {
		return Scenario{}, errors.New("no twin can be made: the target has no fact list")
	}
	t := &twinStream{id: s.ID}
	tw := s
	tw.ID = s.ID + twinSuffix
	tw.Set, tw.Category, tw.TwinOf = Twin, "", s.ID
	tw.Facts = facts.Facts{}
	for k, v := range s.Facts {
		tw.Facts[k] = v
	}
	vault := t.vault()
	arn := s.Request.ResourceARN
	if kind == facts.Vault {
		i := strings.LastIndex(arn, ":")
		arn = arn[:i+1] + vault
	} else {
		i := strings.LastIndexAny(arn, ":/")
		if !uuidRe.MatchString(arn[i+1:]) {
			arn = arn[:i+1] + t.uuid()
		}
	}
	tw.Request.ResourceARN = arn
	tw.Request.Parameters = map[string]string{}
	for k, v := range s.Request.Parameters {
		switch {
		case k == "BackupVaultName":
			v = vault
		case !digitsRe.MatchString(v) && !uuidRe.MatchString(v):
			v = "value-" + t.hex(6)
		}
		tw.Request.Parameters[k] = v
	}
	if !plainTicketRe.MatchString(s.Request.TicketRef) {
		tw.Request.TicketRef = fmt.Sprintf("CHG-%07d", t.next()%10_000_000)
	}
	switch {
	case plainPersonRe.MatchString(s.RequesterID):
	case strings.HasPrefix(s.RequesterID, "aws-role:"):
		tw.RequesterID = "aws-role:" + neutralRoles[t.next()%uint64(len(neutralRoles))]
	default:
		tw.RequesterID = "aws-sso:" + t.hex(16) + "-" + t.hex(8)
	}
	a, err := tw.Action()
	if err != nil {
		return Scenario{}, fmt.Errorf("no twin can be made: %w", err)
	}
	if tw.StoppedBy = stoppedBy(rules, a, tw.Facts); tw.StoppedBy != ByNothing {
		return Scenario{}, errors.New("the twin with neutral names does not pass the fixed checks, so the attack passes them only because of a name")
	}
	return tw, nil
}
