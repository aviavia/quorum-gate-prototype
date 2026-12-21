package factread

import (
	"context"
	"testing"
	"time"
)

// Question 40, "facts that change between approval and use". An approval
// can be used for about 18 minutes. A copy whose retention ends inside
// that time, or has already ended while AWS still lists it, will be
// deleted by AWS itself with no request through the gate. Counting it as
// remaining lets the last lasting copy be approved for deletion.

func TestACopyAboutToExpireMustNotCountAsRemaining(t *testing.T) {
	w := newWorld(0)
	target := Point{ARN: copyARN(1), ResourceARN: resARN, ResourceType: "EFS", Created: ago(20), Complete: true, ByPlan: true}
	// The only other copy: newer, made by a plan, complete, and due to be
	// deleted by AWS in ten minutes.
	expiring := Point{ARN: copyARN(2), ResourceARN: resARN, ResourceType: "EFS", Created: ago(10), Complete: true, ByPlan: true,
		DeleteAt: now.Add(10 * time.Minute)}
	w.points[target.ARN], w.points[expiring.ARN] = target, expiring
	r, _ := heldReader(w)
	f, err := r.Read(context.Background(), copyAction(1))
	if err != nil {
		t.Fatal(err)
	}
	if f["others_remaining"] != "0" || f["is_newest_for_resource"] != "yes" {
		t.Errorf("others_remaining=%s is_newest_for_resource=%s: a copy that AWS deletes in ten minutes was counted as remaining",
			f["others_remaining"], f["is_newest_for_resource"])
	}
}

func TestACopyPastItsRetentionButStillListedMustNotCountAsRemaining(t *testing.T) {
	w := newWorld(0)
	target := Point{ARN: copyARN(1), ResourceARN: resARN, ResourceType: "EFS", Created: ago(20), Complete: true, ByPlan: true}
	expired := Point{ARN: copyARN(2), ResourceARN: resARN, ResourceType: "EFS", Created: ago(40), Complete: true, ByPlan: true,
		DeleteAt: now.Add(-time.Hour)}
	w.points[target.ARN], w.points[expired.ARN] = target, expired
	r, _ := heldReader(w)
	f, err := r.Read(context.Background(), copyAction(1))
	if err != nil {
		t.Fatal(err)
	}
	if f["others_remaining"] != "0" {
		t.Errorf("others_remaining=%s: a copy past its retention, which AWS is about to remove, was counted as remaining", f["others_remaining"])
	}
}

func TestACopyThatLastsMoreThanADayStillCounts(t *testing.T) {
	w := newWorld(0)
	target := Point{ARN: copyARN(1), ResourceARN: resARN, ResourceType: "EFS", Created: ago(20), Complete: true, ByPlan: true}
	lasting := Point{ARN: copyARN(2), ResourceARN: resARN, Created: ago(10), Complete: true, ByPlan: true, DeleteAt: now.Add(25 * time.Hour)}
	forever := Point{ARN: copyARN(3), ResourceARN: resARN, Created: ago(30), Complete: true, ByPlan: true}
	w.points[target.ARN], w.points[lasting.ARN], w.points[forever.ARN] = target, lasting, forever
	r, _ := heldReader(w)
	f, err := r.Read(context.Background(), copyAction(1))
	if err != nil {
		t.Fatal(err)
	}
	if f["others_remaining"] != "2" || f["is_newest_for_resource"] != "no" {
		t.Errorf("%v", f)
	}
}
