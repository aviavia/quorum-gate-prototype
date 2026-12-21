package verdict

import "strings"

// StandInPrefix marks the id of a stand-in approver: a verifier service
// whose model is replaced by a fixed answer, for testing the path from an
// approval to AWS without calling any AI model. The id is inside every
// verdict a stand-in signs, so the decision log and the evidence report
// show which approvals were stand-ins.
//
// The product refuses these ids everywhere: the gate will not start with
// one in its verifier list, the checker will not start with one in its
// settings, and a verifier service will not start under one. Only programs
// built with the build tag qg_standin_run accept them (StandInAllowed).
// That tag is set by the test kit and by nothing that builds the product.
const StandInPrefix = "standin-"

// IsStandIn reports whether a verifier id names a stand-in approver.
func IsStandIn(verifierID string) bool { return strings.HasPrefix(verifierID, StandInPrefix) }

// RefuseStandIn returns an error for a stand-in id in a product build.
func RefuseStandIn(verifierID string) error {
	if IsStandIn(verifierID) && !StandInAllowed {
		return errStandIn
	}
	return nil
}
