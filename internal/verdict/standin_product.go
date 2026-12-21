//go:build !qg_standin_run

package verdict

import "errors"

// StandInAllowed is false in every product build.
const StandInAllowed = false

var errStandIn = errors.New("a stand-in approver is not accepted: this is a product build")
