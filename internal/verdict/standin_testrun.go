//go:build qg_standin_run

package verdict

import "errors"

// StandInAllowed is true only in a build made for a test run of the token
// path. Such a build must never be deployed as the product.
const StandInAllowed = true

var errStandIn = errors.New("unreachable")
