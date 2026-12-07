package wafpolicies

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gophercloud/gophercloud/v2"
)

// Fault is the error body of the load-balancer API.
type Fault struct {
	Code      string `json:"faultcode"`
	String    string `json:"faultstring"`
	DebugInfo string `json:"debuginfo"`
}

// ExtractFault returns the fault body of an error returned by a request of
// this package, and whether the error carried one.
func ExtractFault(err error) (*Fault, bool) {
	var codeError gophercloud.ErrUnexpectedResponseCode
	if !errors.As(err, &codeError) {
		return nil, false
	}
	var f Fault
	if json.Unmarshal(codeError.Body, &f) != nil || f.String == "" {
		return nil, false
	}
	return &f, true
}

// IsStaleRevision tells whether an Update or a Restore was refused because
// the revision sent is not the current one: read the WAF policy again and
// retry with its revision. Any other 409 means that the policy, or a Load
// Balancer that uses it, is busy or in error: retry later with the same
// revision.
//
// shortcut: the API gives both cases the same status code, so this matches
// the fault string; switch to a machine-readable code when the API has one.
func IsStaleRevision(err error) bool {
	if !gophercloud.ResponseCodeIs(err, http.StatusConflict) {
		return false
	}
	f, ok := ExtractFault(err)
	return ok && strings.Contains(f.String, "is not the current revision")
}
