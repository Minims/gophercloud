package wafpolicies

import (
	"encoding/json"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/pagination"
)

// ProvisioningStatus is the provisioning status of a WAF policy.
type ProvisioningStatus string

const (
	// ProvisioningStatusActive means that the policy can be changed.
	ProvisioningStatusActive ProvisioningStatus = "ACTIVE"
	// ProvisioningStatusPendingUpdate means that a revision is being pushed:
	// the policy cannot be changed.
	ProvisioningStatusPendingUpdate ProvisioningStatus = "PENDING_UPDATE"
	// ProvisioningStatusError means that the last revision was not applied:
	// an amphora refused it, or the reload of its HAProxy failed. The policy
	// can be changed.
	ProvisioningStatusError ProvisioningStatus = "ERROR"
)

// OWASP holds the stored OWASP CRS settings of a WAF policy.
type OWASP struct {
	// CRSVersion is the OWASP CRS line the policy runs, such as 4.25.
	CRSVersion string `json:"crs_version"`

	// ParanoiaLevel is the CRS paranoia level, from 1 to 4.
	ParanoiaLevel int `json:"paranoia_level"`

	// AnomalyThreshold is the inbound anomaly score threshold.
	AnomalyThreshold int `json:"anomaly_threshold"`

	// OutboundAnomalyThreshold is the outbound anomaly score threshold.
	OutboundAnomalyThreshold int `json:"outbound_anomaly_threshold"`

	// ResponseInspection tells whether the response rules run.
	ResponseInspection Switch `json:"response_inspection"`

	// ResponseDecompression tells whether a compressed response body is
	// decoded before its inspection.
	ResponseDecompression Switch `json:"response_decompression"`

	// RuleGroups is the action per rule group. A group that is not listed
	// is ON.
	RuleGroups map[string]RuleAction `json:"rule_groups"`

	// RuleOverrides are the actions of single rules, sorted by rule ID.
	RuleOverrides []RuleOverride `json:"rule_overrides"`

	// Exclusions are the exclusions of the policy.
	Exclusions []Exclusion `json:"exclusions"`
}

// LoadBalancerID represents a load balancer that uses a WAF policy.
type LoadBalancerID struct {
	ID string `json:"id"`
}

// WAFPolicy is a set of WAF settings that Load Balancers with an octavia-waf
// flavor run.
type WAFPolicy struct {
	// The unique ID for the WAF policy.
	ID string `json:"id"`

	// Owner of the WAF policy.
	ProjectID string `json:"project_id"`

	// Human-readable name for the WAF policy.
	Name string `json:"name"`

	// Human-readable description for the WAF policy.
	Description string `json:"description"`

	// Mode is OFF, LOG_ONLY or BLOCK.
	Mode Mode `json:"mode"`

	// Profile is the name of a profile of the catalogue.
	Profile string `json:"profile"`

	// FailMode is OPEN or CLOSED.
	FailMode FailMode `json:"fail_mode"`

	// OversizeHandling is PASS or BLOCK.
	OversizeHandling OversizeHandling `json:"oversize_handling"`

	// AccessLists are the address and country lists, always complete.
	AccessLists AccessLists `json:"access_lists"`

	// CustomRules are the custom rules, in their order of evaluation.
	CustomRules []CustomRule `json:"custom_rules"`

	// OWASP holds the OWASP CRS settings.
	OWASP OWASP `json:"owasp"`

	// Revision starts at 1 and is incremented by each accepted Update or
	// Restore. Send it back in the next Update or Restore.
	Revision int `json:"revision"`

	// The provisioning status of the WAF policy.
	// This value is ACTIVE, PENDING_UPDATE or ERROR.
	ProvisioningStatus ProvisioningStatus `json:"provisioning_status"`

	// LoadBalancers are the Load Balancers that use the WAF policy.
	LoadBalancers []LoadBalancerID `json:"loadbalancers"`

	// CreatedAt and UpdatedAt contain the timestamps of when the WAF policy
	// was created and last changed. UpdatedAt is the zero time until the
	// first update.
	CreatedAt time.Time `json:"-"`
	UpdatedAt time.Time `json:"-"`
}

func (r *WAFPolicy) UnmarshalJSON(b []byte) error {
	type tmp WAFPolicy
	var s struct {
		tmp
		CreatedAt gophercloud.JSONRFC3339NoZ `json:"created_at"`
		UpdatedAt gophercloud.JSONRFC3339NoZ `json:"updated_at"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*r = WAFPolicy(s.tmp)
	r.CreatedAt = time.Time(s.CreatedAt)
	r.UpdatedAt = time.Time(s.UpdatedAt)
	return nil
}

// Revision is a stored revision of the settings of a WAF policy.
type Revision struct {
	// Revision is the number of the revision.
	Revision int `json:"revision"`

	// Mode is OFF, LOG_ONLY or BLOCK.
	Mode Mode `json:"mode"`

	// Profile is the name of a profile of the catalogue.
	Profile string `json:"profile"`

	// FailMode is OPEN or CLOSED.
	FailMode FailMode `json:"fail_mode"`

	// OversizeHandling is PASS or BLOCK.
	OversizeHandling OversizeHandling `json:"oversize_handling"`

	// AccessLists are the address and country lists, always complete.
	AccessLists AccessLists `json:"access_lists"`

	// CustomRules are the custom rules, in their order of evaluation.
	CustomRules []CustomRule `json:"custom_rules"`

	// OWASP holds the OWASP CRS settings.
	OWASP OWASP `json:"owasp"`

	// CreatedAt is when the revision was stored.
	CreatedAt time.Time `json:"-"`
}

func (r *Revision) UnmarshalJSON(b []byte) error {
	type tmp Revision
	var s struct {
		tmp
		CreatedAt gophercloud.JSONRFC3339NoZ `json:"created_at"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*r = Revision(s.tmp)
	r.CreatedAt = time.Time(s.CreatedAt)
	return nil
}

// WAFPolicyPage is the page returned by a pager when traversing over a
// collection of WAF policies.
type WAFPolicyPage struct {
	pagination.LinkedPageBase
}

// NextPageURL is invoked when a paginated collection of WAF policies has
// reached the end of a page and the pager seeks to traverse over a new one.
// In order to do this, it needs to construct the next page's URL.
func (r WAFPolicyPage) NextPageURL() (string, error) {
	var s struct {
		Links []gophercloud.Link `json:"waf_policies_links"`
	}
	err := r.ExtractInto(&s)
	if err != nil {
		return "", err
	}
	return gophercloud.ExtractNextURL(s.Links)
}

// IsEmpty checks whether a WAFPolicyPage struct is empty.
func (r WAFPolicyPage) IsEmpty() (bool, error) {
	if r.StatusCode == 204 {
		return true, nil
	}

	is, err := ExtractWAFPolicies(r)
	return len(is) == 0, err
}

// ExtractWAFPolicies accepts a Page struct, specifically a WAFPolicyPage
// struct, and extracts the elements into a slice of WAFPolicy structs. In
// other words, a generic collection is mapped into a relevant slice.
func ExtractWAFPolicies(r pagination.Page) ([]WAFPolicy, error) {
	var s struct {
		WAFPolicies []WAFPolicy `json:"waf_policies"`
	}
	err := (r.(WAFPolicyPage)).ExtractInto(&s)
	return s.WAFPolicies, err
}

// RevisionPage is the page returned by a pager when traversing over the
// stored revisions of a WAF policy.
type RevisionPage struct {
	pagination.SinglePageBase
}

// IsEmpty checks whether a RevisionPage struct is empty.
func (r RevisionPage) IsEmpty() (bool, error) {
	if r.StatusCode == 204 {
		return true, nil
	}

	is, err := ExtractRevisions(r)
	return len(is) == 0, err
}

// ExtractRevisions accepts a Page struct, specifically a RevisionPage
// struct, and extracts the elements into a slice of Revision structs.
func ExtractRevisions(r pagination.Page) ([]Revision, error) {
	var s struct {
		Revisions []Revision `json:"revisions"`
	}
	err := (r.(RevisionPage)).ExtractInto(&s)
	return s.Revisions, err
}

type commonResult struct {
	gophercloud.Result
}

// Extract is a function that accepts a result and extracts a WAF policy.
func (r commonResult) Extract() (*WAFPolicy, error) {
	var s struct {
		WAFPolicy *WAFPolicy `json:"waf_policy"`
	}
	err := r.ExtractInto(&s)
	return s.WAFPolicy, err
}

// CreateResult represents the result of a create operation. Call its Extract
// method to interpret it as a WAFPolicy.
type CreateResult struct {
	commonResult
}

// GetResult represents the result of a get operation. Call its Extract
// method to interpret it as a WAFPolicy.
type GetResult struct {
	commonResult
}

// UpdateResult represents the result of an update operation. Call its Extract
// method to interpret it as a WAFPolicy.
type UpdateResult struct {
	commonResult
}

// RestoreResult represents the result of a restore operation. Call its
// Extract method to interpret it as a WAFPolicy.
type RestoreResult struct {
	commonResult
}

// DeleteResult represents the result of a delete operation. Call its
// ExtractErr method to determine if the request succeeded or failed.
type DeleteResult struct {
	gophercloud.ErrResult
}
