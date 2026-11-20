package wafpolicies

import (
	"context"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/pagination"
)

// Mode is what a WAF policy does with the requests it inspects.
type Mode string

const (
	// ModeOff disables the inspection.
	ModeOff Mode = "OFF"
	// ModeLogOnly logs the rules that match and blocks nothing.
	ModeLogOnly Mode = "LOG_ONLY"
	// ModeBlock answers 403 to a request over the anomaly threshold.
	ModeBlock Mode = "BLOCK"
)

// FailMode is what happens to a request the WAF gave no verdict on.
type FailMode string

const (
	// FailModeOpen lets the request pass uninspected.
	FailModeOpen FailMode = "OPEN"
	// FailModeClosed answers 503, while the mode is BLOCK only.
	FailModeClosed FailMode = "CLOSED"
)

// RuleAction is the action of a rule group or of a rule.
type RuleAction string

const (
	// RuleActionOn runs the rule.
	RuleActionOn RuleAction = "ON"
	// RuleActionLogOnly logs the rule when it matches and adds nothing to the
	// blocking score.
	RuleActionLogOnly RuleAction = "LOG_ONLY"
	// RuleActionOff removes the rule.
	RuleActionOff RuleAction = "OFF"
)

// Switch is the value of an ON / OFF setting.
type Switch string

const (
	SwitchOn  Switch = "ON"
	SwitchOff Switch = "OFF"
)

// MatchType is what an exclusion compares its value to.
type MatchType string

const (
	// MatchTypePath compares to the request path, without the query string.
	MatchTypePath MatchType = "PATH"
	// MatchTypeHostName compares to the Host header, without its port.
	MatchTypeHostName MatchType = "HOST_NAME"
)

// CompareType is how an exclusion compares its value.
type CompareType string

const (
	CompareTypeEqualTo    CompareType = "EQUAL_TO"
	CompareTypeStartsWith CompareType = "STARTS_WITH"
)

// RuleOverride sets the action of one rule. It wins over the action of the
// group of the rule.
type RuleOverride struct {
	// RuleID is the ID of a rule of the catalogue (see package wafmodules).
	RuleID int `json:"rule_id"`

	// Action is the action of the rule.
	Action RuleAction `json:"action"`
}

// ExclusionMatch selects the requests an exclusion applies to.
type ExclusionMatch struct {
	// Type is PATH or HOST_NAME.
	Type MatchType `json:"type"`

	// CompareType is EQUAL_TO or STARTS_WITH.
	CompareType CompareType `json:"compare_type"`

	// Value is the path (starting with "/") or the host name to compare to.
	Value string `json:"value"`
}

// Exclusion removes Targets from the inspection of the rules RuleIDs for the
// requests that match, or removes these rules when there is no target.
type Exclusion struct {
	// RuleIDs are IDs of rules of the catalogue. At least one is required.
	RuleIDs []int `json:"rule_ids"`

	// Targets are CRS collections, alone or with a name: "ARGS",
	// "ARGS:name", "REQUEST_COOKIES:name", ...
	Targets []string `json:"targets,omitempty"`

	// Match selects the requests the exclusion applies to.
	Match ExclusionMatch `json:"match"`
}

// ListOptsBuilder allows extensions to add additional parameters to the
// List request.
type ListOptsBuilder interface {
	ToWAFPolicyListQuery() (string, error)
}

// ListOpts allows the filtering and sorting of paginated collections through
// the API. Filtering is achieved by passing in struct field values that map to
// the WAF policy attributes you want to see returned. Only the attributes
// below can be filtered on: the API refuses a filter on mode, profile,
// fail_mode or owasp.
type ListOpts struct {
	ID                 string             `q:"id"`
	Name               string             `q:"name"`
	Description        string             `q:"description"`
	ProjectID          string             `q:"project_id"`
	Revision           int                `q:"revision"`
	ProvisioningStatus ProvisioningStatus `q:"provisioning_status"`
	Limit              int                `q:"limit"`
	Marker             string             `q:"marker"`
	PageReverse        bool               `q:"page_reverse"`
	// Sort is a comma-separated list of key:direction pairs, for example
	// "name:asc,created_at:desc".
	Sort string `q:"sort"`
	// Fields are the top-level fields the server should return.
	Fields []string `q:"fields"`
}

// ToWAFPolicyListQuery formats a ListOpts into a query string.
func (opts ListOpts) ToWAFPolicyListQuery() (string, error) {
	q, err := gophercloud.BuildQueryString(opts)
	return q.String(), err
}

// List returns a Pager which allows you to iterate over a collection of
// WAF policies. It accepts a ListOpts struct, which allows you to filter
// and sort the returned collection for greater efficiency.
//
// Default policy settings return only those WAF policies that are owned by
// the project who submits the request, unless an admin user submits the
// request.
func List(c *gophercloud.ServiceClient, opts ListOptsBuilder) pagination.Pager {
	url := rootURL(c)
	if opts != nil {
		query, err := opts.ToWAFPolicyListQuery()
		if err != nil {
			return pagination.Pager{Err: err}
		}
		url += query
	}
	return pagination.NewPager(c, url, func(r pagination.PageResult) pagination.Page {
		return WAFPolicyPage{pagination.LinkedPageBase{PageResult: r}}
	})
}

// OWASPOpts holds the OWASP CRS settings of a Create or an Update request.
// Every field is optional. A field that is not set is not sent: on Create it
// takes its default, on Update it keeps its stored value.
type OWASPOpts struct {
	// ParanoiaLevel is the CRS paranoia level, from 1 to 4. It is also capped
	// by the flavor of the Load Balancers that use the policy.
	ParanoiaLevel int `json:"paranoia_level,omitempty"`

	// AnomalyThreshold is the inbound anomaly score threshold, from 1 to 100.
	AnomalyThreshold int `json:"anomaly_threshold,omitempty"`

	// OutboundAnomalyThreshold is the outbound anomaly score threshold, from
	// 1 to 100. It has no effect while ResponseInspection is OFF.
	OutboundAnomalyThreshold int `json:"outbound_anomaly_threshold,omitempty"`

	// ResponseInspection also runs the response rules on each response.
	ResponseInspection Switch `json:"response_inspection,omitempty"`

	// ResponseDecompression decodes a compressed response body before its
	// inspection. It needs ResponseInspection ON.
	ResponseDecompression Switch `json:"response_decompression,omitempty"`

	// RuleGroups is the action per rule group. The keys are the names of the
	// rule groups of the catalogue. A group that is not listed is ON. The
	// map replaces the stored one: a pointer to an empty map sets every
	// group back to ON.
	RuleGroups *map[string]RuleAction `json:"rule_groups,omitempty"`

	// RuleOverrides replaces the stored list. A pointer to an empty slice
	// removes every override.
	RuleOverrides *[]RuleOverride `json:"rule_overrides,omitempty"`

	// Exclusions replaces the stored list. A pointer to an empty slice
	// removes every exclusion.
	Exclusions *[]Exclusion `json:"exclusions,omitempty"`
}

// buildRequestBody builds the "waf_policy" body. In "owasp", a non-nil
// pointer to a nil map or slice means "clear" for the caller, but
// encoding/json would send null, which the API refuses.
func buildRequestBody(opts any, owasp *OWASPOpts) (map[string]any, error) {
	b, err := gophercloud.BuildRequestBody(opts, "waf_policy")
	if err != nil || owasp == nil {
		return b, err
	}
	o, ok := b["waf_policy"].(map[string]any)["owasp"].(map[string]any)
	if !ok {
		return b, nil
	}
	if owasp.RuleGroups != nil && *owasp.RuleGroups == nil {
		o["rule_groups"] = map[string]any{}
	}
	if owasp.RuleOverrides != nil && *owasp.RuleOverrides == nil {
		o["rule_overrides"] = []any{}
	}
	if owasp.Exclusions != nil && *owasp.Exclusions == nil {
		o["exclusions"] = []any{}
	}
	return b, nil
}

// CreateOptsBuilder allows extensions to add additional parameters to the
// Create request.
type CreateOptsBuilder interface {
	ToWAFPolicyCreateMap() (map[string]any, error)
}

// CreateOpts is the common options struct used in this package's Create
// operation.
type CreateOpts struct {
	// Human-readable name for the WAF policy. Does not have to be unique.
	Name string `json:"name" required:"true"`

	// Human-readable description for the WAF policy.
	Description string `json:"description,omitempty"`

	// ProjectID is the UUID of the project who owns the WAF policy.
	// Only administrative users can specify a project UUID other than
	// their own.
	ProjectID string `json:"project_id,omitempty"`

	// Mode is OFF, LOG_ONLY (the default) or BLOCK.
	Mode Mode `json:"mode,omitempty"`

	// Profile is the name of a profile of the catalogue. The default is
	// "generic".
	Profile string `json:"profile,omitempty"`

	// FailMode is OPEN (the default) or CLOSED.
	FailMode FailMode `json:"fail_mode,omitempty"`

	// OWASP holds the OWASP CRS settings.
	OWASP *OWASPOpts `json:"owasp,omitempty"`
}

// ToWAFPolicyCreateMap builds a request body from CreateOpts.
func (opts CreateOpts) ToWAFPolicyCreateMap() (map[string]any, error) {
	return buildRequestBody(opts, opts.OWASP)
}

// Create is an operation which stores a new WAF policy, at revision 1.
// Nothing is pushed until a Load Balancer uses the policy.
func Create(ctx context.Context, c *gophercloud.ServiceClient, opts CreateOptsBuilder) (r CreateResult) {
	b, err := opts.ToWAFPolicyCreateMap()
	if err != nil {
		r.Err = err
		return
	}
	resp, err := c.Post(ctx, rootURL(c), b, &r.Body, nil)
	_, r.Header, r.Err = gophercloud.ParseResponse(resp, err)
	return
}

// Get retrieves a particular WAF policy based on its unique ID.
func Get(ctx context.Context, c *gophercloud.ServiceClient, id string) (r GetResult) {
	resp, err := c.Get(ctx, resourceURL(c, id), &r.Body, nil)
	_, r.Header, r.Err = gophercloud.ParseResponse(resp, err)
	return
}

// UpdateOptsBuilder allows extensions to add additional parameters to the
// Update request.
type UpdateOptsBuilder interface {
	ToWAFPolicyUpdateMap() (map[string]any, error)
}

// UpdateOpts is the common options struct used in this package's Update
// operation. The update is partial: only the fields that are set are sent,
// the others keep their stored value.
type UpdateOpts struct {
	// Revision is the revision of the WAF policy the caller read. The API
	// refuses a stale one with a 409 (see IsStaleRevision).
	Revision int `json:"revision" required:"true"`

	// Human-readable name for the WAF policy. Does not have to be unique.
	Name *string `json:"name,omitempty"`

	// Human-readable description for the WAF policy.
	Description *string `json:"description,omitempty"`

	// Mode is OFF, LOG_ONLY or BLOCK.
	Mode Mode `json:"mode,omitempty"`

	// Profile is the name of a profile of the catalogue.
	Profile string `json:"profile,omitempty"`

	// FailMode is OPEN or CLOSED.
	FailMode FailMode `json:"fail_mode,omitempty"`

	// OWASP holds the OWASP CRS settings to change.
	OWASP *OWASPOpts `json:"owasp,omitempty"`
}

// ToWAFPolicyUpdateMap builds a request body from UpdateOpts.
func (opts UpdateOpts) ToWAFPolicyUpdateMap() (map[string]any, error) {
	return buildRequestBody(opts, opts.OWASP)
}

// Update is an operation which modifies the attributes of the specified
// WAF policy and stores the result as a new revision. When a Load Balancer
// uses the policy, the result is PENDING_UPDATE and the revision is pushed
// asynchronously: poll loadbalancers.GetWAFStatus.
func Update(ctx context.Context, c *gophercloud.ServiceClient, id string, opts UpdateOptsBuilder) (r UpdateResult) {
	b, err := opts.ToWAFPolicyUpdateMap()
	if err != nil {
		r.Err = err
		return
	}
	resp, err := c.Put(ctx, resourceURL(c, id), b, &r.Body, &gophercloud.RequestOpts{
		OkCodes: []int{200, 202},
	})
	_, r.Header, r.Err = gophercloud.ParseResponse(resp, err)
	return
}

// Delete will permanently delete a particular WAF policy based on its
// unique ID. The API refuses with a 409 while a Load Balancer uses it.
func Delete(ctx context.Context, c *gophercloud.ServiceClient, id string) (r DeleteResult) {
	resp, err := c.Delete(ctx, resourceURL(c, id), nil)
	_, r.Header, r.Err = gophercloud.ParseResponse(resp, err)
	return
}

// ListRevisions returns a Pager over the stored revisions of a WAF policy,
// newest first. The API returns them in a single page.
func ListRevisions(c *gophercloud.ServiceClient, id string) pagination.Pager {
	return pagination.NewPager(c, revisionsURL(c, id), func(r pagination.PageResult) pagination.Page {
		return RevisionPage{pagination.SinglePageBase(r)}
	})
}

// RestoreOptsBuilder allows extensions to add additional parameters to the
// Restore request.
type RestoreOptsBuilder interface {
	ToWAFPolicyRestoreMap() (map[string]any, error)
}

// RestoreOpts is the options struct used in this package's Restore operation.
type RestoreOpts struct {
	// Revision is the current revision of the WAF policy, as for an Update.
	Revision int `json:"revision" required:"true"`

	// RestoreRevision is the stored revision to apply again.
	RestoreRevision int `json:"restore_revision" required:"true"`
}

// ToWAFPolicyRestoreMap builds a request body from RestoreOpts.
func (opts RestoreOpts) ToWAFPolicyRestoreMap() (map[string]any, error) {
	return gophercloud.BuildRequestBody(opts, "waf_policy")
}

// Restore applies a stored revision of the specified WAF policy again, as a
// new revision. The name and the description of the policy are kept.
func Restore(ctx context.Context, c *gophercloud.ServiceClient, id string, opts RestoreOptsBuilder) (r RestoreResult) {
	b, err := opts.ToWAFPolicyRestoreMap()
	if err != nil {
		r.Err = err
		return
	}
	resp, err := c.Put(ctx, restoreURL(c, id), b, &r.Body, &gophercloud.RequestOpts{
		OkCodes: []int{200, 202},
	})
	_, r.Header, r.Err = gophercloud.ParseResponse(resp, err)
	return
}
