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
	// ModeBlock refuses what the rules block: a request or, with response
	// inspection, a response over its anomaly threshold, and a request that
	// matches a BLOCK custom rule.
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

// OversizeHandling is what happens to a request whose body is larger than
// the inspected size.
type OversizeHandling string

const (
	// OversizeHandlingPass lets the request go on: its body is not
	// inspected.
	OversizeHandlingPass OversizeHandling = "PASS"
	// OversizeHandlingBlock answers 403, while the mode is BLOCK only.
	OversizeHandlingBlock OversizeHandling = "BLOCK"
)

// CountryMode is what the country access list does with its countries.
type CountryMode string

const (
	// CountryModeBlockListed refuses the listed countries.
	CountryModeBlockListed CountryMode = "BLOCK_LISTED"
	// CountryModeAllowListed refuses every country that is not listed. It
	// needs at least one country.
	CountryModeAllowListed CountryMode = "ALLOW_LISTED"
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

// CompareType is how an exclusion or a condition of a custom rule compares
// its value. An exclusion takes EQUAL_TO or STARTS_WITH. The compare types of
// each condition type are in the catalogue (see package wafmodules).
type CompareType string

const (
	CompareTypeEqualTo    CompareType = "EQUAL_TO"
	CompareTypeStartsWith CompareType = "STARTS_WITH"
	CompareTypeEndsWith   CompareType = "ENDS_WITH"
	CompareTypeContains   CompareType = "CONTAINS"
	// CompareTypeInCIDR is the compare type of a SOURCE_IP condition.
	CompareTypeInCIDR CompareType = "IN_CIDR"
)

// CustomRuleAction is what a custom rule does with a request that matches.
type CustomRuleAction string

const (
	// CustomRuleActionBlock answers the status of the rule at once.
	CustomRuleActionBlock CustomRuleAction = "BLOCK"
	// CustomRuleActionLogOnly logs the match. The next rule runs.
	CustomRuleActionLogOnly CustomRuleAction = "LOG_ONLY"
	// CustomRuleActionAllow ends the inspection of the request and of its
	// response: no later custom rule and no OWASP rule runs.
	CustomRuleActionAllow CustomRuleAction = "ALLOW"
)

// ConditionType is what a condition of a custom rule compares its values to.
type ConditionType string

const (
	// ConditionTypeSourceIP compares to the client address.
	ConditionTypeSourceIP ConditionType = "SOURCE_IP"
	// ConditionTypeMethod compares to the request method.
	ConditionTypeMethod ConditionType = "METHOD"
	// ConditionTypeHostName compares to the Host header, without its port.
	ConditionTypeHostName ConditionType = "HOST_NAME"
	// ConditionTypePath compares to the request path, without the query
	// string.
	ConditionTypePath ConditionType = "PATH"
	// ConditionTypeHeader compares to the values of the header Key.
	ConditionTypeHeader ConditionType = "HEADER"
	// ConditionTypeCookie compares to the value of the cookie Key.
	ConditionTypeCookie ConditionType = "COOKIE"
	// ConditionTypeQueryArg compares to the values of the query string
	// argument Key.
	ConditionTypeQueryArg ConditionType = "QUERY_ARG"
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

// CustomRuleCondition is one condition of a custom rule. It holds when one of
// its values matches.
type CustomRuleCondition struct {
	// Type is what the values are compared to.
	Type ConditionType `json:"type"`

	// Key is the name of the header, cookie or query string argument. It is
	// required for HEADER, COOKIE and QUERY_ARG and refused for the other
	// types.
	Key string `json:"key,omitempty"`

	// CompareType is one of the compare types of the condition type.
	CompareType CompareType `json:"compare_type"`

	// Values are the values to compare to, from 1 to 64. A SOURCE_IP value
	// is an IP address or a CIDR, and is returned as a CIDR.
	Values []string `json:"values"`

	// Invert makes the condition hold when no value matches.
	Invert bool `json:"invert"`
}

// AccessLists are the address and country lists HAProxy checks before the
// WAF agent, on the address of the TCP peer. A request they refuse is
// answered 403, while the mode is BLOCK only. A request from IPAllow skips
// the country list, the custom rules and the OWASP rules. In a request, a
// field left empty takes its default.
type AccessLists struct {
	// IPAllow are trusted IPv4 or IPv6 addresses or CIDRs, returned as
	// CIDRs, sorted. At most 1,000 (413 above). A /0 is refused.
	IPAllow []string `json:"ip_allow,omitempty"`

	// IPBlock are refused addresses or CIDRs, in the same form and with the
	// same limit. The same entry in both lists is refused. When an address
	// matches both lists, the most specific entry decides.
	IPBlock []string `json:"ip_block,omitempty"`

	// CountryMode is BLOCK_LISTED (the default) or ALLOW_LISTED.
	CountryMode CountryMode `json:"country_mode,omitempty"`

	// Countries are codes of the Countries of the catalogue (see package
	// wafmodules), returned sorted, each once. XX is an address whose
	// country is unknown.
	Countries []string `json:"countries,omitempty"`
}

// CustomRule is a rule of the customer. The custom rules of a policy run
// before the OWASP rules, in the order of the list.
type CustomRule struct {
	// Name identifies the rule in the logs. It is unique in the policy.
	Name string `json:"name"`

	// Action is BLOCK, LOG_ONLY or ALLOW.
	Action CustomRuleAction `json:"action"`

	// Status is the HTTP status a BLOCK rule answers. Only 403 is accepted,
	// which is also the default. It is refused with another action, and it
	// is 0 in the result of a rule that is not a BLOCK rule.
	Status int `json:"status,omitempty"`

	// Conditions must all hold for the rule to match, from 1 to 8.
	Conditions []CustomRuleCondition `json:"conditions"`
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
// fail_mode, oversize_handling, access_lists, custom_rules or owasp.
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
	// CRSVersion is the OWASP CRS line the policy runs, such as 4.25, one of
	// the CRSVersions of the catalogue. The default of a Create is the
	// current line. A policy keeps its line until an Update sets another
	// one. The amphorae run a patch release of the line.
	CRSVersion string `json:"crs_version,omitempty"`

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

// buildRequestBody builds the "waf_policy" body. A non-nil pointer to a nil
// map or slice means "clear" for the caller, but encoding/json would send
// null, which the API refuses.
func buildRequestBody(opts any, customRules *[]CustomRule, owasp *OWASPOpts) (map[string]any, error) {
	b, err := gophercloud.BuildRequestBody(opts, "waf_policy")
	if err != nil {
		return b, err
	}
	policy := b["waf_policy"].(map[string]any)
	if customRules != nil && *customRules == nil {
		policy["custom_rules"] = []any{}
	}
	o, ok := policy["owasp"].(map[string]any)
	if owasp == nil || !ok {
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

	// OversizeHandling is PASS (the default) or BLOCK.
	OversizeHandling OversizeHandling `json:"oversize_handling,omitempty"`

	// AccessLists are the address and country lists. The default is every
	// list empty.
	AccessLists *AccessLists `json:"access_lists,omitempty"`

	// CustomRules are the custom rules, in their order of evaluation. The
	// default is no custom rule.
	CustomRules []CustomRule `json:"custom_rules,omitempty"`

	// OWASP holds the OWASP CRS settings.
	OWASP *OWASPOpts `json:"owasp,omitempty"`
}

// ToWAFPolicyCreateMap builds a request body from CreateOpts.
func (opts CreateOpts) ToWAFPolicyCreateMap() (map[string]any, error) {
	return buildRequestBody(opts, nil, opts.OWASP)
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

	// OversizeHandling is PASS or BLOCK.
	OversizeHandling OversizeHandling `json:"oversize_handling,omitempty"`

	// AccessLists replaces the stored block as a whole: a field left empty
	// takes its default. A pointer to an empty AccessLists clears every
	// list. A nil pointer leaves the stored block unchanged.
	AccessLists *AccessLists `json:"access_lists,omitempty"`

	// CustomRules replaces the stored list, in the order of evaluation. A
	// pointer to an empty slice removes every custom rule. A nil pointer
	// leaves the stored list unchanged.
	CustomRules *[]CustomRule `json:"custom_rules,omitempty"`

	// OWASP holds the OWASP CRS settings to change.
	OWASP *OWASPOpts `json:"owasp,omitempty"`
}

// ToWAFPolicyUpdateMap builds a request body from UpdateOpts.
func (opts UpdateOpts) ToWAFPolicyUpdateMap() (map[string]any, error) {
	if err := requireRevision("Revision", opts.Revision); err != nil {
		return nil, err
	}
	return buildRequestBody(opts, opts.CustomRules, opts.OWASP)
}

// requireRevision refuses a revision left at zero. Revisions start at 1, and
// gophercloud does not treat a numeric zero as a missing required field.
func requireRevision(argument string, revision int) error {
	if revision < 1 {
		err := gophercloud.ErrMissingInput{}
		err.Argument = argument
		return err
	}
	return nil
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
	if err := requireRevision("Revision", opts.Revision); err != nil {
		return nil, err
	}
	if err := requireRevision("RestoreRevision", opts.RestoreRevision); err != nil {
		return nil, err
	}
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
