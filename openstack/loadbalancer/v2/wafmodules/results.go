package wafmodules

import "github.com/gophercloud/gophercloud/v2"

// Phase tells on what a rule runs.
type Phase string

const (
	// PhaseRequest rules run on each request.
	PhaseRequest Phase = "request"
	// PhaseResponse rules only run with the response inspection ON.
	PhaseResponse Phase = "response"
)

// IntRange is a [minimum, maximum] range, both included.
type IntRange [2]int

// Profile is an application profile a WAF policy may select.
type Profile struct {
	Name                 string `json:"name"`
	Description          string `json:"description"`
	DefaultParanoiaLevel int    `json:"default_paranoia_level"`
}

// RuleGroup is a group of rules a WAF policy may switch as a whole.
type RuleGroup struct {
	// Name is the key of the group in the rule groups of a WAF policy.
	Name        string `json:"name"`
	Description string `json:"description"`
	Phase       Phase  `json:"phase"`

	// IDRanges are the rule IDs of the group, one range per CRS rule file.
	IDRanges []IntRange `json:"id_ranges"`
}

// Rule is a rule a WAF policy may override or exclude.
type Rule struct {
	RuleID int `json:"rule_id"`

	// Group is the name of the rule group of the rule.
	Group         string `json:"group"`
	Phase         Phase  `json:"phase"`
	ParanoiaLevel int    `json:"paranoia_level"`
	Description   string `json:"description"`
	Switchable    bool   `json:"switchable"`
}

// Limits are the accepted values and the maximum sizes of the settings of a
// WAF policy.
type Limits struct {
	ParanoiaLevel            IntRange `json:"paranoia_level"`
	AnomalyThreshold         IntRange `json:"anomaly_threshold"`
	OutboundAnomalyThreshold IntRange `json:"outbound_anomaly_threshold"`
	ResponseInspection       []string `json:"response_inspection"`
	ResponseDecompression    []string `json:"response_decompression"`

	// ResponseDecompressionEncodings are the content encodings the response
	// decompression decodes.
	ResponseDecompressionEncodings []string `json:"response_decompression_encodings"`

	// ResponseMIMETypes are the content types whose response body is
	// inspected.
	ResponseMIMETypes []string `json:"response_mime_types"`

	// ResponseBodyLimit is a free text.
	ResponseBodyLimit string `json:"response_body_limit"`

	// RuleOverrides is the maximum number of rule overrides of a policy.
	RuleOverrides int `json:"rule_overrides"`

	// Exclusions is the maximum number of exclusions of a policy.
	Exclusions int `json:"exclusions"`

	// ExclusionTargets is the maximum number of targets of an exclusion.
	ExclusionTargets int `json:"exclusion_targets"`

	// ExclusionRuleIDs is the maximum number of rule IDs of an exclusion.
	ExclusionRuleIDs int `json:"exclusion_rule_ids"`

	ExclusionMatchTypes   []string `json:"exclusion_match_types"`
	ExclusionCompareTypes []string `json:"exclusion_compare_types"`

	// ExclusionCollections are the collections accepted in the targets of
	// an exclusion.
	ExclusionCollections []string `json:"exclusion_collections"`

	// CustomRules is the maximum number of custom rules of a policy.
	CustomRules int `json:"custom_rules"`

	// CustomRuleConditions is the maximum number of conditions of a custom
	// rule.
	CustomRuleConditions int `json:"custom_rule_conditions"`

	// CustomRuleValues is the maximum number of values of a condition.
	CustomRuleValues int `json:"custom_rule_values"`

	// CustomRuleValueLength is the maximum length of a text value.
	CustomRuleValueLength int `json:"custom_rule_value_length"`

	// IPAllow is the maximum number of entries of the ip_allow access list.
	IPAllow int `json:"ip_allow"`

	// IPBlock is the maximum number of entries of the ip_block access list.
	IPBlock int `json:"ip_block"`

	// CountryMode are the modes of the country access list.
	CountryMode []string `json:"country_mode"`
}

// ConditionType is a condition type of the custom rules.
type ConditionType struct {
	// Type is the type of a condition: SOURCE_IP, METHOD, ...
	Type string `json:"type"`

	// Key tells whether a condition of this type takes a key.
	Key bool `json:"key"`

	// CompareTypes are the compare types a condition of this type accepts.
	CompareTypes []string `json:"compare_types"`
}

// CustomRules is what the custom rules of a WAF policy accept.
type CustomRules struct {
	Actions []string `json:"actions"`

	// Statuses are the HTTP statuses a BLOCK rule may answer.
	Statuses       []int           `json:"statuses"`
	ConditionTypes []ConditionType `json:"condition_types"`

	// Methods are the values a METHOD condition accepts.
	Methods []string `json:"methods"`
}

// Stage is one stage of the evaluation of a request by a WAF policy.
type Stage struct {
	// Stage is the name of the stage, a field of the policy when there is
	// one: "mode", "custom_rules", "owasp.exclusions", ...
	Stage       string `json:"stage"`
	Description string `json:"description"`
}

// WAFModules is the WAF catalogue: what a WAF policy may refer to.
type WAFModules struct {
	// Engine is the name of the WAF engine.
	Engine string `json:"engine"`

	// CRSVersion is the OWASP CRS line a new policy takes, such as 4.25.
	// The amphorae run a patch release of it, chosen by the operator. The
	// profiles, rule groups and rules below are those of this line.
	CRSVersion string `json:"crs_version"`

	// CRSVersions are the lines a policy may name.
	CRSVersions []string `json:"crs_versions"`

	Profiles   []Profile   `json:"profiles"`
	RuleGroups []RuleGroup `json:"rule_groups"`

	// Rules are sorted by rule ID.
	Rules  []Rule `json:"rules"`
	Limits Limits `json:"limits"`

	// Countries are the codes the country access list accepts: the ISO
	// 3166-1 alpha-2 codes, XK for Kosovo and XX for an address whose
	// country is unknown.
	Countries []string `json:"countries"`

	// CustomRules is what the custom rules of a policy accept.
	CustomRules CustomRules `json:"custom_rules"`

	// EvaluationOrder lists what a request goes through, in order.
	EvaluationOrder []Stage `json:"evaluation_order"`
}

// GetResult represents the result of a get operation. Call its Extract
// method to interpret it as a WAFModules.
type GetResult struct {
	gophercloud.Result
}

// Extract is a function that accepts a result and extracts the WAF catalogue.
func (r GetResult) Extract() (*WAFModules, error) {
	var s struct {
		WAFModules *WAFModules `json:"waf_modules"`
	}
	err := r.ExtractInto(&s)
	return s.WAFModules, err
}
