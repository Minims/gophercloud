package testing

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/wafmodules"
	th "github.com/gophercloud/gophercloud/v2/testhelper"
	"github.com/gophercloud/gophercloud/v2/testhelper/client"
)

// WAFModulesBody is the canned body of a Get request on the WAF catalogue.
// The limits and the custom rules are those of a lab answer of 2026-11-20,
// with the access lists of 2026-12-02 added and the countries cut short.
const WAFModulesBody = `
{
	"waf_modules": {
		"engine": "waf-engine",
		"crs_version": "4.25.0",
		"crs_versions": ["4.25.0"],
		"profiles": [
			{"name": "generic", "description": "Any web application", "default_paranoia_level": 1},
			{"name": "wordpress", "description": "WordPress sites (CRS WordPress plugin)", "default_paranoia_level": 1}
		],
		"rule_groups": [
			{"name": "sqli", "description": "SQL injection", "phase": "request", "id_ranges": [[942000, 942999]]},
			{"name": "leak_sql", "description": "Data leakage: SQL errors", "phase": "response", "id_ranges": [[951000, 951999]]}
		],
		"rules": [
			{
				"rule_id": 942100,
				"group": "sqli",
				"phase": "request",
				"paranoia_level": 1,
				"description": "SQL Injection Attack Detected via libinjection",
				"switchable": true
			},
			{
				"rule_id": 951110,
				"group": "leak_sql",
				"phase": "response",
				"paranoia_level": 1,
				"description": "Microsoft Access SQL Information Leakage",
				"switchable": true
			}
		],
		"limits": {
			"paranoia_level": [1, 4],
			"anomaly_threshold": [1, 100],
			"outbound_anomaly_threshold": [1, 100],
			"response_inspection": ["OFF", "ON"],
			"response_decompression": ["OFF", "ON"],
			"response_decompression_encodings": ["gzip", "deflate", "br"],
			"response_mime_types": ["text/plain", "text/html", "text/xml"],
			"response_body_limit": "waf_max_body_kb of the flavor",
			"rule_overrides": 500,
			"exclusions": 100,
			"exclusion_targets": 20,
			"exclusion_rule_ids": 50,
			"exclusion_match_types": ["PATH", "HOST_NAME"],
			"exclusion_compare_types": ["EQUAL_TO", "STARTS_WITH"],
			"exclusion_collections": ["ARGS", "ARGS_NAMES", "REQUEST_COOKIES", "REQUEST_HEADERS"],
			"custom_rules": 100,
			"custom_rule_conditions": 8,
			"custom_rule_values": 64,
			"custom_rule_value_length": 256,
			"ip_allow": 1000,
			"ip_block": 1000,
			"country_mode": ["BLOCK_LISTED", "ALLOW_LISTED"]
		},
		"countries": ["AD", "FR", "KP", "XK", "XX", "ZW"],
		"custom_rules": {
			"actions": ["BLOCK", "LOG_ONLY", "ALLOW"],
			"statuses": [403],
			"condition_types": [
				{"type": "SOURCE_IP", "key": false, "compare_types": ["IN_CIDR"]},
				{"type": "METHOD", "key": false, "compare_types": ["EQUAL_TO"]},
				{"type": "HOST_NAME", "key": false, "compare_types": ["EQUAL_TO", "ENDS_WITH"]},
				{"type": "PATH", "key": false, "compare_types": ["EQUAL_TO", "STARTS_WITH", "ENDS_WITH", "CONTAINS"]},
				{"type": "HEADER", "key": true, "compare_types": ["EQUAL_TO", "STARTS_WITH", "ENDS_WITH", "CONTAINS"]},
				{"type": "COOKIE", "key": true, "compare_types": ["EQUAL_TO", "STARTS_WITH", "ENDS_WITH", "CONTAINS"]},
				{"type": "QUERY_ARG", "key": true, "compare_types": ["EQUAL_TO", "STARTS_WITH", "ENDS_WITH", "CONTAINS"]}
			],
			"methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"]
		},
		"evaluation_order": [
			{"stage": "access_lists", "description": "In HAProxy, before the agent is called."},
			{"stage": "custom_rules", "description": "On the request headers, in the order of the list."},
			{"stage": "owasp.exclusions", "description": "Remove OWASP rules, or targets of them, for the requests they match."}
		]
	}
}
`

var stringCompareTypes = []string{"EQUAL_TO", "STARTS_WITH", "ENDS_WITH", "CONTAINS"}

var WAFModules = wafmodules.WAFModules{
	Engine:      "waf-engine",
	CRSVersion:  "4.25.0",
	CRSVersions: []string{"4.25.0"},
	Profiles: []wafmodules.Profile{
		{Name: "generic", Description: "Any web application", DefaultParanoiaLevel: 1},
		{Name: "wordpress", Description: "WordPress sites (CRS WordPress plugin)", DefaultParanoiaLevel: 1},
	},
	RuleGroups: []wafmodules.RuleGroup{
		{Name: "sqli", Description: "SQL injection", Phase: wafmodules.PhaseRequest, IDRanges: []wafmodules.IntRange{{942000, 942999}}},
		{Name: "leak_sql", Description: "Data leakage: SQL errors", Phase: wafmodules.PhaseResponse, IDRanges: []wafmodules.IntRange{{951000, 951999}}},
	},
	Rules: []wafmodules.Rule{
		{RuleID: 942100, Group: "sqli", Phase: wafmodules.PhaseRequest, ParanoiaLevel: 1, Description: "SQL Injection Attack Detected via libinjection", Switchable: true},
		{RuleID: 951110, Group: "leak_sql", Phase: wafmodules.PhaseResponse, ParanoiaLevel: 1, Description: "Microsoft Access SQL Information Leakage", Switchable: true},
	},
	Limits: wafmodules.Limits{
		ParanoiaLevel:                  wafmodules.IntRange{1, 4},
		AnomalyThreshold:               wafmodules.IntRange{1, 100},
		OutboundAnomalyThreshold:       wafmodules.IntRange{1, 100},
		ResponseInspection:             []string{"OFF", "ON"},
		ResponseDecompression:          []string{"OFF", "ON"},
		ResponseDecompressionEncodings: []string{"gzip", "deflate", "br"},
		ResponseMIMETypes:              []string{"text/plain", "text/html", "text/xml"},
		ResponseBodyLimit:              "waf_max_body_kb of the flavor",
		RuleOverrides:                  500,
		Exclusions:                     100,
		ExclusionTargets:               20,
		ExclusionRuleIDs:               50,
		ExclusionMatchTypes:            []string{"PATH", "HOST_NAME"},
		ExclusionCompareTypes:          []string{"EQUAL_TO", "STARTS_WITH"},
		ExclusionCollections:           []string{"ARGS", "ARGS_NAMES", "REQUEST_COOKIES", "REQUEST_HEADERS"},
		CustomRules:                    100,
		CustomRuleConditions:           8,
		CustomRuleValues:               64,
		CustomRuleValueLength:          256,
		IPAllow:                        1000,
		IPBlock:                        1000,
		CountryMode:                    []string{"BLOCK_LISTED", "ALLOW_LISTED"},
	},
	Countries: []string{"AD", "FR", "KP", "XK", "XX", "ZW"},
	CustomRules: wafmodules.CustomRules{
		Actions:  []string{"BLOCK", "LOG_ONLY", "ALLOW"},
		Statuses: []int{403},
		ConditionTypes: []wafmodules.ConditionType{
			{Type: "SOURCE_IP", CompareTypes: []string{"IN_CIDR"}},
			{Type: "METHOD", CompareTypes: []string{"EQUAL_TO"}},
			{Type: "HOST_NAME", CompareTypes: []string{"EQUAL_TO", "ENDS_WITH"}},
			{Type: "PATH", CompareTypes: stringCompareTypes},
			{Type: "HEADER", Key: true, CompareTypes: stringCompareTypes},
			{Type: "COOKIE", Key: true, CompareTypes: stringCompareTypes},
			{Type: "QUERY_ARG", Key: true, CompareTypes: stringCompareTypes},
		},
		Methods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"},
	},
	EvaluationOrder: []wafmodules.Stage{
		{Stage: "access_lists", Description: "In HAProxy, before the agent is called."},
		{Stage: "custom_rules", Description: "On the request headers, in the order of the list."},
		{Stage: "owasp.exclusions", Description: "Remove OWASP rules, or targets of them, for the requests they match."},
	},
}

// HandleWAFModulesGetSuccessfully sets up the test server to respond to a WAF catalogue Get request.
func HandleWAFModulesGetSuccessfully(t *testing.T, fakeServer th.FakeServer) {
	fakeServer.Mux.HandleFunc("/v2.0/lbaas/waf_modules", func(w http.ResponseWriter, r *http.Request) {
		th.TestMethod(t, r, "GET")
		th.TestHeader(t, r, "X-Auth-Token", client.TokenID)
		th.TestHeader(t, r, "Accept", "application/json")

		fmt.Fprint(w, WAFModulesBody)
	})
}
