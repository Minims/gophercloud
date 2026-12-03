package testing

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/wafpolicies"
	th "github.com/gophercloud/gophercloud/v2/testhelper"
	"github.com/gophercloud/gophercloud/v2/testhelper/client"
)

// customRulesBody holds the three example rules of the API contract, as the
// API returns them: no status without BLOCK, no key without a keyed type.
const customRulesBody = `[
				{
					"name": "allow-office",
					"action": "ALLOW",
					"conditions": [
						{"type": "SOURCE_IP", "compare_type": "IN_CIDR", "values": ["203.0.113.0/24", "2001:db8:42::/48"], "invert": false}
					]
				},
				{
					"name": "admin-get-only",
					"action": "BLOCK",
					"status": 403,
					"conditions": [
						{"type": "PATH", "compare_type": "STARTS_WITH", "values": ["/admin"], "invert": false},
						{"type": "METHOD", "compare_type": "EQUAL_TO", "values": ["GET"], "invert": true}
					]
				},
				{
					"name": "log-debug-header",
					"action": "LOG_ONLY",
					"conditions": [
						{"type": "HEADER", "key": "X-Debug", "compare_type": "EQUAL_TO", "values": ["1", "true"], "invert": false}
					]
				}
			]`

// accessListsBody holds the lists of the API contract example, as the API
// returns them: CIDR form, sorted.
const accessListsBody = `{"ip_allow": ["2001:db8:42::/48", "203.0.113.0/24"], "ip_block": ["198.51.100.7/32"], "country_mode": "BLOCK_LISTED", "countries": ["IR", "KP"]}`

// emptyAccessListsBody is the default block, as the API returns it.
const emptyAccessListsBody = `{"ip_allow": [], "ip_block": [], "country_mode": "BLOCK_LISTED", "countries": []}`

const owaspBody = `{
				"crs_version": "4.25.0",
				"paranoia_level": %d,
				"anomaly_threshold": 5,
				"outbound_anomaly_threshold": 4,
				"response_inspection": "OFF",
				"response_decompression": "OFF",
				"rule_groups": {"protocol": "LOG_ONLY", "php": "OFF"},
				"rule_overrides": [{"rule_id": 942100, "action": "LOG_ONLY"}],
				"exclusions": [
					{
						"rule_ids": [942100],
						"targets": ["ARGS:json"],
						"match": {"type": "PATH", "compare_type": "STARTS_WITH", "value": "/api/upload"}
					}
				]
			}`

// WAFPoliciesListBody contains the canned body of a WAF policy list response.
var WAFPoliciesListBody = fmt.Sprintf(`
{
	"waf_policies": [
		{
			"id": "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10",
			"project_id": "0c322d034b7443e89510aaaeed642c24",
			"tenant_id": "0c322d034b7443e89510aaaeed642c24",
			"name": "default-8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d",
			"description": "",
			"mode": "LOG_ONLY",
			"profile": "generic",
			"fail_mode": "OPEN",
			"oversize_handling": "PASS",
			"access_lists": %s,
			"custom_rules": %s,
			"owasp": %s,
			"revision": 4,
			"provisioning_status": "ACTIVE",
			"loadbalancers": [{"id": "8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d"}],
			"created_at": "2026-11-04T10:12:03",
			"updated_at": "2026-11-04T10:40:51"
		},
		{
			"id": "2f9d6a10-7c1b-4e5a-8f3d-6b0a1c2d3e4f",
			"project_id": "0c322d034b7443e89510aaaeed642c24",
			"tenant_id": "0c322d034b7443e89510aaaeed642c24",
			"name": "api-strict",
			"description": "Blocking policy for the API",
			"mode": "BLOCK",
			"profile": "generic",
			"fail_mode": "OPEN",
			"oversize_handling": "PASS",
			"access_lists": %s,
			"custom_rules": %s,
			"owasp": %s,
			"revision": 1,
			"provisioning_status": "ACTIVE",
			"loadbalancers": [],
			"created_at": "2026-11-04T11:02:17",
			"updated_at": null
		}
	],
	"waf_policies_links": []
}
`, accessListsBody, customRulesBody, fmt.Sprintf(owaspBody, 1), emptyAccessListsBody, "[]", fmt.Sprintf(owaspBody, 2))

// SingleWAFPolicyBody is the canned body of a Get request on an existing WAF policy.
var SingleWAFPolicyBody = fmt.Sprintf(`
{
	"waf_policy": {
		"id": "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10",
		"project_id": "0c322d034b7443e89510aaaeed642c24",
		"tenant_id": "0c322d034b7443e89510aaaeed642c24",
		"name": "default-8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d",
		"description": "",
		"mode": "LOG_ONLY",
		"profile": "generic",
		"fail_mode": "OPEN",
		"oversize_handling": "PASS",
		"access_lists": %s,
		"custom_rules": %s,
		"owasp": %s,
		"revision": 4,
		"provisioning_status": "ACTIVE",
		"loadbalancers": [{"id": "8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d"}],
		"created_at": "2026-11-04T10:12:03",
		"updated_at": "2026-11-04T10:40:51"
	}
}
`, accessListsBody, customRulesBody, fmt.Sprintf(owaspBody, 1))

// LabWAFPolicyBody is a lab answer of 2026-11-20 to a Get request.
const LabWAFPolicyBody = `{"waf_policy": {"id": "ac1fc865-9934-41b6-b88d-384f2af4e6f9", "project_id": "74b602d0f398486080656c5235f08b68", "name": "default-a182f053-5a7c-453d-9125-d1f972f561a1", "description": "reload 4", "mode": "BLOCK", "profile": "generic", "fail_mode": "OPEN", "custom_rules": [], "owasp": {"crs_version": "4.25.0", "paranoia_level": 1, "anomaly_threshold": 5, "outbound_anomaly_threshold": 4, "response_inspection": "OFF", "response_decompression": "OFF", "rule_groups": {}, "rule_overrides": [], "exclusions": []}, "revision": 144, "provisioning_status": "ACTIVE", "loadbalancers": [{"id": "a182f053-5a7c-453d-9125-d1f972f561a1"}], "created_at": "2026-11-20T13:29:18", "updated_at": "2026-11-20T17:21:03", "tenant_id": "74b602d0f398486080656c5235f08b68"}}`

// PostWAFPolicyBody is the canned body of a Create request response.
var PostWAFPolicyBody = fmt.Sprintf(`
{
	"waf_policy": {
		"id": "2f9d6a10-7c1b-4e5a-8f3d-6b0a1c2d3e4f",
		"project_id": "0c322d034b7443e89510aaaeed642c24",
		"tenant_id": "0c322d034b7443e89510aaaeed642c24",
		"name": "api-strict",
		"description": "Blocking policy for the API",
		"mode": "BLOCK",
		"profile": "generic",
		"fail_mode": "OPEN",
		"oversize_handling": "PASS",
		"access_lists": %s,
		"custom_rules": %s,
		"owasp": %s,
		"revision": 1,
		"provisioning_status": "ACTIVE",
		"loadbalancers": [],
		"created_at": "2026-11-04T11:02:17",
		"updated_at": null
	}
}
`, emptyAccessListsBody, "[]", fmt.Sprintf(owaspBody, 2))

// PutWAFPolicyBody is the canned body of an Update or a Restore request response.
var PutWAFPolicyBody = fmt.Sprintf(`
{
	"waf_policy": {
		"id": "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10",
		"project_id": "0c322d034b7443e89510aaaeed642c24",
		"tenant_id": "0c322d034b7443e89510aaaeed642c24",
		"name": "default-8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d",
		"description": "",
		"mode": "BLOCK",
		"profile": "generic",
		"fail_mode": "OPEN",
		"oversize_handling": "PASS",
		"access_lists": %s,
		"custom_rules": %s,
		"owasp": %s,
		"revision": 5,
		"provisioning_status": "PENDING_UPDATE",
		"loadbalancers": [{"id": "8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d"}],
		"created_at": "2026-11-04T10:12:03",
		"updated_at": "2026-11-04T10:41:00"
	}
}
`, accessListsBody, customRulesBody, fmt.Sprintf(owaspBody, 2))

// RevisionsListBody contains the canned body of a revision list response.
var RevisionsListBody = fmt.Sprintf(`
{
	"revisions": [
		{
			"revision": 5,
			"mode": "BLOCK",
			"profile": "generic",
			"fail_mode": "OPEN",
			"oversize_handling": "PASS",
			"access_lists": %s,
			"custom_rules": %s,
			"owasp": %s,
			"created_at": "2026-11-04T10:41:00"
		},
		{
			"revision": 4,
			"mode": "LOG_ONLY",
			"profile": "generic",
			"fail_mode": "OPEN",
			"oversize_handling": "PASS",
			"access_lists": %s,
			"custom_rules": %s,
			"owasp": %s,
			"created_at": "2026-11-04T10:40:51"
		}
	]
}
`, accessListsBody, customRulesBody, fmt.Sprintf(owaspBody, 2), accessListsBody, customRulesBody, fmt.Sprintf(owaspBody, 1))

// StaleRevisionBody is the fault body of an Update with a stale revision.
const StaleRevisionBody = `{"faultcode": "Client", "faultstring": "Revision 4 is not the current revision 5 of waf_policy 5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10.", "debuginfo": null}`

// PolicyPendingBody is the fault body of an Update on a policy that is being applied.
const PolicyPendingBody = `{"faultcode": "Client", "faultstring": "waf_policy 5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10 is immutable and cannot be updated.", "debuginfo": null}`

func customRules() []wafpolicies.CustomRule {
	return []wafpolicies.CustomRule{
		{
			Name:   "allow-office",
			Action: wafpolicies.CustomRuleActionAllow,
			Conditions: []wafpolicies.CustomRuleCondition{
				{Type: wafpolicies.ConditionTypeSourceIP, CompareType: wafpolicies.CompareTypeInCIDR, Values: []string{"203.0.113.0/24", "2001:db8:42::/48"}},
			},
		},
		{
			Name:   "admin-get-only",
			Action: wafpolicies.CustomRuleActionBlock,
			Status: 403,
			Conditions: []wafpolicies.CustomRuleCondition{
				{Type: wafpolicies.ConditionTypePath, CompareType: wafpolicies.CompareTypeStartsWith, Values: []string{"/admin"}},
				{Type: wafpolicies.ConditionTypeMethod, CompareType: wafpolicies.CompareTypeEqualTo, Values: []string{"GET"}, Invert: true},
			},
		},
		{
			Name:   "log-debug-header",
			Action: wafpolicies.CustomRuleActionLogOnly,
			Conditions: []wafpolicies.CustomRuleCondition{
				{Type: wafpolicies.ConditionTypeHeader, Key: "X-Debug", CompareType: wafpolicies.CompareTypeEqualTo, Values: []string{"1", "true"}},
			},
		},
	}
}

func accessLists() wafpolicies.AccessLists {
	return wafpolicies.AccessLists{
		IPAllow:     []string{"2001:db8:42::/48", "203.0.113.0/24"},
		IPBlock:     []string{"198.51.100.7/32"},
		CountryMode: wafpolicies.CountryModeBlockListed,
		Countries:   []string{"IR", "KP"},
	}
}

func emptyAccessLists() wafpolicies.AccessLists {
	return wafpolicies.AccessLists{
		IPAllow:     []string{},
		IPBlock:     []string{},
		CountryMode: wafpolicies.CountryModeBlockListed,
		Countries:   []string{},
	}
}

func owasp(paranoiaLevel int) wafpolicies.OWASP {
	return wafpolicies.OWASP{
		CRSVersion:               "4.25.0",
		ParanoiaLevel:            paranoiaLevel,
		AnomalyThreshold:         5,
		OutboundAnomalyThreshold: 4,
		ResponseInspection:       wafpolicies.SwitchOff,
		ResponseDecompression:    wafpolicies.SwitchOff,
		RuleGroups: map[string]wafpolicies.RuleAction{
			"protocol": wafpolicies.RuleActionLogOnly,
			"php":      wafpolicies.RuleActionOff,
		},
		RuleOverrides: []wafpolicies.RuleOverride{
			{RuleID: 942100, Action: wafpolicies.RuleActionLogOnly},
		},
		Exclusions: []wafpolicies.Exclusion{
			{
				RuleIDs: []int{942100},
				Targets: []string{"ARGS:json"},
				Match: wafpolicies.ExclusionMatch{
					Type:        wafpolicies.MatchTypePath,
					CompareType: wafpolicies.CompareTypeStartsWith,
					Value:       "/api/upload",
				},
			},
		},
	}
}

var (
	WAFPolicyDefault = wafpolicies.WAFPolicy{
		ID:                 "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10",
		ProjectID:          "0c322d034b7443e89510aaaeed642c24",
		Name:               "default-8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d",
		Mode:               wafpolicies.ModeLogOnly,
		Profile:            "generic",
		FailMode:           wafpolicies.FailModeOpen,
		OversizeHandling:   wafpolicies.OversizeHandlingPass,
		AccessLists:        accessLists(),
		CustomRules:        customRules(),
		OWASP:              owasp(1),
		Revision:           4,
		ProvisioningStatus: wafpolicies.ProvisioningStatusActive,
		LoadBalancers:      []wafpolicies.LoadBalancerID{{ID: "8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d"}},
		CreatedAt:          time.Date(2026, 11, 4, 10, 12, 3, 0, time.UTC),
		UpdatedAt:          time.Date(2026, 11, 4, 10, 40, 51, 0, time.UTC),
	}
	WAFPolicyAPIStrict = wafpolicies.WAFPolicy{
		ID:                 "2f9d6a10-7c1b-4e5a-8f3d-6b0a1c2d3e4f",
		ProjectID:          "0c322d034b7443e89510aaaeed642c24",
		Name:               "api-strict",
		Description:        "Blocking policy for the API",
		Mode:               wafpolicies.ModeBlock,
		Profile:            "generic",
		FailMode:           wafpolicies.FailModeOpen,
		OversizeHandling:   wafpolicies.OversizeHandlingPass,
		AccessLists:        emptyAccessLists(),
		CustomRules:        []wafpolicies.CustomRule{},
		OWASP:              owasp(2),
		Revision:           1,
		ProvisioningStatus: wafpolicies.ProvisioningStatusActive,
		LoadBalancers:      []wafpolicies.LoadBalancerID{},
		CreatedAt:          time.Date(2026, 11, 4, 11, 2, 17, 0, time.UTC),
	}
	WAFPolicyUpdated = wafpolicies.WAFPolicy{
		ID:                 "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10",
		ProjectID:          "0c322d034b7443e89510aaaeed642c24",
		Name:               "default-8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d",
		Mode:               wafpolicies.ModeBlock,
		Profile:            "generic",
		FailMode:           wafpolicies.FailModeOpen,
		OversizeHandling:   wafpolicies.OversizeHandlingPass,
		AccessLists:        accessLists(),
		CustomRules:        customRules(),
		OWASP:              owasp(2),
		Revision:           5,
		ProvisioningStatus: wafpolicies.ProvisioningStatusPendingUpdate,
		LoadBalancers:      []wafpolicies.LoadBalancerID{{ID: "8d7e2b41-6f1a-4c3e-b5d2-9e0f1a2b3c4d"}},
		CreatedAt:          time.Date(2026, 11, 4, 10, 12, 3, 0, time.UTC),
		UpdatedAt:          time.Date(2026, 11, 4, 10, 41, 0, 0, time.UTC),
	}
	RevisionFive = wafpolicies.Revision{
		Revision:         5,
		Mode:             wafpolicies.ModeBlock,
		Profile:          "generic",
		FailMode:         wafpolicies.FailModeOpen,
		OversizeHandling: wafpolicies.OversizeHandlingPass,
		AccessLists:      accessLists(),
		CustomRules:      customRules(),
		OWASP:            owasp(2),
		CreatedAt:        time.Date(2026, 11, 4, 10, 41, 0, 0, time.UTC),
	}
	RevisionFour = wafpolicies.Revision{
		Revision:         4,
		Mode:             wafpolicies.ModeLogOnly,
		Profile:          "generic",
		FailMode:         wafpolicies.FailModeOpen,
		OversizeHandling: wafpolicies.OversizeHandlingPass,
		AccessLists:      accessLists(),
		CustomRules:      customRules(),
		OWASP:            owasp(1),
		CreatedAt:        time.Date(2026, 11, 4, 10, 40, 51, 0, time.UTC),
	}
)

const policyPath = "/v2.0/lbaas/waf_policies/5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10"

// HandleWAFPolicyListSuccessfully sets up the test server to respond to a WAF policy List request.
func HandleWAFPolicyListSuccessfully(t *testing.T, fakeServer th.FakeServer) {
	fakeServer.Mux.HandleFunc("/v2.0/lbaas/waf_policies", func(w http.ResponseWriter, r *http.Request) {
		th.TestMethod(t, r, "GET")
		th.TestHeader(t, r, "X-Auth-Token", client.TokenID)

		w.Header().Add("Content-Type", "application/json")
		if err := r.ParseForm(); err != nil {
			t.Errorf("Failed to parse request form %v", err)
		}
		marker := r.Form.Get("marker")
		switch marker {
		case "":
			fmt.Fprint(w, WAFPoliciesListBody)
		case "2f9d6a10-7c1b-4e5a-8f3d-6b0a1c2d3e4f":
			fmt.Fprint(w, `{ "waf_policies": [] }`)
		default:
			t.Fatalf("/v2.0/lbaas/waf_policies invoked with unexpected marker=[%s]", marker)
		}
	})
}

// HandleWAFPolicyCreationSuccessfully sets up the test server to respond to a WAF policy creation request
// with a given response.
func HandleWAFPolicyCreationSuccessfully(t *testing.T, fakeServer th.FakeServer, response string) {
	fakeServer.Mux.HandleFunc("/v2.0/lbaas/waf_policies", func(w http.ResponseWriter, r *http.Request) {
		th.TestMethod(t, r, "POST")
		th.TestHeader(t, r, "X-Auth-Token", client.TokenID)
		th.TestJSONRequest(t, r, `{
			"waf_policy": {
				"name": "api-strict",
				"description": "Blocking policy for the API",
				"mode": "BLOCK",
				"profile": "generic",
				"fail_mode": "OPEN",
				"oversize_handling": "PASS",
				"access_lists": {},
				"owasp": {
					"crs_version": "4.25.0",
					"paranoia_level": 2,
					"anomaly_threshold": 5,
					"rule_groups": {"php": "OFF", "protocol": "LOG_ONLY"},
					"rule_overrides": [{"rule_id": 942100, "action": "LOG_ONLY"}],
					"exclusions": [
						{
							"rule_ids": [942100],
							"targets": ["ARGS:json"],
							"match": {"type": "PATH", "compare_type": "STARTS_WITH", "value": "/api/upload"}
						}
					]
				}
			}
		}`)

		w.Header().Add("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, response)
	})
}

// HandleWAFPolicyGetSuccessfully sets up the test server to respond to a WAF policy Get request.
func HandleWAFPolicyGetSuccessfully(t *testing.T, fakeServer th.FakeServer) {
	fakeServer.Mux.HandleFunc(policyPath, func(w http.ResponseWriter, r *http.Request) {
		th.TestMethod(t, r, "GET")
		th.TestHeader(t, r, "X-Auth-Token", client.TokenID)
		th.TestHeader(t, r, "Accept", "application/json")

		fmt.Fprint(w, SingleWAFPolicyBody)
	})
}

// HandleWAFPolicyUpdate sets up the test server to respond to a WAF policy Update request: it checks
// the request body and answers with the given status and body.
func HandleWAFPolicyUpdate(t *testing.T, fakeServer th.FakeServer, request string, status int, response string) {
	fakeServer.Mux.HandleFunc(policyPath, func(w http.ResponseWriter, r *http.Request) {
		th.TestMethod(t, r, "PUT")
		th.TestHeader(t, r, "X-Auth-Token", client.TokenID)
		th.TestHeader(t, r, "Accept", "application/json")
		th.TestHeader(t, r, "Content-Type", "application/json")
		th.TestJSONRequest(t, r, request)

		w.Header().Add("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, response)
	})
}

// HandleWAFPolicyDeletionSuccessfully sets up the test server to respond to a WAF policy deletion request.
func HandleWAFPolicyDeletionSuccessfully(t *testing.T, fakeServer th.FakeServer) {
	fakeServer.Mux.HandleFunc(policyPath, func(w http.ResponseWriter, r *http.Request) {
		th.TestMethod(t, r, "DELETE")
		th.TestHeader(t, r, "X-Auth-Token", client.TokenID)

		w.WriteHeader(http.StatusNoContent)
	})
}

// HandleRevisionListSuccessfully sets up the test server to respond to a revision List request.
func HandleRevisionListSuccessfully(t *testing.T, fakeServer th.FakeServer) {
	fakeServer.Mux.HandleFunc(policyPath+"/revisions", func(w http.ResponseWriter, r *http.Request) {
		th.TestMethod(t, r, "GET")
		th.TestHeader(t, r, "X-Auth-Token", client.TokenID)

		w.Header().Add("Content-Type", "application/json")
		fmt.Fprint(w, RevisionsListBody)
	})
}

// HandleWAFPolicyRestoreSuccessfully sets up the test server to respond to a WAF policy Restore request.
func HandleWAFPolicyRestoreSuccessfully(t *testing.T, fakeServer th.FakeServer) {
	fakeServer.Mux.HandleFunc(policyPath+"/restore", func(w http.ResponseWriter, r *http.Request) {
		th.TestMethod(t, r, "PUT")
		th.TestHeader(t, r, "X-Auth-Token", client.TokenID)
		th.TestJSONRequest(t, r, `{"waf_policy": {"revision": 4, "restore_revision": 3}}`)

		w.Header().Add("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, PutWAFPolicyBody)
	})
}
