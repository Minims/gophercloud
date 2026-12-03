package testing

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	fake "github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/testhelper"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/wafpolicies"
	"github.com/gophercloud/gophercloud/v2/pagination"
	th "github.com/gophercloud/gophercloud/v2/testhelper"
)

const policyID = "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10"

func TestListWAFPolicies(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleWAFPolicyListSuccessfully(t, fakeServer)

	pages := 0
	err := wafpolicies.List(fake.ServiceClient(fakeServer), wafpolicies.ListOpts{}).EachPage(context.TODO(), func(_ context.Context, page pagination.Page) (bool, error) {
		pages++

		actual, err := wafpolicies.ExtractWAFPolicies(page)
		if err != nil {
			return false, err
		}

		if len(actual) != 2 {
			t.Fatalf("Expected 2 WAF policies, got %d", len(actual))
		}
		th.CheckDeepEquals(t, WAFPolicyDefault, actual[0])
		th.CheckDeepEquals(t, WAFPolicyAPIStrict, actual[1])

		return true, nil
	})

	th.AssertNoErr(t, err)

	if pages != 1 {
		t.Errorf("Expected 1 page, saw %d", pages)
	}
}

func TestListAllWAFPolicies(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleWAFPolicyListSuccessfully(t, fakeServer)

	allPages, err := wafpolicies.List(fake.ServiceClient(fakeServer), wafpolicies.ListOpts{}).AllPages(context.TODO())
	th.AssertNoErr(t, err)
	actual, err := wafpolicies.ExtractWAFPolicies(allPages)
	th.AssertNoErr(t, err)
	th.CheckDeepEquals(t, WAFPolicyDefault, actual[0])
	th.CheckDeepEquals(t, WAFPolicyAPIStrict, actual[1])
}

func TestListWAFPoliciesQuery(t *testing.T) {
	actual, err := wafpolicies.ListOpts{
		Name:               "api-strict",
		ProvisioningStatus: wafpolicies.ProvisioningStatusActive,
		Limit:              10,
		Sort:               "name:asc",
		Fields:             []string{"id", "revision"},
	}.ToWAFPolicyListQuery()
	th.AssertNoErr(t, err)
	th.AssertEquals(t, "?fields=id&fields=revision&limit=10&name=api-strict&provisioning_status=ACTIVE&sort=name%3Aasc", actual)
}

func TestCreateWAFPolicy(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleWAFPolicyCreationSuccessfully(t, fakeServer, PostWAFPolicyBody)

	actual, err := wafpolicies.Create(context.TODO(), fake.ServiceClient(fakeServer), wafpolicies.CreateOpts{
		Name:             "api-strict",
		Description:      "Blocking policy for the API",
		Mode:             wafpolicies.ModeBlock,
		Profile:          "generic",
		FailMode:         wafpolicies.FailModeOpen,
		OversizeHandling: wafpolicies.OversizeHandlingPass,
		AccessLists:      &wafpolicies.AccessLists{},
		OWASP: &wafpolicies.OWASPOpts{
			CRSVersion:       "4.25.0",
			ParanoiaLevel:    2,
			AnomalyThreshold: 5,
			RuleGroups: &map[string]wafpolicies.RuleAction{
				"php":      wafpolicies.RuleActionOff,
				"protocol": wafpolicies.RuleActionLogOnly,
			},
			RuleOverrides: &[]wafpolicies.RuleOverride{
				{RuleID: 942100, Action: wafpolicies.RuleActionLogOnly},
			},
			Exclusions: &[]wafpolicies.Exclusion{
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
		},
	}).Extract()
	th.AssertNoErr(t, err)

	th.CheckDeepEquals(t, WAFPolicyAPIStrict, *actual)
}

func TestCreateWAFPolicyMinimal(t *testing.T) {
	actual, err := wafpolicies.CreateOpts{Name: "api-strict"}.ToWAFPolicyCreateMap()
	th.AssertNoErr(t, err)
	th.AssertJSONEquals(t, `{"waf_policy": {"name": "api-strict"}}`, actual)
}

func TestCreateWAFPolicyCustomRules(t *testing.T) {
	actual, err := wafpolicies.CreateOpts{Name: "api-strict", CustomRules: customRules()}.ToWAFPolicyCreateMap()
	th.AssertNoErr(t, err)
	th.AssertJSONEquals(t, fmt.Sprintf(`{"waf_policy": {"name": "api-strict", "custom_rules": %s}}`, customRulesBody), actual)
}

func TestRequiredCreateOpts(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()

	res := wafpolicies.Create(context.TODO(), fake.ServiceClient(fakeServer), wafpolicies.CreateOpts{})
	if res.Err == nil {
		t.Fatalf("Expected error, got none")
	}
}

func TestGetWAFPolicy(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleWAFPolicyGetSuccessfully(t, fakeServer)

	actual, err := wafpolicies.Get(context.TODO(), fake.ServiceClient(fakeServer), policyID).Extract()
	if err != nil {
		t.Fatalf("Unexpected Get error: %v", err)
	}

	th.CheckDeepEquals(t, WAFPolicyDefault, *actual)
}

func TestExtractLabWAFPolicy(t *testing.T) {
	var res wafpolicies.GetResult
	th.AssertNoErr(t, json.Unmarshal([]byte(LabWAFPolicyBody), &res.Body))
	actual, err := res.Extract()
	th.AssertNoErr(t, err)

	th.AssertEquals(t, 144, actual.Revision)
	th.AssertEquals(t, "4.25.0", actual.OWASP.CRSVersion)
	th.CheckDeepEquals(t, []wafpolicies.CustomRule{}, actual.CustomRules)
}

func TestUpdateWAFPolicy(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleWAFPolicyUpdate(t, fakeServer,
		`{"waf_policy": {"mode": "BLOCK", "owasp": {"paranoia_level": 2}, "revision": 4}}`,
		http.StatusAccepted, PutWAFPolicyBody)

	actual, err := wafpolicies.Update(context.TODO(), fake.ServiceClient(fakeServer), policyID, wafpolicies.UpdateOpts{
		Revision: 4,
		Mode:     wafpolicies.ModeBlock,
		OWASP:    &wafpolicies.OWASPOpts{ParanoiaLevel: 2},
	}).Extract()
	if err != nil {
		t.Fatalf("Unexpected Update error: %v", err)
	}

	th.CheckDeepEquals(t, WAFPolicyUpdated, *actual)
}

// An Update sends only the fields that are set, and sends an empty list or
// map (never null) for a list or a map to clear.
func TestUpdateWAFPolicyMap(t *testing.T) {
	readRules := customRules()
	readLists := accessLists()
	name := "new-name"
	description := ""
	var nilOverrides []wafpolicies.RuleOverride
	var nilGroups map[string]wafpolicies.RuleAction

	for _, tc := range []struct {
		name     string
		opts     wafpolicies.UpdateOpts
		expected string
	}{
		{
			name:     "revision only",
			opts:     wafpolicies.UpdateOpts{Revision: 4},
			expected: `{"waf_policy": {"revision": 4}}`,
		},
		{
			name:     "name and empty description",
			opts:     wafpolicies.UpdateOpts{Revision: 4, Name: &name, Description: &description},
			expected: `{"waf_policy": {"revision": 4, "name": "new-name", "description": ""}}`,
		},
		{
			name: "response inspection",
			opts: wafpolicies.UpdateOpts{Revision: 4, FailMode: wafpolicies.FailModeClosed, OversizeHandling: wafpolicies.OversizeHandlingBlock, OWASP: &wafpolicies.OWASPOpts{
				ResponseInspection:       wafpolicies.SwitchOn,
				ResponseDecompression:    wafpolicies.SwitchOn,
				OutboundAnomalyThreshold: 8,
			}},
			expected: `{"waf_policy": {"revision": 4, "fail_mode": "CLOSED", "oversize_handling": "BLOCK", "owasp": {"response_inspection": "ON", "response_decompression": "ON", "outbound_anomaly_threshold": 8}}}`,
		},
		{
			name:     "access lists as they were read",
			opts:     wafpolicies.UpdateOpts{Revision: 4, AccessLists: &readLists},
			expected: fmt.Sprintf(`{"waf_policy": {"revision": 4, "access_lists": %s}}`, accessListsBody),
		},
		{
			name: "access lists with a field left out",
			opts: wafpolicies.UpdateOpts{Revision: 4, AccessLists: &wafpolicies.AccessLists{
				CountryMode: wafpolicies.CountryModeAllowListed,
				Countries:   []string{"FR", "XX"},
			}},
			expected: `{"waf_policy": {"revision": 4, "access_lists": {"country_mode": "ALLOW_LISTED", "countries": ["FR", "XX"]}}}`,
		},
		{
			name:     "clear the access lists",
			opts:     wafpolicies.UpdateOpts{Revision: 4, AccessLists: &wafpolicies.AccessLists{}},
			expected: `{"waf_policy": {"revision": 4, "access_lists": {}}}`,
		},
		{
			name:     "CRS version",
			opts:     wafpolicies.UpdateOpts{Revision: 4, OWASP: &wafpolicies.OWASPOpts{CRSVersion: "4.25.0"}},
			expected: `{"waf_policy": {"revision": 4, "owasp": {"crs_version": "4.25.0"}}}`,
		},
		{
			name:     "custom rules as they were read",
			opts:     wafpolicies.UpdateOpts{Revision: 4, CustomRules: &readRules},
			expected: fmt.Sprintf(`{"waf_policy": {"revision": 4, "custom_rules": %s}}`, customRulesBody),
		},
		{
			name:     "clear the custom rules with an empty list",
			opts:     wafpolicies.UpdateOpts{Revision: 4, CustomRules: &[]wafpolicies.CustomRule{}},
			expected: `{"waf_policy": {"revision": 4, "custom_rules": []}}`,
		},
		{
			name:     "clear the custom rules with a pointer to a nil list",
			opts:     wafpolicies.UpdateOpts{Revision: 4, CustomRules: new([]wafpolicies.CustomRule), OWASP: &wafpolicies.OWASPOpts{ParanoiaLevel: 2}},
			expected: `{"waf_policy": {"revision": 4, "custom_rules": [], "owasp": {"paranoia_level": 2}}}`,
		},
		{
			name: "clear with empty values",
			opts: wafpolicies.UpdateOpts{Revision: 4, OWASP: &wafpolicies.OWASPOpts{
				RuleGroups:    &map[string]wafpolicies.RuleAction{},
				RuleOverrides: &[]wafpolicies.RuleOverride{},
				Exclusions:    &[]wafpolicies.Exclusion{},
			}},
			expected: `{"waf_policy": {"revision": 4, "owasp": {"rule_groups": {}, "rule_overrides": [], "exclusions": []}}}`,
		},
		{
			name: "clear with pointers to nil values",
			opts: wafpolicies.UpdateOpts{Revision: 4, OWASP: &wafpolicies.OWASPOpts{
				RuleGroups:    &nilGroups,
				RuleOverrides: &nilOverrides,
				Exclusions:    new([]wafpolicies.Exclusion),
			}},
			expected: `{"waf_policy": {"revision": 4, "owasp": {"rule_groups": {}, "rule_overrides": [], "exclusions": []}}}`,
		},
		{
			name: "exclusion without target",
			opts: wafpolicies.UpdateOpts{Revision: 4, OWASP: &wafpolicies.OWASPOpts{
				Exclusions: &[]wafpolicies.Exclusion{{
					RuleIDs: []int{942100},
					Match: wafpolicies.ExclusionMatch{
						Type:        wafpolicies.MatchTypeHostName,
						CompareType: wafpolicies.CompareTypeEqualTo,
						Value:       "shop.example.com",
					},
				}},
			}},
			expected: `{"waf_policy": {"revision": 4, "owasp": {"exclusions": [{"rule_ids": [942100], "match": {"type": "HOST_NAME", "compare_type": "EQUAL_TO", "value": "shop.example.com"}}]}}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.opts.ToWAFPolicyUpdateMap()
			th.AssertNoErr(t, err)
			th.AssertJSONEquals(t, tc.expected, actual)
		})
	}
}

func TestUpdateWAFPolicyRequiresRevision(t *testing.T) {
	_, err := wafpolicies.UpdateOpts{Mode: wafpolicies.ModeBlock}.ToWAFPolicyUpdateMap()
	if err == nil {
		t.Fatalf("Expected error, got none")
	}
}

func TestUpdateWAFPolicyConflicts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		stale bool
	}{
		{"stale revision", StaleRevisionBody, true},
		{"policy pending", PolicyPendingBody, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeServer := th.SetupHTTP()
			defer fakeServer.Teardown()
			HandleWAFPolicyUpdate(t, fakeServer, `{"waf_policy": {"mode": "BLOCK", "revision": 4}}`, http.StatusConflict, tc.body)

			_, err := wafpolicies.Update(context.TODO(), fake.ServiceClient(fakeServer), policyID, wafpolicies.UpdateOpts{
				Revision: 4,
				Mode:     wafpolicies.ModeBlock,
			}).Extract()

			th.AssertEquals(t, true, gophercloud.ResponseCodeIs(err, http.StatusConflict))
			th.AssertEquals(t, tc.stale, wafpolicies.IsStaleRevision(err))

			fault, ok := wafpolicies.ExtractFault(err)
			th.AssertEquals(t, true, ok)
			th.AssertEquals(t, "Client", fault.Code)
		})
	}
}

func TestExtractFaultOtherErrors(t *testing.T) {
	_, ok := wafpolicies.ExtractFault(nil)
	th.AssertEquals(t, false, ok)
	_, ok = wafpolicies.ExtractFault(gophercloud.ErrUnexpectedResponseCode{Actual: 401, Body: []byte(`{"error": {"code": 401}}`)})
	th.AssertEquals(t, false, ok)
	th.AssertEquals(t, false, wafpolicies.IsStaleRevision(nil))
}

func TestDeleteWAFPolicy(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleWAFPolicyDeletionSuccessfully(t, fakeServer)

	res := wafpolicies.Delete(context.TODO(), fake.ServiceClient(fakeServer), policyID)
	th.AssertNoErr(t, res.Err)
}

func TestListRevisions(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleRevisionListSuccessfully(t, fakeServer)

	allPages, err := wafpolicies.ListRevisions(fake.ServiceClient(fakeServer), policyID).AllPages(context.TODO())
	th.AssertNoErr(t, err)
	actual, err := wafpolicies.ExtractRevisions(allPages)
	th.AssertNoErr(t, err)

	th.CheckDeepEquals(t, []wafpolicies.Revision{RevisionFive, RevisionFour}, actual)
}

func TestRestoreWAFPolicy(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleWAFPolicyRestoreSuccessfully(t, fakeServer)

	actual, err := wafpolicies.Restore(context.TODO(), fake.ServiceClient(fakeServer), policyID, wafpolicies.RestoreOpts{
		Revision:        4,
		RestoreRevision: 3,
	}).Extract()
	th.AssertNoErr(t, err)

	th.CheckDeepEquals(t, WAFPolicyUpdated, *actual)
}

func TestRequiredRestoreOpts(t *testing.T) {
	_, err := wafpolicies.RestoreOpts{Revision: 4}.ToWAFPolicyRestoreMap()
	if err == nil {
		t.Fatalf("Expected error, got none")
	}
}
