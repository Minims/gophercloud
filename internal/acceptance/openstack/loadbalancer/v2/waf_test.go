// Tag waf only: the WAF API is an OVH extension, so the functional jobs of the
// other tags would fail on an Octavia without it.
//
//go:build waf

package v2

import (
	"context"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/internal/acceptance/clients"
	"github.com/gophercloud/gophercloud/v2/internal/acceptance/tools"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/loadbalancers"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/wafmodules"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/wafpolicies"
	th "github.com/gophercloud/gophercloud/v2/testhelper"
)

const wafPolicyPrefix = "gophercloud-test-"

// newWAFClient returns the usual load balancer client, or, when
// OS_LOADBALANCER_ENDPOINT_OVERRIDE is set, a client built from OS_TOKEN and
// that endpoint, for a cloud whose catalogue endpoints are not reachable
// (API behind a tunnel).
func newWAFClient(t *testing.T) *gophercloud.ServiceClient {
	endpoint := os.Getenv("OS_LOADBALANCER_ENDPOINT_OVERRIDE")
	if endpoint == "" {
		client, err := clients.NewLoadBalancerV2Client()
		th.AssertNoErr(t, err)
		return client
	}
	token := os.Getenv("OS_TOKEN")
	if token == "" {
		t.Fatal("OS_LOADBALANCER_ENDPOINT_OVERRIDE needs OS_TOKEN")
	}
	endpoint = strings.TrimSuffix(endpoint, "/") + "/"
	return &gophercloud.ServiceClient{
		ProviderClient: &gophercloud.ProviderClient{TokenID: token},
		Endpoint:       endpoint,
		ResourceBase:   endpoint + "v2.0/",
		Type:           "load-balancer",
	}
}

func listWAFPolicies(t *testing.T, client *gophercloud.ServiceClient, opts wafpolicies.ListOpts) []wafpolicies.WAFPolicy {
	allPages, err := wafpolicies.List(client, opts).AllPages(context.TODO())
	th.AssertNoErr(t, err)
	allPolicies, err := wafpolicies.ExtractWAFPolicies(allPages)
	th.AssertNoErr(t, err)
	return allPolicies
}

func TestWAFModulesGet(t *testing.T) {
	client := newWAFClient(t)

	modules, err := wafmodules.Get(context.TODO(), client).Extract()
	th.AssertNoErr(t, err)

	t.Logf("engine %s, CRS %s of %v, %d profiles, %d rule groups, %d rules", modules.Engine, modules.CRSVersion,
		modules.CRSVersions, len(modules.Profiles), len(modules.RuleGroups), len(modules.Rules))
	tools.PrintResource(t, modules.Limits)
	tools.PrintResource(t, modules.CustomRules)
	tools.PrintResource(t, modules.EvaluationOrder)

	if len(modules.RuleGroups) == 0 || len(modules.Rules) == 0 {
		t.Fatalf("Empty WAF catalogue")
	}
	// The version a new policy takes is one a policy may name.
	th.AssertEquals(t, true, slices.Contains(modules.CRSVersions, modules.CRSVersion))
	th.AssertEquals(t, true, slices.Contains(modules.CustomRules.Actions, string(wafpolicies.CustomRuleActionAllow)))
	th.AssertEquals(t, true, slices.Contains(modules.CustomRules.Statuses, http.StatusForbidden))
	th.AssertEquals(t, true, slices.ContainsFunc(modules.CustomRules.ConditionTypes, func(c wafmodules.ConditionType) bool {
		return c.Type == string(wafpolicies.ConditionTypeHeader) && c.Key
	}))
	th.AssertEquals(t, true, modules.Limits.CustomRules > 0 && modules.Limits.CustomRuleConditions > 0 &&
		modules.Limits.CustomRuleValues > 0 && modules.Limits.CustomRuleValueLength > 0)
	// The custom rules run before the OWASP rules.
	stage := func(name string) int {
		return slices.IndexFunc(modules.EvaluationOrder, func(s wafmodules.Stage) bool { return s.Stage == name })
	}
	th.AssertEquals(t, true, stage("custom_rules") >= 0 && stage("custom_rules") < stage("owasp_request_rules"))
	// The access lists run before the custom rules.
	th.AssertEquals(t, true, stage("access_lists") >= 0 && stage("access_lists") < stage("custom_rules"))
	th.AssertEquals(t, true, modules.Limits.IPAllow > 0 && modules.Limits.IPBlock > 0)
	th.AssertEquals(t, true, slices.Contains(modules.Countries, "XX") && slices.Contains(modules.Countries, "XK"))
}

func TestWAFPoliciesList(t *testing.T) {
	client := newWAFClient(t)

	allPolicies := listWAFPolicies(t, client, wafpolicies.ListOpts{})
	for _, policy := range allPolicies {
		t.Logf("%s %s revision %d %s mode %s fail_mode %q", policy.ID, policy.Name, policy.Revision,
			policy.ProvisioningStatus, policy.Mode, policy.FailMode)
	}

	// Same list, one policy per page, to follow the "next" links.
	paged := listWAFPolicies(t, client, wafpolicies.ListOpts{Limit: 1, Sort: "id:asc"})
	th.AssertEquals(t, len(allPolicies), len(paged))
}

func TestWAFPoliciesCRUD(t *testing.T) {
	client := newWAFClient(t)
	ctx := context.TODO()

	modules, err := wafmodules.Get(ctx, client).Extract()
	th.AssertNoErr(t, err)

	// Written as the API returns them: a status on the BLOCK rule only, and
	// the source addresses as CIDRs.
	customRules := []wafpolicies.CustomRule{
		{
			Name:   "allow-office",
			Action: wafpolicies.CustomRuleActionAllow,
			Conditions: []wafpolicies.CustomRuleCondition{{
				Type:        wafpolicies.ConditionTypeSourceIP,
				CompareType: wafpolicies.CompareTypeInCIDR,
				Values:      []string{"203.0.113.0/24", "2001:db8:42::/48"},
			}},
		},
		{
			Name:   "admin-get-only",
			Action: wafpolicies.CustomRuleActionBlock,
			Status: http.StatusForbidden,
			Conditions: []wafpolicies.CustomRuleCondition{
				{
					Type:        wafpolicies.ConditionTypePath,
					CompareType: wafpolicies.CompareTypeStartsWith,
					Values:      []string{"/admin"},
				},
				{
					Type:        wafpolicies.ConditionTypeMethod,
					CompareType: wafpolicies.CompareTypeEqualTo,
					Values:      []string{"GET"},
					Invert:      true,
				},
			},
		},
		{
			Name:   "log-debug-header",
			Action: wafpolicies.CustomRuleActionLogOnly,
			Conditions: []wafpolicies.CustomRuleCondition{{
				Type:        wafpolicies.ConditionTypeHeader,
				Key:         "X-Debug",
				CompareType: wafpolicies.CompareTypeEqualTo,
				Values:      []string{"1", "true"},
			}},
		},
	}

	createOpts := wafpolicies.CreateOpts{
		Name:             tools.RandomString(wafPolicyPrefix, 8),
		Description:      "created by the gophercloud acceptance tests",
		Mode:             wafpolicies.ModeLogOnly,
		FailMode:         wafpolicies.FailModeClosed,
		OversizeHandling: wafpolicies.OversizeHandlingBlock,
		AccessLists: &wafpolicies.AccessLists{
			IPAllow:   []string{"203.0.113.0/24"},
			IPBlock:   []string{"198.51.100.7"},
			Countries: []string{"KP", "IR"},
		},
		CustomRules: customRules,
		OWASP: &wafpolicies.OWASPOpts{
			CRSVersion:               modules.CRSVersion,
			ParanoiaLevel:            2,
			OutboundAnomalyThreshold: 7,
			ResponseInspection:       wafpolicies.SwitchOn,
			ResponseDecompression:    wafpolicies.SwitchOn,
			RuleGroups:               &map[string]wafpolicies.RuleAction{"php": wafpolicies.RuleActionOff},
			RuleOverrides:            &[]wafpolicies.RuleOverride{{RuleID: 942100, Action: wafpolicies.RuleActionLogOnly}},
			Exclusions: &[]wafpolicies.Exclusion{{
				RuleIDs: []int{942100},
				Targets: []string{"ARGS:json"},
				Match: wafpolicies.ExclusionMatch{
					Type:        wafpolicies.MatchTypePath,
					CompareType: wafpolicies.CompareTypeStartsWith,
					Value:       "/api/upload",
				},
			}},
		},
	}

	policy, err := wafpolicies.Create(ctx, client, createOpts).Extract()
	th.AssertNoErr(t, err)
	t.Logf("Created WAF policy %s (%s)", policy.ID, policy.Name)
	defer func() {
		// Not found is fine: the test deletes the policy itself.
		err := wafpolicies.Delete(ctx, client, policy.ID).ExtractErr()
		if err != nil && !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			t.Errorf("Unable to delete WAF policy %s: %v", policy.ID, err)
		}
	}()

	tools.PrintResource(t, policy)
	th.AssertEquals(t, 1, policy.Revision)
	th.AssertEquals(t, wafpolicies.ProvisioningStatusActive, policy.ProvisioningStatus)
	th.AssertEquals(t, wafpolicies.FailModeClosed, policy.FailMode)
	th.AssertEquals(t, wafpolicies.OversizeHandlingBlock, policy.OversizeHandling)
	// Stored in CIDR form and sorted, with the default country mode.
	th.AssertDeepEquals(t, wafpolicies.AccessLists{
		IPAllow:     []string{"203.0.113.0/24"},
		IPBlock:     []string{"198.51.100.7/32"},
		CountryMode: wafpolicies.CountryModeBlockListed,
		Countries:   []string{"IR", "KP"},
	}, policy.AccessLists)
	th.AssertDeepEquals(t, customRules, policy.CustomRules)
	th.AssertEquals(t, modules.CRSVersion, policy.OWASP.CRSVersion)
	th.AssertEquals(t, 2, policy.OWASP.ParanoiaLevel)
	th.AssertEquals(t, 7, policy.OWASP.OutboundAnomalyThreshold)
	th.AssertEquals(t, wafpolicies.SwitchOn, policy.OWASP.ResponseInspection)
	th.AssertEquals(t, wafpolicies.SwitchOn, policy.OWASP.ResponseDecompression)
	th.AssertEquals(t, 1, len(policy.OWASP.Exclusions))

	got, err := wafpolicies.Get(ctx, client, policy.ID).Extract()
	th.AssertNoErr(t, err)
	th.AssertDeepEquals(t, policy, got)

	// A stale revision is refused with a 409.
	_, err = wafpolicies.Update(ctx, client, policy.ID, wafpolicies.UpdateOpts{
		Revision: policy.Revision + 7,
		Mode:     wafpolicies.ModeBlock,
	}).Extract()
	th.AssertEquals(t, true, gophercloud.ResponseCodeIs(err, http.StatusConflict))
	th.AssertEquals(t, true, wafpolicies.IsStaleRevision(err))
	t.Logf("Stale revision refused: %v", err)

	// The custom rules in another order: the list that is sent replaces the
	// stored one, and nothing else changes.
	reordered := slices.Clone(customRules)
	slices.Reverse(reordered)
	updated, err := wafpolicies.Update(ctx, client, policy.ID, wafpolicies.UpdateOpts{
		Revision:    policy.Revision,
		CustomRules: &reordered,
	}).Extract()
	th.AssertNoErr(t, err)
	th.AssertEquals(t, 2, updated.Revision)
	th.AssertDeepEquals(t, reordered, updated.CustomRules)
	th.AssertDeepEquals(t, policy.OWASP, updated.OWASP)
	th.AssertDeepEquals(t, policy.AccessLists, updated.AccessLists)

	// An update that clears the lists and the map, and changes nothing else.
	updated, err = wafpolicies.Update(ctx, client, policy.ID, wafpolicies.UpdateOpts{
		Revision:    updated.Revision,
		AccessLists: &wafpolicies.AccessLists{},
		CustomRules: &[]wafpolicies.CustomRule{},
		OWASP: &wafpolicies.OWASPOpts{
			RuleGroups:    &map[string]wafpolicies.RuleAction{},
			RuleOverrides: &[]wafpolicies.RuleOverride{},
			Exclusions:    &[]wafpolicies.Exclusion{},
		},
	}).Extract()
	th.AssertNoErr(t, err)
	tools.PrintResource(t, updated)
	th.AssertEquals(t, 3, updated.Revision)
	th.AssertEquals(t, 0, len(updated.CustomRules))
	th.AssertEquals(t, 0, len(updated.AccessLists.IPAllow)+len(updated.AccessLists.IPBlock)+len(updated.AccessLists.Countries))
	th.AssertEquals(t, 0, len(updated.OWASP.RuleGroups))
	th.AssertEquals(t, 0, len(updated.OWASP.RuleOverrides))
	th.AssertEquals(t, 0, len(updated.OWASP.Exclusions))
	th.AssertEquals(t, 2, updated.OWASP.ParanoiaLevel)
	th.AssertEquals(t, modules.CRSVersion, updated.OWASP.CRSVersion)
	th.AssertEquals(t, wafpolicies.SwitchOn, updated.OWASP.ResponseInspection)
	th.AssertEquals(t, policy.Name, updated.Name)
	// No Load Balancer uses the policy: nothing to push.
	th.AssertEquals(t, wafpolicies.ProvisioningStatusActive, updated.ProvisioningStatus)

	allPages, err := wafpolicies.ListRevisions(client, policy.ID).AllPages(ctx)
	th.AssertNoErr(t, err)
	revisions, err := wafpolicies.ExtractRevisions(allPages)
	th.AssertNoErr(t, err)
	th.AssertEquals(t, 3, len(revisions))
	th.AssertEquals(t, 3, revisions[0].Revision)
	th.AssertEquals(t, 1, revisions[2].Revision)
	th.AssertDeepEquals(t, reordered, revisions[1].CustomRules)
	th.AssertDeepEquals(t, policy.OWASP, revisions[2].OWASP)

	restored, err := wafpolicies.Restore(ctx, client, policy.ID, wafpolicies.RestoreOpts{
		Revision:        updated.Revision,
		RestoreRevision: 1,
	}).Extract()
	th.AssertNoErr(t, err)
	th.AssertEquals(t, 4, restored.Revision)
	th.AssertDeepEquals(t, policy.OWASP, restored.OWASP)
	th.AssertDeepEquals(t, customRules, restored.CustomRules)

	_, err = wafpolicies.Restore(ctx, client, policy.ID, wafpolicies.RestoreOpts{
		Revision:        restored.Revision,
		RestoreRevision: 99,
	}).Extract()
	th.AssertEquals(t, true, gophercloud.ResponseCodeIs(err, http.StatusNotFound))

	th.AssertNoErr(t, wafpolicies.Delete(ctx, client, policy.ID).ExtractErr())
	_, err = wafpolicies.Get(ctx, client, policy.ID).Extract()
	th.AssertEquals(t, true, gophercloud.ResponseCodeIs(err, http.StatusNotFound))

	for _, p := range listWAFPolicies(t, client, wafpolicies.ListOpts{}) {
		if p.ID == policy.ID {
			t.Errorf("WAF policy %s is still listed after its deletion", p.ID)
		}
	}
}

// TestWAFStatusGet only reads: the WAF status and the WAF policy of every
// Load Balancer that has one.
func TestWAFStatusGet(t *testing.T) {
	client := newWAFClient(t)
	ctx := context.TODO()

	allPages, err := loadbalancers.List(client, nil).AllPages(ctx)
	th.AssertNoErr(t, err)
	allLoadBalancers, err := loadbalancers.ExtractLoadBalancers(allPages)
	th.AssertNoErr(t, err)

	found := false
	for _, lb := range allLoadBalancers {
		if lb.WAFPolicyID == "" {
			_, err := loadbalancers.GetWAFStatus(ctx, client, lb.ID).Extract()
			th.AssertEquals(t, true, gophercloud.ResponseCodeIs(err, http.StatusNotFound))
			continue
		}
		found = true

		wafStatus, err := loadbalancers.GetWAFStatus(ctx, client, lb.ID).Extract()
		th.AssertNoErr(t, err)
		t.Logf("Load Balancer %s (%s)", lb.Name, lb.ID)
		tools.PrintResource(t, wafStatus)
		th.AssertEquals(t, lb.WAFPolicyID, wafStatus.WAFPolicyID)

		policy, err := wafpolicies.Get(ctx, client, lb.WAFPolicyID).Extract()
		th.AssertNoErr(t, err)
		tools.PrintResource(t, policy)

		roles := []loadbalancers.WAFAmphoraRole{loadbalancers.WAFAmphoraRoleMaster,
			loadbalancers.WAFAmphoraRoleBackup, loadbalancers.WAFAmphoraRoleStandalone}
		for _, amphora := range wafStatus.Amphorae {
			th.AssertEquals(t, true, slices.Contains(roles, amphora.Role))
			// An amphora announces the CRS patch releases of its image with a
			// push, and runs one of the line of the policy: 4.25.2 for 4.25.
			if wafStatus.Status == loadbalancers.WAFStateActive {
				th.AssertEquals(t, true, slices.ContainsFunc(amphora.CRSVersions, func(v string) bool {
					return strings.HasPrefix(v, policy.OWASP.CRSVersion+".")
				}))
			}
		}
	}
	if !found {
		t.Skip("No Load Balancer with a WAF policy")
	}
}
