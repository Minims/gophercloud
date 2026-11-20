//go:build acceptance || networking || loadbalancer || waf

package v2

import (
	"context"
	"net/http"
	"os"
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

	t.Logf("engine %s, CRS %s, %d profiles, %d rule groups, %d rules", modules.Engine, modules.CRSVersion,
		len(modules.Profiles), len(modules.RuleGroups), len(modules.Rules))
	tools.PrintResource(t, modules.Limits)

	if len(modules.RuleGroups) == 0 || len(modules.Rules) == 0 {
		t.Fatalf("Empty WAF catalogue")
	}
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

	createOpts := wafpolicies.CreateOpts{
		Name:        tools.RandomString(wafPolicyPrefix, 8),
		Description: "created by the gophercloud acceptance tests",
		Mode:        wafpolicies.ModeLogOnly,
		FailMode:    wafpolicies.FailModeOpen,
		OWASP: &wafpolicies.OWASPOpts{
			ParanoiaLevel: 2,
			RuleGroups:    &map[string]wafpolicies.RuleAction{"php": wafpolicies.RuleActionOff},
			RuleOverrides: &[]wafpolicies.RuleOverride{{RuleID: 942100, Action: wafpolicies.RuleActionLogOnly}},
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
	if gophercloud.ResponseCodeIs(err, http.StatusBadRequest) {
		// A deployment older than the fail mode refuses the field.
		if fault, ok := wafpolicies.ExtractFault(err); ok && strings.Contains(fault.String, "fail_mode") {
			t.Logf("fail_mode is unknown to this deployment (%s): creating without it", fault.String)
			createOpts.FailMode = ""
			policy, err = wafpolicies.Create(ctx, client, createOpts).Extract()
		}
	}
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
	th.AssertEquals(t, 2, policy.OWASP.ParanoiaLevel)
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

	// An update that clears the lists and the map, and changes nothing else.
	updated, err := wafpolicies.Update(ctx, client, policy.ID, wafpolicies.UpdateOpts{
		Revision: policy.Revision,
		OWASP: &wafpolicies.OWASPOpts{
			RuleGroups:    &map[string]wafpolicies.RuleAction{},
			RuleOverrides: &[]wafpolicies.RuleOverride{},
			Exclusions:    &[]wafpolicies.Exclusion{},
		},
	}).Extract()
	th.AssertNoErr(t, err)
	tools.PrintResource(t, updated)
	th.AssertEquals(t, 2, updated.Revision)
	th.AssertEquals(t, 0, len(updated.OWASP.RuleGroups))
	th.AssertEquals(t, 0, len(updated.OWASP.RuleOverrides))
	th.AssertEquals(t, 0, len(updated.OWASP.Exclusions))
	th.AssertEquals(t, 2, updated.OWASP.ParanoiaLevel)
	th.AssertEquals(t, policy.Name, updated.Name)
	// No Load Balancer uses the policy: nothing to push.
	th.AssertEquals(t, wafpolicies.ProvisioningStatusActive, updated.ProvisioningStatus)

	allPages, err := wafpolicies.ListRevisions(client, policy.ID).AllPages(ctx)
	th.AssertNoErr(t, err)
	revisions, err := wafpolicies.ExtractRevisions(allPages)
	th.AssertNoErr(t, err)
	th.AssertEquals(t, 2, len(revisions))
	th.AssertEquals(t, 2, revisions[0].Revision)
	th.AssertEquals(t, 1, revisions[1].Revision)
	th.AssertDeepEquals(t, policy.OWASP, revisions[1].OWASP)

	restored, err := wafpolicies.Restore(ctx, client, policy.ID, wafpolicies.RestoreOpts{
		Revision:        updated.Revision,
		RestoreRevision: 1,
	}).Extract()
	th.AssertNoErr(t, err)
	th.AssertEquals(t, 3, restored.Revision)
	th.AssertDeepEquals(t, policy.OWASP, restored.OWASP)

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
	}
	if !found {
		t.Skip("No Load Balancer with a WAF policy")
	}
}
