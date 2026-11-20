/*
Package wafpolicies provides information and interaction with the WAF policies
of the OpenStack Load-balancing service (OVH extension).

A Load Balancer created with an octavia-waf flavor gets its own WAF policy,
whose ID is the WAFPolicyID of the Load Balancer. A policy has a revision,
incremented by each accepted Update or Restore. When a Load Balancer uses the
policy, a change is pushed asynchronously: poll loadbalancers.GetWAFStatus
until its status is ACTIVE and its applied revision is the new revision.

Example to List WAF Policies

	listOpts := wafpolicies.ListOpts{
		ProvisioningStatus: wafpolicies.ProvisioningStatusActive,
	}

	allPages, err := wafpolicies.List(lbClient, listOpts).AllPages(context.TODO())
	if err != nil {
		panic(err)
	}

	allPolicies, err := wafpolicies.ExtractWAFPolicies(allPages)
	if err != nil {
		panic(err)
	}

	for _, policy := range allPolicies {
		fmt.Printf("%+v\n", policy)
	}

Example to Create a WAF Policy

	createOpts := wafpolicies.CreateOpts{
		Name:        "api-strict",
		Description: "Blocking policy for the API",
		Mode:        wafpolicies.ModeBlock,
		OWASP: &wafpolicies.OWASPOpts{
			ParanoiaLevel: 2,
			RuleGroups: &map[string]wafpolicies.RuleAction{
				"php": wafpolicies.RuleActionOff,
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
	}

	policy, err := wafpolicies.Create(context.TODO(), lbClient, createOpts).Extract()
	if err != nil {
		panic(err)
	}

Example to Get a WAF Policy

	policyID := "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10"
	policy, err := wafpolicies.Get(context.TODO(), lbClient, policyID).Extract()
	if err != nil {
		panic(err)
	}

# Example to Update a WAF Policy

Only the fields that are set are sent. The revision is the one that was read.

	policyID := "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10"
	updateOpts := wafpolicies.UpdateOpts{
		Revision: policy.Revision,
		Mode:     wafpolicies.ModeBlock,
		OWASP: &wafpolicies.OWASPOpts{
			ParanoiaLevel: 2,
		},
	}

	policy, err := wafpolicies.Update(context.TODO(), lbClient, policyID, updateOpts).Extract()
	if err != nil {
		panic(err)
	}

# Example to Clear the Rule Overrides, Exclusions and Rule Groups of a WAF Policy

A pointer to an empty list or map is sent as such and clears the stored one.
A nil pointer leaves the stored one unchanged.

	policyID := "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10"
	updateOpts := wafpolicies.UpdateOpts{
		Revision: policy.Revision,
		OWASP: &wafpolicies.OWASPOpts{
			RuleOverrides: &[]wafpolicies.RuleOverride{},
			Exclusions:    &[]wafpolicies.Exclusion{},
			RuleGroups:    &map[string]wafpolicies.RuleAction{},
		},
	}

	policy, err := wafpolicies.Update(context.TODO(), lbClient, policyID, updateOpts).Extract()
	if err != nil {
		panic(err)
	}

Example to Handle the Errors of an Update or a Restore

	_, err := wafpolicies.Update(context.TODO(), lbClient, policyID, updateOpts).Extract()
	switch {
	case err == nil:
	case wafpolicies.IsStaleRevision(err):
		// 409: someone else changed the policy. Get it again and retry.
	case gophercloud.ResponseCodeIs(err, http.StatusConflict):
		// 409: the policy or one of its Load Balancers is busy. Retry later.
	case gophercloud.ResponseCodeIs(err, http.StatusNotFound):
		// 404: no such policy (or no such revision, for a Restore).
	case gophercloud.ResponseCodeIs(err, http.StatusBadRequest):
		// 400: validation error.
	case gophercloud.ResponseCodeIs(err, http.StatusRequestEntityTooLarge):
		// 413: a list of the policy is over its limit.
	case gophercloud.ResponseCodeIs(err, http.StatusForbidden):
		// 403: access refused, or maximum of policies reached (Create).
	}
	if fault, ok := wafpolicies.ExtractFault(err); ok {
		fmt.Println(fault.String)
	}

Example to Delete a WAF Policy

	policyID := "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10"
	err := wafpolicies.Delete(context.TODO(), lbClient, policyID).ExtractErr()
	if err != nil {
		panic(err)
	}

Example to List the Revisions of a WAF Policy

	policyID := "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10"
	allPages, err := wafpolicies.ListRevisions(lbClient, policyID).AllPages(context.TODO())
	if err != nil {
		panic(err)
	}

	allRevisions, err := wafpolicies.ExtractRevisions(allPages)
	if err != nil {
		panic(err)
	}

Example to Restore a Revision of a WAF Policy

	policyID := "5b1f7c3e-0d6c-4f86-9a0e-3c2f4b7d9a10"
	restoreOpts := wafpolicies.RestoreOpts{
		Revision:        policy.Revision,
		RestoreRevision: 4,
	}

	policy, err := wafpolicies.Restore(context.TODO(), lbClient, policyID, restoreOpts).Extract()
	if err != nil {
		panic(err)
	}
*/
package wafpolicies
