/*
Package wafmodules provides the WAF catalogue of the OpenStack Load-balancing
service (OVH extension): the CRS versions, the profiles, the rule groups, the
rules, the limits, what the custom rules accept, the country codes of the
access lists and the evaluation order of a WAF policy (see package
wafpolicies).

Example to Get the WAF Catalogue

	modules, err := wafmodules.Get(context.TODO(), lbClient).Extract()
	if err != nil {
		panic(err)
	}

	fmt.Printf("%s with CRS %s\n", modules.Engine, modules.CRSVersion)

	for _, group := range modules.RuleGroups {
		fmt.Printf("%s (%s): %v\n", group.Name, group.Phase, group.IDRanges)
	}

	fmt.Printf("at most %d rule overrides\n", modules.Limits.RuleOverrides)

	fmt.Printf("a policy may run CRS %v\n", modules.CRSVersions)

	fmt.Printf("at most %d ip_block entries, countries %v\n", modules.Limits.IPBlock, modules.Countries)

	for _, conditionType := range modules.CustomRules.ConditionTypes {
		fmt.Printf("%s: %v\n", conditionType.Type, conditionType.CompareTypes)
	}

	for _, stage := range modules.EvaluationOrder {
		fmt.Printf("%s: %s\n", stage.Stage, stage.Description)
	}
*/
package wafmodules
