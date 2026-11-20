/*
Package wafmodules provides the WAF catalogue of the OpenStack Load-balancing
service (OVH extension): the CRS version, the profiles, the rule groups, the
rules and the limits a WAF policy may refer to (see package wafpolicies).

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
*/
package wafmodules
