package testing

import (
	"context"
	"testing"

	fake "github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/testhelper"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/wafmodules"
	th "github.com/gophercloud/gophercloud/v2/testhelper"
)

func TestGetWAFModules(t *testing.T) {
	fakeServer := th.SetupHTTP()
	defer fakeServer.Teardown()
	HandleWAFModulesGetSuccessfully(t, fakeServer)

	actual, err := wafmodules.Get(context.TODO(), fake.ServiceClient(fakeServer)).Extract()
	if err != nil {
		t.Fatalf("Unexpected Get error: %v", err)
	}

	th.CheckDeepEquals(t, WAFModules, *actual)
}
