package wafmodules

import (
	"context"

	"github.com/gophercloud/gophercloud/v2"
)

// Get retrieves the WAF catalogue: what a WAF policy may refer to. The API
// returns it in one document, without pagination.
func Get(ctx context.Context, c *gophercloud.ServiceClient) (r GetResult) {
	resp, err := c.Get(ctx, rootURL(c), &r.Body, nil)
	_, r.Header, r.Err = gophercloud.ParseResponse(resp, err)
	return
}
