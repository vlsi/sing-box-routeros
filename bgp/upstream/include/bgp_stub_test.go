//go:build !with_bgp

package include_test

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBGPServiceStub_RequiresWithBGPTag(t *testing.T) {
	_, err := box.New(box.Options{
		Context: include.Context(context.Background()),
		Options: option.Options{
			Log: &option.LogOptions{Disabled: true},
			Services: []option.Service{
				{
					Type:    C.TypeBGP,
					Tag:     "bgp-stub",
					Options: &option.BGPServiceOptions{},
				},
			},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "with_bgp")
}
