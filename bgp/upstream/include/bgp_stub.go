//go:build !with_bgp

package include

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func registerBGPService(registry *service.Registry) {
	service.Register[option.BGPServiceOptions](registry, C.TypeBGP, func(ctx context.Context, logger log.ContextLogger, tag string, options option.BGPServiceOptions) (adapter.Service, error) {
		return nil, E.New(`BGP is not included in this build, rebuild with -tags with_bgp`)
	})
}
