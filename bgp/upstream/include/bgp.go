//go:build with_bgp

package include

import (
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/service/bgp"
)

func registerBGPService(registry *service.Registry) {
	bgp.RegisterService(registry)
}
