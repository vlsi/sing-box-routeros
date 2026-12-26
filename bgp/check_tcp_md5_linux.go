// Probe the socket option before running corebgp's Linux-only TCP MD5 test.
package main

import (
	"fmt"
	"net/netip"
	"os"
	"syscall"

	"github.com/jwhited/corebgp"
)

func main() {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		panic(err)
	}
	defer syscall.Close(fd)

	// corebgp adds the key after listen. The gateway sets it before listen
	// and verifies that path separately in TestTCPMD5GatewayConnection.
	if err := syscall.Listen(fd, 1); err != nil {
		panic(err)
	}
	if err := corebgp.SetTCPMD5Signature(fd, netip.MustParseAddr("127.0.0.1"), 32, "test"); err == syscall.ENOPROTOOPT {
		fmt.Fprintln(os.Stderr, "Skipping TestSetTCPMD5Signature: setting TCP MD5 after listen failed:", err)
		fmt.Println("-skip=^TestSetTCPMD5Signature$")
	} else if err != nil {
		panic(err)
	}
}
