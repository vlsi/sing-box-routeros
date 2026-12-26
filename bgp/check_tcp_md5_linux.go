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

	err = corebgp.SetTCPMD5Signature(fd, netip.MustParseAddr("127.0.0.1"), 32, "test")
	switch err {
	case nil:
	case syscall.ENOPROTOOPT:
		fmt.Fprintln(os.Stderr, "Kernel lacks TCP_MD5SIG_EXT, skipping TestSetTCPMD5Signature")
		fmt.Println("-skip=^TestSetTCPMD5Signature$")
	default:
		panic(err)
	}
}
