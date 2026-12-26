//go:build with_bgp

package bgp

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jwhited/corebgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type scriptedAcceptListener struct {
	net.Listener
	mu     sync.Mutex
	errors []error
}

func (l *scriptedAcceptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.errors) > 0 {
		err := l.errors[0]
		l.errors = l.errors[1:]
		l.mu.Unlock()
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

func TestRetryingListener(t *testing.T) {
	t.Run("retries transient EMFILE without killing corebgp.Server or active peers", func(t *testing.T) {
		rawLis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := rawLis.Addr().(*net.TCPAddr).Port

		scripted := &scriptedAcceptListener{
			Listener: rawLis,
			errors:   []error{syscall.EMFILE, syscall.ECONNABORTED},
		}
		wrapped := newRetryingListener(scripted, nil)

		srv, err := corebgp.NewServer(netip.MustParseAddr("192.0.2.1"))
		require.NoError(t, err)

		establishedCh := make(chan struct{}, 1)
		err = srv.AddPeer(corebgp.PeerConfig{
			RemoteAddress: netip.MustParseAddr("127.0.0.1"),
			LocalAS:       65001,
			RemoteAS:      65002,
		}, &notifyPlugin{establishedCh: establishedCh}, corebgp.WithPassive(), corebgp.WithHoldTime(30))
		require.NoError(t, err)

		serveErrCh := make(chan error, 1)
		go func() {
			serveErrCh <- srv.Serve([]net.Listener{wrapped})
		}()
		t.Cleanup(func() {
			srv.Close()
			<-serveErrCh
		})

		// Active peer dials after the transient errors have been retried.
		clientSrv, err := corebgp.NewServer(netip.MustParseAddr("192.0.2.2"))
		require.NoError(t, err)
		require.NoError(t, clientSrv.AddPeer(corebgp.PeerConfig{
			RemoteAddress: netip.MustParseAddr("127.0.0.1"),
			LocalAS:       65002,
			RemoteAS:      65001,
		}, &notifyPlugin{}, corebgp.WithPort(port), corebgp.WithHoldTime(30),
			corebgp.WithConnectRetryTime(100*time.Millisecond), corebgp.WithIdleHoldTime(20*time.Millisecond)))
		clientDone := make(chan struct{})
		go func() {
			defer close(clientDone)
			_ = clientSrv.Serve(nil)
		}()
		t.Cleanup(func() {
			clientSrv.Close()
			<-clientDone
		})

		select {
		case <-establishedCh:
		case err := <-serveErrCh:
			t.Fatalf("Serve exited prematurely on transient Accept error: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("passive peer did not establish after transient EMFILE errors")
		}
	})

	t.Run("permanent accept error is returned without retrying", func(t *testing.T) {
		rawLis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = rawLis.Close() })

		permErr := errors.New("permanent listener failure")
		wrapped := newRetryingListener(&scriptedAcceptListener{
			Listener: rawLis,
			errors:   []error{permErr},
		}, nil)

		_, err = wrapped.Accept()
		assert.ErrorIs(t, err, permErr)
	})

	t.Run("Close aborts retry backoff promptly", func(t *testing.T) {
		rawLis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = rawLis.Close() })

		errs := make([]error, 20)
		for i := range errs {
			errs[i] = syscall.EMFILE
		}
		wrapped := newRetryingListener(&scriptedAcceptListener{
			Listener: rawLis,
			errors:   errs,
		}, nil)

		acceptDone := make(chan error, 1)
		go func() {
			_, acceptErr := wrapped.Accept()
			acceptDone <- acceptErr
		}()
		time.Sleep(30 * time.Millisecond)
		require.NoError(t, wrapped.Close())

		select {
		case err := <-acceptDone:
			assert.Error(t, err)
		case <-time.After(time.Second):
			t.Fatal("Accept() did not abort backoff promptly on Close()")
		}
	})
}

type notifyPlugin struct {
	establishedCh chan struct{}
}

func (p *notifyPlugin) GetCapabilities(_ corebgp.PeerConfig) []corebgp.Capability {
	return []corebgp.Capability{corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV4, corebgp.SAFI_UNICAST)}
}
func (p *notifyPlugin) OnOpenMessage(_ corebgp.PeerConfig, _ netip.Addr, _ []corebgp.Capability) *corebgp.Notification {
	return nil
}
func (p *notifyPlugin) OnEstablished(_ corebgp.PeerConfig, _ corebgp.UpdateMessageWriter) corebgp.UpdateMessageHandler {
	if p.establishedCh != nil {
		select {
		case p.establishedCh <- struct{}{}:
		default:
		}
	}
	return nil
}
func (p *notifyPlugin) OnClose(_ corebgp.PeerConfig) {}

func TestValidateMD5PasswordLength(t *testing.T) {
	t.Run("empty password is accepted regardless of platform", func(t *testing.T) {
		assert.NoError(t, validateMD5Password("", false))
		assert.NoError(t, validateMD5Password("", true))
	})
	t.Run("non-linux rejects non-empty password", func(t *testing.T) {
		err := validateMD5Password("secret", false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "only supported on Linux")
	})
	t.Run("80-byte password is accepted on Linux", func(t *testing.T) {
		assert.NoError(t, validateMD5Password(strings.Repeat("a", 80), true))
	})
	t.Run("81-byte password is rejected on Linux", func(t *testing.T) {
		err := validateMD5Password(strings.Repeat("a", 81), true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "80")
	})
}
