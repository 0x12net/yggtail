package core

import (
	"context"
	"errors"
	"net"
	"net/url"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

type scriptedListener struct {
	net.Listener
	accept func() (net.Conn, error)
}

func (l *scriptedListener) Accept() (net.Conn, error) { return l.accept() }

func TestListenerRecoversAccept(t *testing.T) {
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	require_NoError(t, err)
	addr := socket.Addr()
	var accepts, opens atomic.Int32
	ready := make(chan struct{})
	first := &scriptedListener{socket, func() (net.Conn, error) {
		if accepts.Add(1) == 1 {
			return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
		}
		return nil, net.ErrClosed
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	listener := newRecoveringListener(ctx, first, func() (net.Listener, error) {
		if opens.Add(1) == 1 {
			return nil, errors.New("bind unavailable")
		}
		replacement, err := net.Listen("tcp4", addr.String())
		if err == nil {
			close(ready)
		}
		return replacement, err
	}, newAuthCore(t).log)
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			_ = c.Close()
		}
		done <- err
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("rebind did not recover")
	}
	c, err := net.DialTimeout("tcp4", addr.String(), time.Second)
	require_NoError(t, err)
	defer c.Close()
	select {
	case err := <-done:
		require_NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("replacement listener failed to accept")
	}
	if accepts.Load() != 2 || opens.Load() != 2 || listener.Addr().String() != addr.String() {
		t.Fatalf("accepts %d opens %d addr %v", accepts.Load(), opens.Load(), listener.Addr())
	}
}

func TestListenerCancelDuringRebind(t *testing.T) {
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	require_NoError(t, err)
	first := &scriptedListener{socket, func() (net.Conn, error) { return nil, net.ErrClosed }}
	started, resume := make(chan struct{}), make(chan struct{})
	listener := newRecoveringListener(t.Context(), first, func() (net.Listener, error) {
		close(started)
		<-resume
		return net.Listen("tcp4", socket.Addr().String())
	}, newAuthCore(t).log)
	done := make(chan error, 1)
	go func() { _, err := listener.Accept(); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("rebind did not start")
	}
	require_NoError(t, listener.Close())
	close(resume)
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("accept did not stop on close")
	}
	again, err := net.Listen("tcp4", socket.Addr().String())
	require_NoError(t, err)
	_ = again.Close()
}

func waitListener(t *testing.T, condition func() bool) {
	t.Helper()
	end := time.Now().Add(4 * time.Second)
	for !condition() {
		if time.Now().After(end) {
			t.Fatal("listener condition timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestListenerAdmission(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server, client := newAuthCore(t, ManifestPush(true), SharedQUIC(true)), newAuthCore(t)
			server.links.admission.limit = 1
			ln, err := server.Listen(&url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			u := &url.URL{Scheme: scheme, Host: ln.Addr().String()}
			var idle net.Conn
			if scheme == "tls" {
				idle, err = net.Dial("tcp4", u.Host)
			} else {
				idle, err = rawDial(client, u)
			}
			require_NoError(t, err)
			defer idle.Close()
			waitListener(t, func() bool { return server.links.admission.inFlight() == 1 })
			other, err := server.Listen(&url.URL{Scheme: "tls", Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			over, err := net.Dial("tcp4", other.Addr().String())
			require_NoError(t, err)
			defer over.Close()
			require_NoError(t, over.SetReadDeadline(time.Now().Add(time.Second)))
			var b [1]byte
			_, err = over.Read(b[:])
			var timeout net.Error
			if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
				t.Fatalf("full listener admitted connection: %v", err)
			}
			quicListener, err := server.Listen(&url.URL{Scheme: "quic", Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			excess, err := rawDial(client, &url.URL{Scheme: "quic", Host: quicListener.Addr().String()})
			if excess != nil {
				_ = excess.Close()
			}
			var rejected *quic.TransportError
			if !errors.As(err, &rejected) || rejected.ErrorCode != quic.ConnectionRefused {
				t.Fatalf("QUIC connection at capacity: %v", err)
			}
			_ = idle.Close()
			waitListener(t, func() bool { return server.links.admission.inFlight() == 0 })
			require_NoError(t, client.CallPeer(u, ""))
			waitListener(t, func() bool {
				return authenticatedLinks(server, client.PublicKey(), true) == 1 && server.links.admission.inFlight() == 0
			})
		})
	}
}

func TestListenerPushSlot(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server := newAuthCore(t, ManifestPush(true))
			entered, resume := make(chan struct{}), make(chan struct{})
			server.SetManifestPushHandler(func(c net.Conn, _ net.Addr) {
				close(entered)
				<-resume
				_, _ = c.Write([]byte{0})
			})
			ln, err := server.Listen(&url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			u := &url.URL{Scheme: scheme, Host: ln.Addr().String()}
			done := make(chan error, 1)
			go func() {
				_, err := DialManifestPush(t.Context(), u, server.PublicKey(), nil)
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				close(resume)
				t.Fatal("push handler did not start")
			}
			n := server.links.admission.inFlight()
			close(resume)
			if n != 1 {
				t.Fatalf("pending while push handler active: %d", n)
			}
			select {
			case err := <-done:
				require_NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("push did not complete")
			}
			waitListener(t, func() bool { return server.links.admission.inFlight() == 0 })
		})
	}
}

func TestListenerRebindsEncryptedSocket(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server, client := newAuthCore(t, SharedQUIC(true)), newAuthCore(t)
			req := &url.URL{Scheme: scheme, Host: "127.0.0.1:0"}
			ln, err := server.Listen(req, "")
			require_NoError(t, err)
			listener := ln.listener.(*recoveringListener)
			listener.mu.Lock()
			original := listener.current
			listener.mu.Unlock()
			if scheme == "quic" {
				require_NoError(t, server.QUICTransports()[0].Conn.Close())
			} else {
				require_NoError(t, original.Close())
			}
			waitListener(t, func() bool {
				listener.mu.Lock()
				defer listener.mu.Unlock()
				return listener.current != nil && listener.current != original
			})
			require_NoError(t, client.CallPeer(&url.URL{Scheme: scheme, Host: ln.Addr().String()}, ""))
			waitListener(t, func() bool { return authenticatedLinks(server, client.PublicKey(), true) == 1 })
		})
	}
}

func TestListenerRebindsOriginalAddress(t *testing.T) {
	server := newAuthCore(t)
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			protocol, err := server.links.dialerFor(&url.URL{Scheme: scheme})
			require_NoError(t, err)
			initial, err := protocol.listen(t.Context(), &url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			original := initial.Addr().String()
			// Simulate a configured hostname no longer resolving to the initial address.
			u := url.URL{Scheme: scheme, Host: "localhost.invalid:0"}
			recovering := server.links.recoverListener(t.Context(), initial, u, protocol).(*recoveringListener)
			defer recovering.Close()
			require_NoError(t, initial.Close())
			replacement, err := recovering.open()
			require_NoError(t, err)
			defer replacement.Close()
			if replacement.Addr().String() != original {
				t.Fatalf("bound %v, advertised %s", replacement.Addr(), original)
			}
		})
	}
}

func TestListenerRetriesConnectionErrors(t *testing.T) {
	causes := []syscall.Errno{syscall.ECONNRESET}
	if runtime.GOOS == "linux" {
		causes = append(causes, syscall.EPROTO, syscall.ENETUNREACH)
	}
	for _, cause := range causes {
		if !retryAccept(&net.OpError{Op: "accept", Net: "tcp", Err: cause}) {
			t.Errorf("replacing listener after connection error %v", cause)
		}
	}
}
