package transport

import (
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/acf-sdk/sidecar/internal/crypto"
)

func newTestListener(t *testing.T) (*Listener, *crypto.Signer, string) {
	t.Helper()
	return newTestListenerWithConfig(t, Config{})
}

func newTestListenerWithConfig(t *testing.T, cfg Config) (*Listener, *crypto.Signer, string) {
	t.Helper()

	address := testAddress(t) // platform-specific: socket path or pipe name
	signer, err := crypto.NewSigner([]byte("test-key-32-bytes-long-padded!!!"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	nonceStore := crypto.NewNonceStore(5 * time.Minute)
	t.Cleanup(nonceStore.Stop)

	cfg.Address = address
	cfg.Connector = DefaultConnector()
	cfg.Signer = signer
	cfg.NonceStore = nonceStore
	ln, err := NewListener(cfg)
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}

	go ln.Serve() //nolint:errcheck
	t.Cleanup(ln.Stop)
	// Give the goroutine time to start accepting.
	time.Sleep(10 * time.Millisecond)

	return ln, signer, address
}

// dial opens a client connection to the test listener.
func dial(t *testing.T, address string) net.Conn {
	t.Helper()
	c, err := platformDial(address)
	if err != nil {
		t.Fatalf("dial %s: %v", address, err)
	}
	return c
}

func sendFrame(t *testing.T, address string, frame []byte) ([]byte, error) {
	t.Helper()
	conn, err := platformDial(address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck

	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func TestListener_RoundTrip(t *testing.T) {
	_, signer, address := newTestListener(t)

	payload := []byte(`{"hook_type":"on_prompt","payload":"hello","session_id":"s1","provenance":"user","signals":[],"score":0,"state":null}`)
	frame, err := EncodeRequest(payload, signer)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}

	resp, err := sendFrame(t, address, frame)
	if err != nil {
		t.Fatalf("sendFrame: %v", err)
	}

	if len(resp) < 1 || resp[0] != DecisionAllow {
		t.Errorf("expected ALLOW (0x00), got %#x", resp[0])
	}
}

func TestListener_BadHMAC(t *testing.T) {
	_, signer, address := newTestListener(t)

	frame, _ := EncodeRequest([]byte(`{}`), signer)
	frame[22] ^= 0xFF // corrupt the HMAC

	conn, err := platformDial(address)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck

	conn.Write(frame) //nolint:errcheck

	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if n > 0 {
		t.Errorf("expected no response on bad HMAC, got %d bytes", n)
	}
}

func TestListener_NonceReplay(t *testing.T) {
	_, signer, address := newTestListener(t)

	payload := []byte(`{"hook_type":"on_prompt","payload":"hi","session_id":"s1","provenance":"user","signals":[],"score":0,"state":null}`)
	frame, _ := EncodeRequest(payload, signer)

	// First request — should succeed.
	resp, err := sendFrame(t, address, frame)
	if err != nil {
		t.Fatalf("first request: %v", err)
	}
	if len(resp) < 1 || resp[0] != DecisionAllow {
		t.Fatalf("first request: expected ALLOW, got %v", resp)
	}

	// Replay: same frame, same nonce — must be rejected.
	conn, err := platformDial(address)
	if err != nil {
		t.Fatalf("replay dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck

	conn.Write(frame) //nolint:errcheck

	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if n > 0 {
		t.Errorf("expected no response on nonce replay, got %d bytes", n)
	}
}

func TestListener_BadMagic(t *testing.T) {
	_, signer, address := newTestListener(t)

	frame, _ := EncodeRequest([]byte(`{}`), signer)
	frame[0] = 0xFF // corrupt magic byte

	conn, err := platformDial(address)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck

	conn.Write(frame) //nolint:errcheck

	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if n > 0 {
		t.Errorf("expected no response on bad magic, got %d bytes", n)
	}
}

func TestListener_Stop(t *testing.T) {
	address := testAddress(t)
	signer, _ := crypto.NewSigner([]byte("test-key-32-bytes-long-padded!!!"))
	nonceStore := crypto.NewNonceStore(5 * time.Minute)
	defer nonceStore.Stop()

	ln, err := NewListener(Config{
		Address:    address,
		Connector:  DefaultConnector(),
		Signer:     signer,
		NonceStore: nonceStore,
	})
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- ln.Serve() }()

	time.Sleep(10 * time.Millisecond)
	ln.Stop()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve returned error after Stop: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Serve did not return after Stop within 2s")
	}
}

// A client that sends a partial header and then goes silent must be
// dropped when the read deadline passes, not held open forever.
func TestListener_PartialHeaderReadTimeout(t *testing.T) {
	_, _, address := newTestListenerWithConfig(t, Config{ReadTimeout: 150 * time.Millisecond})

	conn := dial(t, address)
	defer conn.Close()
	if _, err := conn.Write([]byte{MagicByte, VersionByte, 0x00}); err != nil {
		t.Fatalf("write partial header: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	buf := make([]byte, 16)
	_, err := conn.Read(buf)
	if err == nil {
		t.Fatal("expected server to close the connection, got data")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("server held the partial-header connection open past the read timeout")
	}
}

// With MaxConnections reached, further connections wait in the backlog
// instead of being handled; they are served once a slot frees up.
func TestListener_MaxConnectionsQueuesExcess(t *testing.T) {
	_, signer, address := newTestListenerWithConfig(t, Config{
		ReadTimeout:    5 * time.Second,
		MaxConnections: 1,
	})

	// Occupy the only slot with a partial header.
	slow := dial(t, address)
	defer slow.Close()
	if _, err := slow.Write([]byte{MagicByte, VersionByte, 0x00}); err != nil {
		t.Fatalf("write partial header: %v", err)
	}
	time.Sleep(50 * time.Millisecond) // let the server accept it

	payload := []byte(`{"hook_type":"on_prompt","payload":"hello","session_id":"s1","provenance":"user","signals":[],"score":0,"state":null}`)
	frame, err := EncodeRequest(payload, signer)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	queued := dial(t, address)
	defer queued.Close()
	if _, err := queued.Write(frame); err != nil {
		t.Fatalf("write queued frame: %v", err)
	}

	// No response while the only slot is taken.
	queued.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) //nolint:errcheck
	buf := make([]byte, 512)
	if n, err := queued.Read(buf); err == nil {
		t.Fatalf("queued connection was served despite MaxConnections=1: %d bytes", n)
	}

	// Freeing the slot lets the queued connection through.
	slow.Close()
	queued.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	n, err := queued.Read(buf)
	if err != nil {
		t.Fatalf("queued connection not served after slot freed: %v", err)
	}
	if n < 1 || buf[0] != DecisionAllow {
		t.Errorf("expected ALLOW (0x00), got %v", buf[:n])
	}
}

// flakyListener fails Accept with a temporary error a fixed number of
// times, then blocks until Close.
type flakyListener struct {
	failures  int32
	accepts   atomic.Int32
	closeCh   chan struct{}
	closeOnce atomic.Bool
}

func (f *flakyListener) Accept() (net.Conn, error) {
	if f.accepts.Add(1) <= f.failures {
		return nil, fmt.Errorf("accept: %w", syscall.EMFILE)
	}
	<-f.closeCh
	return nil, errors.New("listener closed")
}

func (f *flakyListener) Close() error {
	if f.closeOnce.CompareAndSwap(false, true) {
		close(f.closeCh)
	}
	return nil
}

func (f *flakyListener) Addr() net.Addr { return nil }

// Temporary accept errors (e.g. file-descriptor exhaustion) are retried
// with backoff, not returned to main to terminate the sidecar.
func TestListener_TemporaryAcceptErrorRetried(t *testing.T) {
	flaky := &flakyListener{failures: 2, closeCh: make(chan struct{})}
	ln := &Listener{ln: flaky, stopCh: make(chan struct{})}

	done := make(chan error, 1)
	go func() { done <- ln.Serve() }()

	deadline := time.Now().Add(2 * time.Second)
	for flaky.accepts.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := flaky.accepts.Load(); got < 3 {
		t.Fatalf("Serve gave up after %d accepts, want retries past the temporary errors", got)
	}

	ln.Stop()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve returned error after Stop: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Serve did not return after Stop within 2s")
	}
}

// A non-temporary accept error still ends Serve with that error.
func TestListener_PermanentAcceptErrorReturned(t *testing.T) {
	want := errors.New("accept: invalid argument")
	ln := &Listener{ln: permanentListener{err: want}, stopCh: make(chan struct{})}
	if err := ln.Serve(); !errors.Is(err, want) {
		t.Errorf("Serve returned %v, want %v", err, want)
	}
}

type permanentListener struct{ err error }

func (p permanentListener) Accept() (net.Conn, error) { return nil, p.err }
func (p permanentListener) Close() error              { return nil }
func (p permanentListener) Addr() net.Addr            { return nil }
