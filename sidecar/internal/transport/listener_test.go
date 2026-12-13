package transport

import (
	"bytes"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/acf-sdk/sidecar/internal/crypto"
)

func newTestListener(t *testing.T) (*Listener, *crypto.Signer, string) {
	t.Helper()

	address := testAddress(t) // platform-specific: socket path or pipe name
	signer, err := crypto.NewSigner([]byte("test-key-32-bytes-long-padded!!!"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	nonceStore := crypto.NewNonceStore(5 * time.Minute)
	t.Cleanup(nonceStore.Stop)

	ln, err := NewListener(Config{
		Address:    address,
		Connector:  DefaultConnector(),
		Signer:     signer,
		NonceStore: nonceStore,
	})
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

// expectDropped sends frame on a fresh connection and asserts the sidecar
// rejects it by closing the connection without writing a response. The
// transport has no decision to return for these failures: HMAC and nonce
// checks run before the pipeline, so a rejection is a dropped connection.
func expectDropped(t *testing.T, address string, frame []byte) {
	t.Helper()

	conn, err := platformDial(address)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck

	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if n > 0 {
		t.Errorf("expected no response, got %d bytes: % x", n, buf[:n])
	}
}

// syncBuffer collects log output from the listener goroutine.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestListener_TamperedPayload changes the payload after signing, so the HMAC
// no longer covers it. The signature check must run before the JSON is parsed.
func TestListener_TamperedPayload(t *testing.T) {
	_, signer, address := newTestListener(t)

	frame, err := EncodeRequest([]byte(`{"hook_type":"on_prompt","payload":"hello"}`), signer)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	frame[HeaderSize] ^= 0xFF // flip a payload bit; the HMAC is now stale

	expectDropped(t, address, frame)
}

// TestListener_WrongKey signs with a valid but different key, so the listener
// must not accept the frame.
func TestListener_WrongKey(t *testing.T) {
	_, _, address := newTestListener(t)

	other, err := crypto.NewSigner([]byte("a-completely-different-32b-key!"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	frame, err := EncodeRequest([]byte(`{"hook_type":"on_prompt","payload":"hello"}`), other)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}

	expectDropped(t, address, frame)
}

// TestListener_TruncatedHeader sends fewer than HeaderSize bytes.
func TestListener_TruncatedHeader(t *testing.T) {
	_, signer, address := newTestListener(t)

	frame, err := EncodeRequest([]byte(`{}`), signer)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}

	expectDropped(t, address, frame[:HeaderSize-1])
}

// TestListener_TruncatedPayload sends a header that promises more payload than
// the connection delivers.
func TestListener_TruncatedPayload(t *testing.T) {
	_, signer, address := newTestListener(t)

	frame, err := EncodeRequest([]byte(`{"hook_type":"on_prompt"}`), signer)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}

	expectDropped(t, address, frame[:HeaderSize+3])
}

// TestListener_ConcurrentNonceReplay fires the same signed frame from several
// connections at once. The nonce check and record are atomic, so exactly one
// request may proceed and the rest must be dropped.
func TestListener_ConcurrentNonceReplay(t *testing.T) {
	_, signer, address := newTestListener(t)

	payload := []byte(`{"hook_type":"on_prompt","payload":"hi","session_id":"s1","provenance":"user","signals":[],"score":0,"state":null}`)
	frame, err := EncodeRequest(payload, signer)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}

	const attempts = 8
	results := make(chan bool, attempts)
	start := make(chan struct{})
	for range attempts {
		go func() {
			<-start
			conn, err := platformDial(address)
			if err != nil {
				results <- false
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
			if _, err := conn.Write(frame); err != nil {
				results <- false
				return
			}
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			results <- n > 0
		}()
	}

	close(start)

	accepted := 0
	for range attempts {
		if <-results {
			accepted++
		}
	}
	if accepted != 1 {
		t.Errorf("expected exactly 1 accepted request for a replayed nonce, got %d", accepted)
	}
}

// TestListener_RejectionIsLogged checks that a failed HMAC verification leaves
// an audit line, so the drop is not silent.
func TestListener_RejectionIsLogged(t *testing.T) {
	var logs syncBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	_, signer, address := newTestListener(t)

	frame, err := EncodeRequest([]byte(`{}`), signer)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	frame[HeaderSize-1] ^= 0xFF // corrupt the HMAC

	expectDropped(t, address, frame)

	if !strings.Contains(logs.String(), "HMAC verification failed") {
		t.Errorf("expected an HMAC failure log line, got %q", logs.String())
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
