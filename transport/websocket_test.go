package transport

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebSocketClientSend(t *testing.T) {
	received := make(chan WebSocketMessage, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer token-1" {
			t.Fatalf("authorization = %q, want bearer token", got)
		}
		if got := r.Header.Get("X-Aegis-Agent-Token"); got != "token-1" {
			t.Fatalf("agent token = %q, want token-1", got)
		}
		conn := acceptWebSocket(t, w, r)
		defer conn.Close()
		payload := readTextFrame(t, conn)
		var message WebSocketMessage
		if err := json.Unmarshal(payload, &message); err != nil {
			t.Fatalf("unmarshal websocket message: %v", err)
		}
		received <- message
	}))
	defer server.Close()

	client := NewWebSocketClient(server.URL+"/agent/ws", "token-1")
	defer client.Close()

	if err := client.Send(t.Context(), "/api/agent/heartbeat", map[string]string{"type": "heartbeat"}); err != nil {
		t.Fatalf("send websocket message: %v", err)
	}

	message := <-received
	if message.Path != "/api/agent/heartbeat" {
		t.Fatalf("path = %q, want heartbeat path", message.Path)
	}
	payload, ok := message.Payload.(map[string]any)
	if !ok {
		t.Fatalf("payload type = %T, want map", message.Payload)
	}
	if payload["type"] != "heartbeat" {
		t.Fatalf("payload type = %v, want heartbeat", payload["type"])
	}
	if message.Timestamp.IsZero() {
		t.Fatal("timestamp is zero")
	}
}

func TestWebSocketClientReconnectAfterClose(t *testing.T) {
	var mu sync.Mutex
	connections := 0
	received := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		connections++
		mu.Unlock()

		conn := acceptWebSocket(t, w, r)
		defer conn.Close()
		payload := readTextFrame(t, conn)
		var message WebSocketMessage
		if err := json.Unmarshal(payload, &message); err != nil {
			t.Fatalf("unmarshal websocket message: %v", err)
		}
		received <- message.Path
	}))
	defer server.Close()

	client := NewWebSocketClient(strings.Replace(server.URL, "http://", "ws://", 1), "")
	client.DialTimeout = time.Second
	client.WriteTimeout = time.Second

	if err := client.Send(t.Context(), "/first", map[string]string{"n": "1"}); err != nil {
		t.Fatalf("first send: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}
	if err := client.Send(t.Context(), "/second", map[string]string{"n": "2"}); err != nil {
		t.Fatalf("second send after close: %v", err)
	}

	if got := <-received; got != "/first" {
		t.Fatalf("first received path = %q", got)
	}
	if got := <-received; got != "/second" {
		t.Fatalf("second received path = %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if connections != 2 {
		t.Fatalf("connections = %d, want 2", connections)
	}
}

func TestWebSocketClientReconnectAfterWriteFailure(t *testing.T) {
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn := acceptWebSocket(t, w, r)
		defer conn.Close()
		payload := readTextFrame(t, conn)
		var message WebSocketMessage
		if err := json.Unmarshal(payload, &message); err != nil {
			t.Fatalf("unmarshal websocket message: %v", err)
		}
		received <- message.Path
	}))
	defer server.Close()

	client := NewWebSocketClient(server.URL, "")
	client.conn = brokenConn{}

	if err := client.Send(t.Context(), "/after-failure", map[string]string{"n": "1"}); err != nil {
		t.Fatalf("send after write failure: %v", err)
	}
	if got := <-received; got != "/after-failure" {
		t.Fatalf("received path = %q, want /after-failure", got)
	}
}

func acceptWebSocket(t *testing.T, w http.ResponseWriter, r *http.Request) net.Conn {
	t.Helper()
	if !headerContains(r.Header, "Upgrade", "websocket") {
		t.Fatal("missing websocket upgrade request")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		t.Fatal("missing websocket key")
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		t.Fatal("response writer does not support hijack")
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		t.Fatalf("hijack websocket: %v", err)
	}
	accept := testWebSocketAccept(key)
	_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n")
	if err != nil {
		conn.Close()
		t.Fatalf("write handshake: %v", err)
	}
	if err := rw.Flush(); err != nil {
		conn.Close()
		t.Fatalf("flush handshake: %v", err)
	}
	return conn
}

func readTextFrame(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	reader := bufio.NewReader(conn)
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	if header[0] != 0x81 {
		t.Fatalf("frame opcode = %#x, want text", header[0])
	}
	masked := header[1]&0x80 != 0
	if !masked {
		t.Fatal("client frame is not masked")
	}
	length := uint64(header[1] & 0x7f)
	switch length {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(reader, b[:]); err != nil {
			t.Fatalf("read extended length: %v", err)
		}
		length = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(reader, b[:]); err != nil {
			t.Fatalf("read extended length: %v", err)
		}
		length = binary.BigEndian.Uint64(b[:])
	}
	var mask [4]byte
	if _, err := io.ReadFull(reader, mask[:]); err != nil {
		t.Fatalf("read mask: %v", err)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return payload
}

func testWebSocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + websocketGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

type brokenConn struct{}

func (brokenConn) Read([]byte) (int, error)         { return 0, errors.New("broken read") }
func (brokenConn) Write([]byte) (int, error)        { return 0, errors.New("broken write") }
func (brokenConn) Close() error                     { return nil }
func (brokenConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (brokenConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (brokenConn) SetDeadline(time.Time) error      { return nil }
func (brokenConn) SetReadDeadline(time.Time) error  { return nil }
func (brokenConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (a dummyAddr) Network() string { return string(a) }
func (a dummyAddr) String() string  { return string(a) }
