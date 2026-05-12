package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var ErrWebSocketURLRequired = errors.New("websocket url is required")

type WebSocketClient struct {
	URL          string
	Token        string
	DialTimeout  time.Duration
	WriteTimeout time.Duration

	mu   sync.Mutex
	conn net.Conn
}

type WebSocketMessage struct {
	Path      string    `json:"path,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	Payload   any       `json:"payload"`
}

func NewWebSocketClient(serverURL, token string) *WebSocketClient {
	return &WebSocketClient{
		URL:          serverURL,
		Token:        token,
		DialTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
}

func (c *WebSocketClient) Send(ctx context.Context, path string, payload any) error {
	message := WebSocketMessage{
		Path:      path,
		Timestamp: time.Now(),
		Payload:   payload,
	}
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureConnLocked(ctx); err != nil {
		return err
	}
	if err := c.writeTextLocked(ctx, body); err != nil {
		c.closeLocked()
		if reconnectErr := c.ensureConnLocked(ctx); reconnectErr != nil {
			return fmt.Errorf("websocket send failed: %w; reconnect failed: %v", err, reconnectErr)
		}
		return c.writeTextLocked(ctx, body)
	}
	return nil
}

func (c *WebSocketClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeLocked()
}

func (c *WebSocketClient) ensureConnLocked(ctx context.Context) error {
	if c.conn != nil {
		return nil
	}
	conn, err := c.connect(ctx)
	if err != nil {
		return err
	}
	c.conn = conn
	return nil
}

func (c *WebSocketClient) connect(ctx context.Context) (net.Conn, error) {
	u, err := parseWebSocketURL(c.URL)
	if err != nil {
		return nil, err
	}
	key, err := websocketKey()
	if err != nil {
		return nil, err
	}

	timeout := c.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", websocketAddr(u))
	if err != nil {
		return nil, err
	}

	if u.Scheme == "wss" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname()})
		if deadline, ok := ctx.Deadline(); ok {
			_ = tlsConn.SetDeadline(deadline)
		}
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := writeHandshake(conn, u, key, c.Token); err != nil {
		conn.Close()
		return nil, err
	}
	if err := readHandshake(conn, key); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (c *WebSocketClient) writeTextLocked(ctx context.Context, payload []byte) error {
	timeout := c.WriteTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = c.conn.SetWriteDeadline(deadline)
	_, err := c.conn.Write(encodeClientTextFrame(payload))
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *WebSocketClient) closeLocked() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

func parseWebSocketURL(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, ErrWebSocketURLRequired
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return nil, fmt.Errorf("unsupported websocket scheme: %s", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("websocket url missing host: %s", raw)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

func websocketAddr(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "wss" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

func websocketKey() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}

func writeHandshake(w io.Writer, u *url.URL, key, token string) error {
	var req bytes.Buffer
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&req, "Host: %s\r\n", u.Host)
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&req, "Sec-WebSocket-Key: %s\r\n", key)
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	if token != "" {
		fmt.Fprintf(&req, "Authorization: Bearer %s\r\n", token)
		fmt.Fprintf(&req, "X-Aegis-Agent-Token: %s\r\n", token)
	}
	req.WriteString("\r\n")
	_, err := w.Write(req.Bytes())
	return err
}

func readHandshake(r io.Reader, key string) error {
	resp, err := http.ReadResponse(bufio.NewReader(r), &http.Request{Method: http.MethodGet})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("websocket handshake failed: %s", resp.Status)
	}
	if !headerContains(resp.Header, "Upgrade", "websocket") {
		return errors.New("websocket handshake missing upgrade header")
	}
	if !headerContains(resp.Header, "Connection", "upgrade") {
		return errors.New("websocket handshake missing connection upgrade header")
	}
	if got, want := resp.Header.Get("Sec-WebSocket-Accept"), websocketAccept(key); got != want {
		return fmt.Errorf("websocket accept mismatch: got %q", got)
	}
	return nil
}

func headerContains(header http.Header, key, value string) bool {
	for _, item := range header.Values(key) {
		for _, part := range strings.Split(item, ",") {
			if strings.EqualFold(strings.TrimSpace(part), value) {
				return true
			}
		}
	}
	return false
}

func websocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + websocketGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func encodeClientTextFrame(payload []byte) []byte {
	var frame bytes.Buffer
	frame.WriteByte(0x81)
	length := len(payload)
	switch {
	case length < 126:
		frame.WriteByte(0x80 | byte(length))
	case length <= 65535:
		frame.WriteByte(0x80 | 126)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(length))
		frame.Write(b[:])
	default:
		frame.WriteByte(0x80 | 127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(length))
		frame.Write(b[:])
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		// rand.Read only fails if the system CSPRNG fails. A zero mask still
		// produces a valid masked frame and lets Send return the write error path.
		mask = [4]byte{}
	}
	frame.Write(mask[:])
	for i, b := range payload {
		frame.WriteByte(b ^ mask[i%4])
	}
	return frame.Bytes()
}
