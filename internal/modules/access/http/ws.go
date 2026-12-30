package http

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	wsMagicGUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxMessageBytes    = 1 << 20 // 1 MiB max message payload
	wsMaxControlPayload  = 125
	wsDefaultWriteWait   = 10 * time.Second
	wsDefaultReadTimeout = 16 * time.Minute

	wsOpContinuation byte = 0x0
	wsOpText         byte = 0x1
	wsOpBinary       byte = 0x2
	wsOpClose        byte = 0x8
	wsOpPing         byte = 0x9
	wsOpPong         byte = 0xA

	wsCloseNormal         uint16 = 1000
	wsCloseProtocolError  uint16 = 1002
	wsCloseInvalidPayload uint16 = 1007
	wsCloseMessageTooBig  uint16 = 1009
	wsCloseInternalError  uint16 = 1011
)

var (
	errWSBadHandshake  = errors.New("websocket: invalid RFC 6455 upgrade handshake")
	errWSProtocolError = errors.New("websocket: protocol error")
	errWSMessageTooBig = errors.New("websocket: message exceeds maximum size")
	errWSInvalidUTF8   = errors.New("websocket: invalid UTF-8 in text frame")
)

func headerContainsToken(h http.Header, name, target string) bool {
	for _, v := range h.Values(name) {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), target) {
				return true
			}
		}
	}
	return false
}

// validateWebSocketHandshake verifies all RFC 6455 §4.2.1 client opening handshake headers.
func validateWebSocketHandshake(r *http.Request) (string, error) {
	if r.Method != http.MethodGet {
		return "", fmt.Errorf("%w: method must be GET", errWSBadHandshake)
	}
	if !r.ProtoAtLeast(1, 1) {
		return "", fmt.Errorf("%w: HTTP/1.1 or greater required", errWSBadHandshake)
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") {
		return "", fmt.Errorf("%w: missing Connection: Upgrade header", errWSBadHandshake)
	}
	if !headerContainsToken(r.Header, "Upgrade", "websocket") {
		return "", fmt.Errorf("%w: missing Upgrade: websocket header", errWSBadHandshake)
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		return "", fmt.Errorf("%w: unsupported Sec-WebSocket-Version (expected 13)", errWSBadHandshake)
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return "", fmt.Errorf("%w: missing Sec-WebSocket-Key", errWSBadHandshake)
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 16 {
		return "", fmt.Errorf("%w: invalid Sec-WebSocket-Key", errWSBadHandshake)
	}
	return key, nil
}

func computeWebSocketAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsMagicGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// wsConn is a self-contained RFC 6455 server WebSocket connection over an http.Hijacker net.Conn.
// Reads are performed by a single reader goroutine; all writes are serialized by writeMu.
type wsConn struct {
	conn     net.Conn
	br       *bufio.Reader
	bw       *bufio.Writer
	isServer bool

	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    bool
}

// upgradeWebSocket hijacks the HTTP connection via http.ResponseController (which unwraps
// middleware writers such as httpkit.NoStoreMiddleware) and writes the RFC 6455 101 response.
func upgradeWebSocket(w http.ResponseWriter, key string) (*wsConn, error) {
	rc := http.NewResponseController(w)
	conn, rw, err := rc.Hijack()
	if err != nil {
		return nil, fmt.Errorf("websocket: hijack failed: %w", err)
	}

	accept := computeWebSocketAccept(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n" +
		"Cache-Control: no-store, max-age=0\r\n" +
		"Pragma: no-cache\r\n" +
		"\r\n"

	_ = conn.SetWriteDeadline(time.Now().Add(wsDefaultWriteWait))
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket: write 101 response: %w", err)
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket: flush 101 response: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})

	return &wsConn{
		conn:     conn,
		br:       rw.Reader,
		bw:       rw.Writer,
		isServer: true,
	}, nil
}

// ReadMessage reads a complete WebSocket data message (handling fragmentation and
// RFC 6455 control frames Ping/Pong/Close transparently).
func (c *wsConn) ReadMessage() (byte, []byte, error) {
	var (
		msgOp  byte
		msgBuf bytes.Buffer
	)

	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(wsDefaultReadTimeout))
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}

		fin := (hdr[0] & 0x80) != 0
		rsv := hdr[0] & 0x70
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7f)

		if rsv != 0 {
			_ = c.WriteClose(wsCloseProtocolError, "non-zero RSV bits")
			return 0, nil, errWSProtocolError
		}
		if c.isServer && !masked {
			_ = c.WriteClose(wsCloseProtocolError, "client frames must be masked")
			return 0, nil, errWSProtocolError
		}
		if !c.isServer && masked {
			_ = c.WriteClose(wsCloseProtocolError, "server frames must not be masked")
			return 0, nil, errWSProtocolError
		}

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
			if payloadLen&(1<<63) != 0 {
				_ = c.WriteClose(wsCloseProtocolError, "invalid 64-bit length")
				return 0, nil, errWSProtocolError
			}
		}

		isControl := opcode >= 0x8
		if isControl {
			if !fin || payloadLen > wsMaxControlPayload {
				_ = c.WriteClose(wsCloseProtocolError, "invalid control frame")
				return 0, nil, errWSProtocolError
			}
		} else if payloadLen > wsMaxMessageBytes || uint64(msgBuf.Len())+payloadLen > wsMaxMessageBytes {
			_ = c.WriteClose(wsCloseMessageTooBig, "message too large")
			return 0, nil, errWSMessageTooBig
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return 0, nil, err
			}
		}

		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i&3]
				}
			}
		}

		if isControl {
			switch opcode {
			case wsOpPing:
				_ = c.WritePong(payload)
				continue
			case wsOpPong:
				continue
			case wsOpClose:
				_ = c.WriteClose(wsCloseNormal, "")
				return wsOpClose, payload, io.EOF
			default:
				_ = c.WriteClose(wsCloseProtocolError, "unknown control opcode")
				return 0, nil, errWSProtocolError
			}
		}

		switch opcode {
		case wsOpText, wsOpBinary:
			if msgOp != 0 {
				_ = c.WriteClose(wsCloseProtocolError, "expected continuation frame")
				return 0, nil, errWSProtocolError
			}
			msgOp = opcode
			msgBuf.Write(payload)
		case wsOpContinuation:
			if msgOp == 0 {
				_ = c.WriteClose(wsCloseProtocolError, "unexpected continuation frame")
				return 0, nil, errWSProtocolError
			}
			msgBuf.Write(payload)
		default:
			_ = c.WriteClose(wsCloseProtocolError, "unknown data opcode")
			return 0, nil, errWSProtocolError
		}

		if fin {
			data := msgBuf.Bytes()
			if msgOp == wsOpText && !utf8.Valid(data) {
				_ = c.WriteClose(wsCloseInvalidPayload, "invalid UTF-8")
				return 0, nil, errWSInvalidUTF8
			}
			return msgOp, data, nil
		}
	}
}

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed {
		return net.ErrClosed
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsDefaultWriteWait))

	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0f) // FIN=1, RSV=0
	n := len(payload)
	hdrLen := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	if _, err := c.bw.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.bw.Write(payload); err != nil {
			return err
		}
	}
	return c.bw.Flush()
}

func (c *wsConn) WriteText(data []byte) error {
	return c.writeFrame(wsOpText, data)
}

func (c *wsConn) WritePing(data []byte) error {
	if len(data) > wsMaxControlPayload {
		data = data[:wsMaxControlPayload]
	}
	return c.writeFrame(wsOpPing, data)
}

func (c *wsConn) WritePong(data []byte) error {
	if len(data) > wsMaxControlPayload {
		data = data[:wsMaxControlPayload]
	}
	return c.writeFrame(wsOpPong, data)
}

func (c *wsConn) WriteClose(code uint16, reason string) error {
	maxReason := wsMaxControlPayload - 2
	if len(reason) > maxReason {
		reason = reason[:maxReason]
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[:2], code)
	copy(payload[2:], reason)
	return c.writeFrame(wsOpClose, payload)
}

// Close closes the underlying TCP connection idempotently and unblocks any pending reader.
func (c *wsConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.writeMu.Lock()
		c.closed = true
		c.writeMu.Unlock()
		_ = c.conn.SetReadDeadline(time.Now())
		closeErr = c.conn.Close()
	})
	return closeErr
}
