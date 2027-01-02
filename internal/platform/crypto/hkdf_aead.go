package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	streamAEADMagic          = "HPABENC1"
	streamAEADChunkSize      = 64 * 1024 // 64 KiB
	streamAEADMaxChunkSize   = 4 * 1024 * 1024
	streamAEADNonceSize      = 12
	streamAEADHeaderSize     = len(streamAEADMagic) + 4 + streamAEADNonceSize
	streamAEADFlagMore  byte = 0x00
	streamAEADFlagFinal byte = 0x01
)

// DeriveHKDFSHA256Key derives a 32-byte key from a 32-byte masterKEK and context info
// using RFC 5869 HKDF-SHA256 (stdlib crypto/hkdf).
func DeriveHKDFSHA256Key(masterKEK []byte, info string) ([]byte, error) {
	if len(masterKEK) != aes256KeyBytes {
		return nil, ErrInvalidKeyLength
	}
	if info == "" {
		return nil, errors.New("crypto: hkdf info must not be empty")
	}
	return hkdf.Key(sha256.New, masterKEK, nil, info, aes256KeyBytes)
}

func deriveStreamNonce(baseNonce []byte, chunkIndex uint64) []byte {
	nonce := make([]byte, streamAEADNonceSize)
	copy(nonce, baseNonce)
	var idxBytes [8]byte
	binary.BigEndian.PutUint64(idxBytes[:], chunkIndex)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idxBytes[i]
	}
	return nonce
}

func buildStreamChunkAAD(aad []byte, chunkIndex uint64, flag byte) []byte {
	// Bind caller AAD + explicit length prefix + format magic + chunk index + final flag
	// to prevent cross-account replay, chunk reordering, truncation, and trailing-byte attacks.
	buf := make([]byte, 4+len(aad)+len(streamAEADMagic)+8+1)
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(aad)))
	off := 4
	copy(buf[off:off+len(aad)], aad)
	off += len(aad)
	copy(buf[off:off+len(streamAEADMagic)], streamAEADMagic)
	off += len(streamAEADMagic)
	binary.BigEndian.PutUint64(buf[off:off+8], chunkIndex)
	off += 8
	buf[off] = flag
	return buf
}

// StreamAEADWriter encrypts an arbitrary byte stream into authenticated 64 KiB
// AES-256-GCM chunks bound to caller-supplied AAD.
type StreamAEADWriter struct {
	w          io.Writer
	aead       cipher.AEAD
	aad        []byte
	baseNonce  []byte
	chunkSize  int
	chunkIndex uint64
	buf        []byte
	written    int64
	closed     bool
}

// NewStreamAEADWriter writes the authenticated framing header to dst and returns
// a streaming AES-256-GCM writer. Callers MUST invoke Close() to emit the final authenticated chunk.
func NewStreamAEADWriter(dst io.Writer, key32, aad []byte) (*StreamAEADWriter, error) {
	if dst == nil {
		return nil, errors.New("crypto: nil destination writer")
	}
	if len(key32) != aes256KeyBytes {
		return nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, fmt.Errorf("crypto: init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: init gcm: %w", err)
	}

	baseNonce := make([]byte, streamAEADNonceSize)
	if _, err := io.ReadFull(rand.Reader, baseNonce); err != nil {
		return nil, fmt.Errorf("crypto: generate stream nonce: %w", err)
	}

	header := make([]byte, streamAEADHeaderSize)
	copy(header[0:len(streamAEADMagic)], streamAEADMagic)
	binary.BigEndian.PutUint32(header[len(streamAEADMagic):len(streamAEADMagic)+4], uint32(streamAEADChunkSize))
	copy(header[len(streamAEADMagic)+4:], baseNonce)

	n, err := dst.Write(header)
	if err != nil {
		return nil, fmt.Errorf("crypto: write stream header: %w", err)
	}

	aadCopy := make([]byte, len(aad))
	copy(aadCopy, aad)

	return &StreamAEADWriter{
		w:         dst,
		aead:      aead,
		aad:       aadCopy,
		baseNonce: baseNonce,
		chunkSize: streamAEADChunkSize,
		buf:       make([]byte, 0, streamAEADChunkSize),
		written:   int64(n),
	}, nil
}

// CiphertextBytes returns the total number of ciphertext and framing bytes written to dst.
func (sw *StreamAEADWriter) CiphertextBytes() int64 {
	return sw.written
}

// Write buffers plaintext and emits full encrypted chunks while holding back the final chunk for Close().
func (sw *StreamAEADWriter) Write(p []byte) (int, error) {
	if sw.closed {
		return 0, errors.New("crypto: write to closed stream writer")
	}
	total := 0
	for len(p) > 0 {
		space := sw.chunkSize - len(sw.buf)
		take := len(p)
		if take > space {
			take = space
		}
		sw.buf = append(sw.buf, p[:take]...)
		p = p[take:]
		total += take

		if len(sw.buf) == sw.chunkSize && len(p) > 0 {
			if err := sw.flushChunk(streamAEADFlagMore); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

// Close seals and writes the final authenticated chunk.
func (sw *StreamAEADWriter) Close() error {
	if sw.closed {
		return nil
	}
	sw.closed = true
	return sw.flushChunk(streamAEADFlagFinal)
}

func (sw *StreamAEADWriter) flushChunk(flag byte) error {
	nonce := deriveStreamNonce(sw.baseNonce, sw.chunkIndex)
	chunkAAD := buildStreamChunkAAD(sw.aad, sw.chunkIndex, flag)
	sealed := sw.aead.Seal(nil, nonce, sw.buf, chunkAAD)

	var frameHdr [5]byte
	binary.BigEndian.PutUint32(frameHdr[0:4], uint32(len(sealed)))
	frameHdr[4] = flag

	n1, err := sw.w.Write(frameHdr[:])
	sw.written += int64(n1)
	if err != nil {
		return fmt.Errorf("crypto: write chunk header: %w", err)
	}
	n2, err := sw.w.Write(sealed)
	sw.written += int64(n2)
	if err != nil {
		return fmt.Errorf("crypto: write chunk payload: %w", err)
	}

	sw.buf = sw.buf[:0]
	sw.chunkIndex++
	return nil
}

// StreamAEADReader authenticates and decrypts chunks written by StreamAEADWriter on the fly.
type StreamAEADReader struct {
	r          io.Reader
	aead       cipher.AEAD
	aad        []byte
	baseNonce  []byte
	chunkSize  int
	chunkIndex uint64
	buf        []byte
	eof        bool
}

// NewStreamAEADReader parses the framing header and returns a streaming AES-256-GCM reader.
func NewStreamAEADReader(src io.Reader, key32, aad []byte) (*StreamAEADReader, error) {
	if src == nil {
		return nil, errors.New("crypto: nil source reader")
	}
	if len(key32) != aes256KeyBytes {
		return nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, fmt.Errorf("crypto: init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: init gcm: %w", err)
	}

	header := make([]byte, streamAEADHeaderSize)
	if _, err := io.ReadFull(src, header); err != nil {
		return nil, fmt.Errorf("%w: truncated encrypted stream header", ErrDecryptionFailed)
	}
	if string(header[0:len(streamAEADMagic)]) != streamAEADMagic {
		return nil, fmt.Errorf("%w: invalid encrypted stream magic", ErrDecryptionFailed)
	}
	chunkSize := int(binary.BigEndian.Uint32(header[len(streamAEADMagic) : len(streamAEADMagic)+4]))
	if chunkSize <= 0 || chunkSize > streamAEADMaxChunkSize {
		return nil, fmt.Errorf("%w: invalid encrypted chunk size %d", ErrDecryptionFailed, chunkSize)
	}
	baseNonce := make([]byte, streamAEADNonceSize)
	copy(baseNonce, header[len(streamAEADMagic)+4:])

	aadCopy := make([]byte, len(aad))
	copy(aadCopy, aad)

	return &StreamAEADReader{
		r:         src,
		aead:      aead,
		aad:       aadCopy,
		baseNonce: baseNonce,
		chunkSize: chunkSize,
	}, nil
}

// Read returns authenticated plaintext bytes from the stream.
func (sr *StreamAEADReader) Read(p []byte) (int, error) {
	for len(sr.buf) == 0 {
		if sr.eof {
			return 0, io.EOF
		}
		if err := sr.readNextChunk(); err != nil {
			return 0, err
		}
	}
	n := copy(p, sr.buf)
	sr.buf = sr.buf[n:]
	return n, nil
}

// VerifyEOF drains any remaining authenticated chunks and confirms the stream ended cleanly
// with a final authenticated chunk and zero trailing bytes.
func (sr *StreamAEADReader) VerifyEOF() error {
	for !sr.eof {
		if err := sr.readNextChunk(); err != nil {
			return err
		}
		if len(sr.buf) > 0 {
			sr.buf = sr.buf[:0]
		}
	}
	return nil
}

func (sr *StreamAEADReader) readNextChunk() error {
	var frameHdr [5]byte
	if _, err := io.ReadFull(sr.r, frameHdr[:]); err != nil {
		return fmt.Errorf("%w: truncated encrypted chunk header", ErrDecryptionFailed)
	}
	ctLen := int(binary.BigEndian.Uint32(frameHdr[0:4]))
	flag := frameHdr[4]
	if flag != streamAEADFlagMore && flag != streamAEADFlagFinal {
		return fmt.Errorf("%w: invalid chunk flag %#x", ErrDecryptionFailed, flag)
	}
	maxCT := sr.chunkSize + sr.aead.Overhead()
	if ctLen < sr.aead.Overhead() || ctLen > maxCT {
		return fmt.Errorf("%w: invalid encrypted chunk length %d", ErrDecryptionFailed, ctLen)
	}

	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(sr.r, ct); err != nil {
		return fmt.Errorf("%w: truncated encrypted chunk body", ErrDecryptionFailed)
	}

	nonce := deriveStreamNonce(sr.baseNonce, sr.chunkIndex)
	chunkAAD := buildStreamChunkAAD(sr.aad, sr.chunkIndex, flag)
	plain, err := sr.aead.Open(nil, nonce, ct, chunkAAD)
	if err != nil {
		return fmt.Errorf("%w: chunk %d authentication failed", ErrDecryptionFailed, sr.chunkIndex)
	}

	sr.chunkIndex++
	sr.buf = plain

	if flag == streamAEADFlagFinal {
		var trailing [1]byte
		n, err := sr.r.Read(trailing[:])
		if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			return fmt.Errorf("%w: unexpected trailing bytes after final chunk", ErrDecryptionFailed)
		}
		sr.eof = true
	}
	return nil
}

// EncryptStreamAEAD streams plaintext from src encrypted with key32 and aad directly into dst,
// returning the number of ciphertext bytes written.
func EncryptStreamAEAD(key32, aad []byte, src io.Reader, dst io.Writer) (int64, error) {
	if src == nil {
		return 0, errors.New("crypto: nil source reader")
	}
	sw, err := NewStreamAEADWriter(dst, key32, aad)
	if err != nil {
		return 0, err
	}
	if _, err := io.Copy(sw, src); err != nil {
		return sw.CiphertextBytes(), err
	}
	if err := sw.Close(); err != nil {
		return sw.CiphertextBytes(), err
	}
	return sw.CiphertextBytes(), nil
}

// DecryptStreamAEAD authenticates and streams plaintext from src directly into dst,
// returning the number of plaintext bytes written.
func DecryptStreamAEAD(key32, aad []byte, src io.Reader, dst io.Writer) (int64, error) {
	if dst == nil {
		return 0, errors.New("crypto: nil destination writer")
	}
	sr, err := NewStreamAEADReader(src, key32, aad)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(dst, sr)
	if err != nil {
		return n, err
	}
	if err := sr.VerifyEOF(); err != nil {
		return n, err
	}
	return n, nil
}
