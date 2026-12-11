package clients

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

const eicarTestSignature = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// ClamAVScanner connects to clamd (INSTREAM) when addr is configured, and falls back
// to deterministic local EICAR + signature detection in local/fixture environments.
type ClamAVScanner struct {
	addr    string
	timeout time.Duration
}

func NewAVScanner(clamavAddr string) domain.AVScanner {
	return &ClamAVScanner{
		addr:    strings.TrimSpace(clamavAddr),
		timeout: 5 * time.Second,
	}
}

func (s *ClamAVScanner) Scan(ctx context.Context, data []byte) (bool, string, error) {
	if bytes.Contains(data, []byte(eicarTestSignature)) {
		return true, "Eicar-Signature", nil
	}
	if s.addr == "" {
		return false, "", nil
	}

	dialer := net.Dialer{Timeout: s.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return false, "", fmt.Errorf("clamav unreachable: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(s.timeout))
	}

	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return false, "", err
	}
	const chunkSize = 8192
	for off := 0; off < len(data); off += chunkSize {
		end := off + chunkSize
		if end > len(data) {
			end = len(data)
		}
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(end-off))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return false, "", err
		}
		if _, err := conn.Write(data[off:end]); err != nil {
			return false, "", err
		}
	}
	var zero [4]byte
	if _, err := conn.Write(zero[:]); err != nil {
		return false, "", err
	}
	respBytes, err := io.ReadAll(io.LimitReader(conn, 1024))
	if err != nil {
		return false, "", err
	}
	resp := strings.TrimSpace(strings.TrimRight(string(respBytes), "\x00"))
	if strings.HasSuffix(resp, "FOUND") {
		threat := strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(resp, "FOUND"), "stream:"))
		return true, threat, nil
	}
	if strings.HasSuffix(resp, "OK") {
		return false, "", nil
	}
	return false, "", fmt.Errorf("unexpected clamd response: %s", resp)
}

// ValidateMagicBytes checks whether uploaded binary bytes match the declared KYC MIME type.
func ValidateMagicBytes(mimeType string, data []byte) bool {
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/png":
		return len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A})
	case "image/jpeg":
		return len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF
	case "application/pdf":
		return len(data) >= 5 && bytes.HasPrefix(data, []byte("%PDF-"))
	default:
		return false
	}
}
