package logger

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"folksart-be/backend-golang/internal/ctxutil"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// Options is supplied by the composition root, independently of configuration loading.
type Options struct {
	AppName             string
	ServiceName         string
	Environment         string
	Directory           string
	ToStdout            bool
	ToFile              bool
	Level               string
	MaxSizeMB           int
	MaxBackups          int
	RetentionDays       int
	Compress            bool
	MaintenanceInterval time.Duration
}

// Logger owns its file sink and maintenance worker. Close it after producers drain.
type Logger struct {
	*zap.Logger
	file *fileWriter
	stop chan struct{}
	done chan struct{}
	once sync.Once
	err  error
}

func New(opts Options) (*Logger, error) {
	var level zapcore.Level
	if err := level.UnmarshalText([]byte(opts.Level)); err != nil {
		return nil, fmt.Errorf("invalid LOG_LEVEL: %w", err)
	}
	if !opts.ToStdout && !opts.ToFile {
		return nil, errors.New("at least one logging output must be enabled")
	}
	enc := zap.NewProductionEncoderConfig()
	enc.TimeKey = "@timestamp"
	enc.MessageKey = "message"
	enc.EncodeTime = zapcore.ISO8601TimeEncoder
	var cores []zapcore.Core
	l := &Logger{}
	if opts.ToStdout {
		// Do not fsync pipes or terminals when shutting down.
		out := zapcore.AddSync(writerOnly{os.Stdout})
		cores = append(cores, zapcore.NewCore(zapcore.NewJSONEncoder(enc), out, level))
	}
	if opts.ToFile {
		var err error
		l.file, err = newFileWriter(opts)
		if err != nil {
			return nil, err
		}
		cores = append(cores, zapcore.NewCore(zapcore.NewJSONEncoder(enc), l.file, level))
		l.stop, l.done = make(chan struct{}), make(chan struct{})
		go l.maintain(opts.MaintenanceInterval)
	}
	base := zap.New(zapcore.NewTee(cores...), zap.AddCaller(), zap.AddStacktrace(zapcore.ErrorLevel),
		zap.ErrorOutput(zapcore.Lock(zapcore.AddSync(writerOnly{os.Stderr}))))

	var defaultFields []zap.Field
	if svc := opts.ServiceName; svc != "" {
		defaultFields = append(defaultFields, zap.String("service.name", svc))
	} else if opts.AppName != "" {
		defaultFields = append(defaultFields, zap.String("service.name", opts.AppName))
	}
	if opts.Environment != "" {
		defaultFields = append(defaultFields, zap.String("environment", opts.Environment))
	}
	if len(defaultFields) > 0 {
		base = base.With(defaultFields...)
	}

	l.Logger = base
	return l, nil
}

func (l *Logger) maintain(interval time.Duration) {
	defer close(l.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	// Also clean archives from previous runs without waiting for traffic.
	for {
		if err := l.file.maintain(); err != nil {
			fmt.Fprintf(os.Stderr, "[LOGGING] maintenance failed: %v\n", err)
		}
		select {
		case <-l.stop:
			return
		case <-ticker.C:
		}
	}
}

func (l *Logger) Close() error {
	l.once.Do(func() {
		if l.file != nil {
			close(l.stop)
			<-l.done
		}
		l.err = l.Sync()
		if l.file != nil {
			l.err = errors.Join(l.err, l.file.Close())
		}
	})
	return l.err
}

func (l *Logger) For(ctx context.Context) *zap.Logger {
	var fields []zap.Field
	if id := ctxutil.GetRequestID(ctx); id != "" {
		fields = append(fields, zap.String("request_id", id))
	}
	if tid := ctxutil.GetTraceID(ctx); tid != "" {
		fields = append(fields, zap.String("trace_id", tid))
	}
	if len(fields) == 0 {
		return l.Logger
	}
	return l.With(fields...)
}

type writerOnly struct{ io.Writer }

// RedactFieldClass represents schema-driven PII redaction policies.
type RedactFieldClass string

const (
	RedactDrop RedactFieldClass = "DROP"
	RedactMask RedactFieldClass = "MASK"
	RedactHash RedactFieldClass = "HASH"
)

var defaultRedactionPolicy = map[string]RedactFieldClass{
	"password":          RedactDrop,
	"current_password":  RedactDrop,
	"new_password":      RedactDrop,
	"password_hash":     RedactDrop,
	"otp":               RedactDrop,
	"otp_code":          RedactDrop,
	"totp_code":         RedactDrop,
	"secret":            RedactDrop,
	"mfa_secret":        RedactDrop,
	"authorization":     RedactDrop,
	"access_token":      RedactDrop,
	"refresh_token":     RedactDrop,
	"token":             RedactDrop,
	"limited_action_token": RedactDrop,
	"email":             RedactMask,
	"new_email":         RedactMask,
	"old_email":         RedactMask,
	"phone":             RedactMask,
	"new_phone":         RedactMask,
	"old_phone":         RedactMask,
	"nik":               RedactHash,
	"national_id":       RedactHash,
	"ip":                RedactMask,
	"ip_address":        RedactMask,
}

// RedactMap applies schema-driven DROP / MASK / HASH redaction rules before writing
// payloads to application logs or audit trails.
func RedactMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		lower := strings.ToLower(k)
		if nested, ok := v.(map[string]any); ok {
			out[k] = RedactMap(nested)
			continue
		}
		policy, found := defaultRedactionPolicy[lower]
		if !found {
			if strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "otp") {
				policy = RedactDrop
				found = true
			}
		}
		if !found {
			out[k] = v
			continue
		}
		switch policy {
		case RedactDrop:
			out[k] = "[REDACTED]"
		case RedactMask:
			out[k] = MaskString(fmt.Sprint(v))
		case RedactHash:
			sum := sha256.Sum256([]byte(fmt.Sprint(v)))
			out[k] = "sha256:" + hex.EncodeToString(sum[:8])
		}
	}
	return out
}

// MaskString keeps up to 2 leading characters and domain/suffix while masking PII.
func MaskString(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if at := strings.IndexByte(s, '@'); at > 0 {
		local := s[:at]
		domain := s[at:]
		if len(local) <= 2 {
			return local[:1] + "***" + domain
		}
		return local[:2] + "***" + domain
	}
	if len(s) <= 4 {
		return "***"
	}
	return s[:2] + "***" + s[len(s)-2:]
}
