package clients

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"folksart-be/backend-golang/internal/domain"
)

// LocalObjectStore stores KYC quarantine and clean encrypted objects on local filesystem
// with strict path normalization. Used in single-host local/dev deployments as the S3 adapter.
type LocalObjectStore struct {
	baseDir string
}

func NewLocalObjectStore(baseDir string) (domain.ObjectStorage, error) {
	dir := strings.TrimSpace(baseDir)
	if dir == "" {
		dir = "storage/kyc"
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve kyc storage dir: %w", err)
	}
	for _, stage := range []string{"quarantine", "clean"} {
		if err := os.MkdirAll(filepath.Join(abs, stage), 0o750); err != nil {
			return nil, fmt.Errorf("create %s storage dir: %w", stage, err)
		}
	}
	return &LocalObjectStore{baseDir: abs}, nil
}

func (s *LocalObjectStore) resolvePath(stage, key string) (string, error) {
	cleaned := filepath.Clean(strings.TrimLeft(key, "/\\"))
	if cleaned == "." || cleaned == "" || strings.Contains(cleaned, "..") {
		return "", errors.New("invalid object key")
	}
	root := filepath.Join(s.baseDir, stage)
	full := filepath.Join(root, cleaned)
	rel, err := filepath.Rel(root, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", errors.New("object key escapes storage root")
	}
	return full, nil
}

func (s *LocalObjectStore) PutQuarantine(_ context.Context, key string, data []byte) error {
	p, err := s.resolvePath("quarantine", key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

func (s *LocalObjectStore) GetQuarantine(_ context.Context, key string) ([]byte, error) {
	p, err := s.resolvePath("quarantine", key)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func (s *LocalObjectStore) DeleteQuarantine(_ context.Context, key string) error {
	p, err := s.resolvePath("quarantine", key)
	if err != nil {
		return err
	}
	err = os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *LocalObjectStore) PutClean(_ context.Context, key string, encrypted []byte) error {
	p, err := s.resolvePath("clean", key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return os.WriteFile(p, encrypted, 0o600)
}

func (s *LocalObjectStore) GetClean(_ context.Context, key string) ([]byte, error) {
	p, err := s.resolvePath("clean", key)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}
