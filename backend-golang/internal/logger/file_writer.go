package logger

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const archiveTimeFormat = "2006-01-02T15-04-05.000000000"

const legacyArchiveTimeFormat = "2006-01-02T15-04-05.000"

type fileWriter struct {
	mu     sync.Mutex
	file   *os.File
	lock   *os.File
	opts   Options
	now    func() time.Time
	closed bool
}

func newFileWriter(opts Options) (*fileWriter, error) {
	if opts.AppName == "" || opts.AppName == "." || opts.AppName == ".." || strings.ContainsAny(opts.AppName, "/\\") {
		return nil, errors.New("APP_NAME must be a non-empty filename component")
	}
	if opts.Directory == "" || opts.MaxSizeMB < 1 || opts.MaxSizeMB > 1048576 ||
		opts.MaxBackups < 1 || opts.RetentionDays < 1 || opts.RetentionDays > 36500 || opts.MaintenanceInterval <= 0 {
		return nil, errors.New("file logging requires a directory, positive size/backups/retention/maintenance interval, and supported size/retention ranges")
	}
	if err := os.MkdirAll(opts.Directory, 0700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	lockPath := filepath.Join(opts.Directory, opts.AppName+".lock")
	lock, err := openLogFile(lockPath, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, fmt.Errorf("open log ownership lock: %w", err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("log stream already owned or unavailable; use a separate APP_NAME/LOG_DIRECTORY per process: %w", err)
	}
	w := &fileWriter{lock: lock, opts: opts, now: time.Now}
	if err := w.ensureActive(w.now()); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

func openLogFile(path string, flags int) (*os.File, error) {
	// Supported on Linux/macOS. Never follow a symlink for a sink or lock.
	fd, err := unix.Open(path, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = errors.New("log path is not a regular file")
		}
		return nil, err
	}
	return f, nil
}

// ensureActive runs under mu after construction. Release the old descriptor
// when an operator removes/replaces the pathname or the local date changes.
func (w *fileWriter) ensureActive(now time.Time) error {
	path := filepath.Join(w.opts.Directory, w.opts.AppName+"-"+now.Format("2006-01-02")+".log")
	if w.file != nil {
		held, heldErr := w.file.Stat()
		visible, visibleErr := os.Lstat(path)
		if heldErr == nil && visibleErr == nil && visible.Mode().IsRegular() && os.SameFile(held, visible) {
			return nil
		}
		// Close first even if reopening fails, so an unlinked inode cannot grow.
		err := w.file.Close()
		w.file = nil
		if err != nil {
			return fmt.Errorf("close previous log sink: %w", err)
		}
	}
	f, err := openLogFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return fmt.Errorf("open active log: %w", err)
	}
	w.file = f
	return nil
}

func (w *fileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	max := int64(w.opts.MaxSizeMB) * 1024 * 1024
	if int64(len(p)) > max {
		return 0, errors.New("log entry exceeds LOG_MAX_SIZE_MB")
	}
	now := w.now()
	if err := w.ensureActive(now); err != nil {
		return 0, err
	}
	info, err := w.file.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat active log: %w", err)
	}
	if info.Size()+int64(len(p)) > max {
		if err := w.rotate(now); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	if err != nil {
		return n, fmt.Errorf("write active log: %w", err)
	}
	return n, nil
}

func (w *fileWriter) rotate(now time.Time) error {
	path := w.file.Name()
	if err := w.file.Close(); err != nil {
		w.file = nil
		return fmt.Errorf("close log for rotation: %w", err)
	}
	w.file = nil
	archive := filepath.Join(w.opts.Directory, w.opts.AppName+"-"+now.Format(archiveTimeFormat)+".log")
	// Link then unlink prevents overwriting an existing archive on a timestamp
	// collision. Both paths are in the same directory/filesystem.
	if err := os.Link(path, archive); err != nil {
		return fmt.Errorf("archive log: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove rotated active pathname: %w", err)
	}
	return w.ensureActive(now)
}

func (w *fileWriter) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return os.ErrClosed
	}
	if w.file == nil {
		return nil
	}
	return w.file.Sync()
}

func (w *fileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	var err error
	if w.file != nil {
		err = errors.Join(w.file.Sync(), w.file.Close())
		w.file = nil
	}
	// Keep the pathname: deleting it permits locking a different inode while
	// another process still owns the old lock.
	return errors.Join(err, w.lock.Close())
}

type archive struct {
	path string
	info os.FileInfo
	time time.Time
}

// Only the Logger's maintenance worker calls maintain, and Close waits for it.
func (w *fileWriter) maintain() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return os.ErrClosed
	}
	now := w.now()
	if err := w.ensureActive(now); err != nil {
		w.mu.Unlock()
		return err
	}
	active, err := w.file.Stat()
	w.mu.Unlock()
	if err != nil {
		return fmt.Errorf("stat log during maintenance: %w", err)
	}
	archives, err := w.archives(now, active)
	if err != nil {
		return err
	}
	cutoff := now.Add(-time.Duration(w.opts.RetentionDays) * 24 * time.Hour)
	var result error
	var retained []archive
	for i, a := range archives {
		current, err := os.Lstat(a.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			result = errors.Join(result, fmt.Errorf("inspect archive before cleanup: %w", err))
			continue
		}
		if !current.Mode().IsRegular() || !os.SameFile(current, a.info) {
			result = errors.Join(result, fmt.Errorf("archive changed during cleanup: %s", filepath.Base(a.path)))
			continue
		}
		if a.time.Before(cutoff) || i >= w.opts.MaxBackups {
			if err := os.Remove(a.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				result = errors.Join(result, fmt.Errorf("remove log archive %s: %w", filepath.Base(a.path), err))
			}
		} else {
			retained = append(retained, a)
		}
	}
	// Free expired archives before allocating temporary compression space.
	for _, a := range retained {
		if w.opts.Compress && !strings.HasSuffix(a.path, ".gz") {
			if err := compressArchive(a.path); err != nil {
				result = errors.Join(result, fmt.Errorf("compress log archive %s: %w", filepath.Base(a.path), err))
			}
		}
	}
	return result
}

func (w *fileWriter) archives(now time.Time, active os.FileInfo) ([]archive, error) {
	entries, err := os.ReadDir(w.opts.Directory)
	if err != nil {
		return nil, fmt.Errorf("read log archives: %w", err)
	}
	var archives []archive
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), w.opts.AppName+"-") {
			continue
		}
		at, eligible := w.archiveTime(entry.Name(), now)
		if !eligible {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("stat log archive: %w", err)
		}
		if !info.Mode().IsRegular() || os.SameFile(info, active) {
			continue
		}
		archives = append(archives, archive{filepath.Join(w.opts.Directory, entry.Name()), info, at})
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].time.Equal(archives[j].time) {
			return archives[i].path < archives[j].path
		}
		return archives[i].time.After(archives[j].time)
	})
	return archives, nil
}

func (w *fileWriter) archiveTime(name string, now time.Time) (time.Time, bool) {
	if !strings.HasSuffix(name, ".log") && !strings.HasSuffix(name, ".log.gz") {
		return time.Time{}, false
	}
	stamp := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".log"), w.opts.AppName+"-")
	if at, err := time.ParseInLocation(archiveTimeFormat, stamp, now.Location()); err == nil {
		return at, !at.After(now)
	}
	if day, err := time.ParseInLocation("2006-01-02", stamp, now.Location()); err == nil {
		return day, stamp < now.Format("2006-01-02")
	}
	// Previous lumberjack files include both the startup day and rotation time.
	if len(stamp) != 11+len(legacyArchiveTimeFormat) || stamp[10] != '-' {
		return time.Time{}, false
	}
	day, dayErr := time.ParseInLocation("2006-01-02", stamp[:10], now.Location())
	// The previous lumberjack configuration used its default UTC timestamps.
	at, atErr := time.Parse(legacyArchiveTimeFormat, stamp[11:])
	return at, dayErr == nil && atErr == nil && !at.Before(day) && !at.After(now)
}

func compressArchive(path string) error {
	src, err := openLogFile(path, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer src.Close()
	tmpPath := path + ".gz.tmp"
	dst, err := openLogFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	defer os.Remove(tmpPath) // Only the temporary file created by this call.
	zip := gzip.NewWriter(dst)
	_, copyErr := io.Copy(zip, src)
	err = errors.Join(copyErr, zip.Close(), dst.Sync(), dst.Close(), src.Close())
	if err != nil {
		return err
	}
	if err := os.Link(tmpPath, path+".gz"); err != nil {
		return err // Never overwrite a pre-existing compressed archive.
	}
	return os.Remove(path)
}
