package logger

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testOptions(t *testing.T) Options {
	t.Helper()
	dir := t.TempDir()
	t.Logf("Scratch directory (Go testing cleanup): %s", dir)
	return Options{AppName: "test-app", Directory: dir, ToFile: true, Level: "info",
		MaxSizeMB: 1, MaxBackups: 3, RetentionDays: 21, MaintenanceInterval: time.Hour}
}

func testWriter(t *testing.T) *fileWriter {
	t.Helper()
	w, err := newFileWriter(testOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	return w
}

func mustWrite(t *testing.T, w io.Writer, value string) {
	t.Helper()
	if n, err := io.WriteString(w, value); err != nil || n != len(value) {
		t.Fatalf("write = %d, %v", n, err)
	}
}

func assertContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("content of %s = %q, %v; want %q", path, got, err, want)
	}
}

func TestDeletedActiveFileReleasesDescriptor(t *testing.T) {
	for _, recovery := range []string{"write", "idle-maintenance"} {
		t.Run(recovery, func(t *testing.T) {
			w := testWriter(t)
			mustWrite(t, w, "before")
			old := w.file
			path := old.Name()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if recovery == "idle-maintenance" {
				if err := w.maintain(); err != nil {
					t.Fatal(err)
				}
			}
			mustWrite(t, w, "after")
			if _, err := old.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("deleted descriptor remains open: %v", err)
			}
			assertContent(t, path, "after")
		})
	}
}

func TestReplacedActiveFileReopensWithoutTruncation(t *testing.T) {
	w := testWriter(t)
	mustWrite(t, w, "old")
	old := w.file
	path := old.Name()
	if err := os.Rename(path, path+".operator-backup"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement-"), 0600); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, w, "new")
	assertContent(t, path, "replacement-new")
	assertContent(t, path+".operator-backup", "old")
	if _, err := old.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("old descriptor: %v", err)
	}
}

func TestReopenFailureClosesOldDescriptorAndRecovers(t *testing.T) {
	w := testWriter(t)
	old := w.file
	path := old.Name()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("lost")); err == nil {
		t.Fatal("expected reopen failure")
	}
	if _, err := old.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("old descriptor: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, w, "recovered")
	assertContent(t, path, "recovered")
}

func TestDailyRotationClosesPreviousDayWithoutTraffic(t *testing.T) {
	w := testWriter(t)
	mustWrite(t, w, "yesterday")
	old := w.file
	next := time.Now().AddDate(0, 0, 1)
	w.now = func() time.Time { return next }
	if err := w.maintain(); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("previous day descriptor: %v", err)
	}
	mustWrite(t, w, "today")
	assertContent(t, old.Name(), "yesterday")
	assertContent(t, w.file.Name(), "today")
}

func TestSizeRotationPreservesEntries(t *testing.T) {
	w := testWriter(t)
	first := bytes.Repeat([]byte("a"), 1024*1024)
	if _, err := w.Write(first); err != nil {
		t.Fatal(err)
	}
	old := w.file
	mustWrite(t, w, "next")
	if _, err := old.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("rotated descriptor: %v", err)
	}
	assertContent(t, w.file.Name(), "next")
	info, _ := w.file.Stat()
	archives, err := w.archives(w.now(), info)
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives = %v, %v", archives, err)
	}
	got, err := os.ReadFile(archives[0].path)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatal("rotated entry was not preserved")
	}
	if _, err := w.Write(bytes.Repeat([]byte("b"), 1024*1024+1)); err == nil {
		t.Fatal("oversized entry accepted")
	}
	assertContent(t, w.file.Name(), "next")
}

func TestOwnershipLock(t *testing.T) {
	w := testWriter(t)
	if duplicate, err := newFileWriter(w.opts); err == nil {
		duplicate.Close()
		t.Fatal("second writer acquired same stream")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := newFileWriter(w.opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("late")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close = %v", err)
	}
}

func TestRetentionExcludesActiveUnrelatedSymlinksAndHardlinks(t *testing.T) {
	w := testWriter(t)
	mustWrite(t, w, "active")
	now := w.now()
	var owned []string
	for _, days := range []int{1, 2, 3, 4, 40} {
		path := filepath.Join(w.opts.Directory, w.opts.AppName+"-"+now.AddDate(0, 0, -days).Format("2006-01-02")+".log")
		if err := os.WriteFile(path, []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
		owned = append(owned, path)
	}
	foreign := filepath.Join(w.opts.Directory, "another-app-2000-01-01.log")
	malformed := filepath.Join(w.opts.Directory, "test-app-2000-01-01.notes")
	for _, path := range []string{foreign, malformed} {
		if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	symlink := filepath.Join(w.opts.Directory, "test-app-1999-01-01.log")
	if err := os.Symlink(foreign, symlink); err != nil {
		t.Fatal(err)
	}
	hardlink := filepath.Join(w.opts.Directory, "test-app-1998-01-01.log")
	if err := os.Link(w.file.Name(), hardlink); err != nil {
		t.Fatal(err)
	}
	if err := w.maintain(); err != nil {
		t.Fatal(err)
	}
	for i, path := range owned {
		_, err := os.Stat(path)
		if i < 3 && err != nil {
			t.Fatalf("retained archive removed: %v", err)
		}
		if i >= 3 && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expired/excess archive retained: %s", path)
		}
	}
	for _, path := range []string{foreign, malformed, symlink, hardlink} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("unowned or active alias deleted: %s", path)
		}
	}
	assertContent(t, w.file.Name(), "active")
}

func TestCompressionPreservesDataAndCleansTemporaryFile(t *testing.T) {
	w := testWriter(t)
	w.opts.Compress = true
	path := filepath.Join(w.opts.Directory, "test-app-"+w.now().AddDate(0, 0, -1).Format("2006-01-02")+".log")
	if err := os.WriteFile(path, []byte("archive data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := w.maintain(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path + ".gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	got, err := io.ReadAll(z)
	if err != nil || string(got) != "archive data" {
		t.Fatalf("compressed content = %q, %v", got, err)
	}
	for _, removed := range []string{path, path + ".gz.tmp"} {
		if _, err := os.Stat(removed); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("leftover %s", removed)
		}
	}
}

func TestCompressionFailurePreservesOriginalAndExistingDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.log")
	t.Logf("Scratch directory (Go testing cleanup): %s", filepath.Dir(path))
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".gz", []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := compressArchive(path); err == nil {
		t.Fatal("expected destination collision")
	}
	assertContent(t, path, "original")
	assertContent(t, path+".gz", "existing")
	if _, err := os.Stat(path + ".gz.tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary file not cleaned")
	}
}

func TestConcurrentWritesRotationAndMaintenance(t *testing.T) {
	w := testWriter(t)
	w.opts.MaxBackups = 100
	w.opts.Compress = true
	const workers, records = 4, 100
	payload := strings.Repeat("x", 4096)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for record := 0; record < records; record++ {
				line := fmt.Sprintf("%d:%d:%s\n", worker, record, payload)
				if _, err := io.WriteString(w, line); err != nil {
					t.Error(err)
					return
				}
			}
		}(worker)
	}
	for i := 0; i < 10; i++ {
		if err := w.maintain(); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	if err := w.maintain(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(w.opts.Directory)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".lock") {
			continue
		}
		f, err := os.Open(filepath.Join(w.opts.Directory, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var reader io.Reader = f
		var z *gzip.Reader
		if strings.HasSuffix(entry.Name(), ".gz") {
			z, err = gzip.NewReader(f)
			if err != nil {
				t.Fatal(err)
			}
			reader = z
		}
		data, err := io.ReadAll(reader)
		if z != nil {
			z.Close()
		}
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
			if seen[line] {
				t.Fatal("duplicate record after rotation")
			}
			seen[line] = true
		}
	}
	if len(seen) != workers*records {
		t.Fatalf("retained %d records, want %d", len(seen), workers*records)
	}
}

func TestActiveSymlinkIsRejected(t *testing.T) {
	w := testWriter(t)
	old := w.file
	path := old.Name()
	target := filepath.Join(w.opts.Directory, "unrelated.log")
	if err := os.WriteFile(target, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("must-not-write")); err == nil {
		t.Fatal("active symlink accepted")
	}
	assertContent(t, target, "preserve")
	if _, err := old.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("unlinked descriptor: %v", err)
	}
}

func TestArchiveCollisionDoesNotOverwrite(t *testing.T) {
	w := testWriter(t)
	now := w.now()
	w.now = func() time.Time { return now }
	path := filepath.Join(w.opts.Directory, w.opts.AppName+"-"+now.Format(archiveTimeFormat)+".log")
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(bytes.Repeat([]byte("a"), 1024*1024)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("next")); err == nil {
		t.Fatal("archive collision silently overwritten")
	}
	assertContent(t, path, "existing")
	w.now = func() time.Time { return now.Add(time.Nanosecond) }
	mustWrite(t, w, "recovered")
	assertContent(t, w.file.Name(), "recovered")
}

func TestOwnershipAcrossProcesses(t *testing.T) {
	w := testWriter(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestOwnershipSubprocess$")
	cmd.Env = append(os.Environ(), "LOGGER_TEST_OWNERSHIP_DIR="+w.opts.Directory)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ownership subprocess: %v\n%s", err, output)
	}
}

func TestOwnershipSubprocess(t *testing.T) {
	dir := os.Getenv("LOGGER_TEST_OWNERSHIP_DIR")
	if dir == "" {
		t.Skip("subprocess helper")
	}
	opts := Options{AppName: "test-app", Directory: dir, MaxSizeMB: 1, MaxBackups: 3,
		RetentionDays: 21, MaintenanceInterval: time.Hour}
	if w, err := newFileWriter(opts); err == nil {
		w.Close()
		t.Fatal("another process acquired the same stream")
	}
}

func TestLegacyLumberjackRetention(t *testing.T) {
	w := testWriter(t)
	old := w.now().AddDate(0, 0, -30)
	name := w.opts.AppName + "-" + old.Format("2006-01-02") + "-" + old.Format(legacyArchiveTimeFormat) + ".log.gz"
	path := filepath.Join(w.opts.Directory, name)
	if err := os.WriteFile(path, []byte("legacy archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := w.maintain(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired legacy archive retained: %v", err)
	}
}
