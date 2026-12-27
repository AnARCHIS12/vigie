package backup

import (
	"archive/tar"
	"compress/gzip"

	"crowdsec-manager/internal/logger"
	"os"
	"path/filepath"
	"testing"
)

func init() { logger.Init("error", "") }

func TestBackupIDCannotLeaveBackupDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "backups")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "other.tar.gz")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewManager(dir, 1)
	if err := m.Delete("../other"); err == nil {
		t.Fatal("delete accepted a path")
	}
	if err := m.Restore("../other"); err == nil {
		t.Fatal("restore accepted a path")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("file outside the backup dir was removed")
	}
}

func TestExtractRejectsEntriesOutsideDestination(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "evil.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "../escaped", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []interface{ Close() error }{tw, gz, f} {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	dest := filepath.Join(root, "dest")
	if err := NewManager(root, 1).extractArchive(archive, dest); err == nil {
		t.Fatal("tar slip accepted")
	}
	if _, err := os.Stat(filepath.Join(root, "escaped")); err == nil {
		t.Fatal("file written outside destination")
	}
}
