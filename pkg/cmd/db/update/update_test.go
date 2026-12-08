package update

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func Test_readChanges(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    []string
	}{
		{name: "one per line", content: "data/CVE-1.json\ndata/a b.json\r\n\ndatasource.json", want: []string{"data/CVE-1.json", "data/a b.json", "datasource.json"}},
		{name: "NUL-separated", content: "data/CVE-1.json\x00data/a\nb.json\x00", want: []string{"data/CVE-1.json", "data/a\nb.json"}},
		{name: "empty: no file differs", content: "", want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "changes")
			if err := os.WriteFile(path, []byte(tt.content), 0o644); err != nil {
				t.Fatalf("write %s. error = %v", path, err)
			}
			got, err := readChanges(path)
			if err != nil {
				t.Fatalf("readChanges() error = %v", err)
			}
			if got == nil {
				t.Fatal("readChanges() = nil, want a list: nil has the trees compared")
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("readChanges() (-expected +got):\n%s", diff)
			}
		})
	}

	if _, err := readChanges(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("readChanges() error = nil, want an error")
	}

	// A path git quoted names no file: it is not one to skip.
	quoted := filepath.Join(t.TempDir(), "changes")
	if err := os.WriteFile(quoted, []byte("data/CVE-1.json\n\"data/caf\\303\\251.json\"\n"), 0o644); err != nil {
		t.Fatalf("write %s. error = %v", quoted, err)
	}
	if _, err := readChanges(quoted); err == nil {
		t.Error("readChanges() of a quoted path error = nil, want an error")
	}
}
