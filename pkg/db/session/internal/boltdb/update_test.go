package boltdb_test

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	attackTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/attack"
	kindTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/attack/kind"
	capecTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/capec"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/cwe"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	detectionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	vcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	vcBinaryPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/binary"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	repositoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource/repository"
	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/boltdb"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
)

// advisory is an advisory ID, with a title after "|" to tell two advisories
// of one ID apart.
func advisory(s string) advisoryTypes.Advisory {
	id, title, _ := strings.Cut(s, "|")
	return advisoryTypes.Advisory{Content: advisoryContentTypes.Content{ID: advisoryContentTypes.AdvisoryID(id), Title: title}}
}

func vulnerability(s string) vulnerabilityTypes.Vulnerability {
	id, title, _ := strings.Cut(s, "|")
	return vulnerabilityTypes.Vulnerability{Content: vulnerabilityContentTypes.Content{ID: vulnerabilityContentTypes.VulnerabilityID(id), Title: title}}
}

func detection(ecosystem string, pkgs ...string) detectionTypes.Detection {
	cns := make([]criterionTypes.Criterion, 0, len(pkgs))
	for _, p := range pkgs {
		cns = append(cns, criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeVersion,
			Version: &vcTypes.Criterion{
				Vulnerable: true,
				Package: vcPackageTypes.Package{
					Type:   vcPackageTypes.PackageTypeBinary,
					Binary: &vcBinaryPackageTypes.Package{Name: p},
				},
			},
		})
	}
	return detectionTypes.Detection{
		Ecosystem:  ecosystemTypes.Ecosystem(ecosystem),
		Conditions: []conditionTypes.Condition{{Criteria: criteriaTypes.Criteria{Operator: criteriaTypes.CriteriaOperatorTypeOR, Criterions: cns}}},
	}
}

// marshalFile encodes v as vuls-data-update writes an extracted file: sorted.
func marshalFile(t *testing.T, v any) []byte {
	t.Helper()

	switch v := v.(type) {
	case *dataTypes.Data:
		v.Sort()
	case *microsoftkbTypes.KB:
		v.Sort()
	case *attackTypes.Attack:
		v.Sort()
	case *capecTypes.CAPEC:
		v.Sort()
	case *cweTypes.CWE:
		v.Sort()
	case *datasourceTypes.DataSource:
		v.Sort()
	default:
		t.Fatalf("unexpected type %T", v)
	}
	bs, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		t.Fatalf("marshal %T. error = %v", v, err)
	}
	return bs
}

// repo is the tree of one data source's extracted repository.
type repo struct {
	t      *testing.T
	source sourceTypes.SourceID
	files  fstest.MapFS
}

func newRepo(t *testing.T, source, commit string) *repo {
	t.Helper()

	r := &repo{t: t, source: sourceTypes.SourceID(source), files: fstest.MapFS{}}
	r.files["datasource.json"] = &fstest.MapFile{Data: marshalFile(t, &datasourceTypes.DataSource{
		ID:        r.source,
		Name:      &source,
		Extracted: &repositoryTypes.Repository{URL: fmt.Sprintf("example.com/%s", source), Commit: commit},
	})}
	return r
}

func (r *repo) data(path, id string, advisories, vulnerabilities []string, detections ...detectionTypes.Detection) *repo {
	r.t.Helper()

	d := &dataTypes.Data{ID: dataTypes.RootID(id), Detections: detections, DataSource: sourceTypes.Source{ID: r.source}}
	for _, a := range advisories {
		d.Advisories = append(d.Advisories, advisory(a))
	}
	for _, v := range vulnerabilities {
		d.Vulnerabilities = append(d.Vulnerabilities, vulnerability(v))
	}
	r.files[path] = &fstest.MapFile{Data: marshalFile(r.t, d)}
	return r
}

func (r *repo) kb(id string, products ...string) *repo {
	r.t.Helper()
	r.files[fmt.Sprintf("microsoftkb/%s.json", id)] = &fstest.MapFile{Data: marshalFile(r.t, &microsoftkbTypes.KB{KBID: id, Products: products, DataSource: sourceTypes.Source{ID: r.source}})}
	return r
}

func (r *repo) attack(kind kindTypes.Kind, id, name string) *repo {
	r.t.Helper()
	r.files[fmt.Sprintf("attack/%s/%s.json", kind, id)] = &fstest.MapFile{Data: marshalFile(r.t, &attackTypes.Attack{ID: id, Kind: kind, Name: name, DataSource: sourceTypes.Source{ID: r.source}})}
	return r
}

func (r *repo) capec(id, name string) *repo {
	r.t.Helper()
	r.files[fmt.Sprintf("capec/%s.json", id)] = &fstest.MapFile{Data: marshalFile(r.t, &capecTypes.CAPEC{ID: id, Name: name, DataSource: sourceTypes.Source{ID: r.source}})}
	return r
}

func (r *repo) cwe(id, name string) *repo {
	r.t.Helper()
	r.files[fmt.Sprintf("cwe/%s.json", id)] = &fstest.MapFile{Data: marshalFile(r.t, &cweTypes.CWE{ID: id, Name: name, DataSource: sourceTypes.Source{ID: r.source}})}
	return r
}

// dir writes the tree to a directory, for Put.
func (r *repo) dir() string {
	r.t.Helper()

	root := r.t.TempDir()
	for p, f := range r.files {
		path := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			r.t.Fatalf("mkdir %s. error = %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, f.Data, 0o644); err != nil {
			r.t.Fatalf("write %s. error = %v", path, err)
		}
	}
	return root
}

// buildDB puts repos into a new database, in order, as db init and db add do.
func buildDB(t *testing.T, batchSize int, repos ...*repo) *boltdb.Connection {
	t.Helper()

	c := &boltdb.Connection{Config: &boltdb.Config{Path: filepath.Join(t.TempDir(), "vuls.db"), PutBatchSize: batchSize}}
	if err := c.Open(); err != nil {
		t.Fatalf("open db. error = %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close db. error = %v", err)
		}
	})

	if err := c.Initialize(); err != nil {
		t.Fatalf("initialize db. error = %v", err)
	}
	for _, r := range repos {
		if err := c.Put(r.dir()); err != nil {
			t.Fatalf("put %s. error = %v", r.source, err)
		}
	}
	return c
}

// diffDB compares two databases byte for byte, the metadata aside: its
// last_modified is the time of the last write.
func diffDB(t *testing.T, want, got *boltdb.Connection) []string {
	t.Helper()

	w, err := walkDB(want.Conn())
	if err != nil {
		t.Fatalf("walk want db. error = %v", err)
	}
	g, err := walkDB(got.Conn())
	if err != nil {
		t.Fatalf("walk got db. error = %v", err)
	}

	var diffs []string
	for _, k := range slices.Sorted(maps.Keys(w)) {
		if k == "metadata -> db" {
			continue
		}
		gv, ok := g[k]
		switch {
		case !ok:
			diffs = append(diffs, fmt.Sprintf("%q is missing, want: %s", k, w[k]))
		case !bytes.Equal(w[k], gv):
			diffs = append(diffs, fmt.Sprintf("%q differs\n  want: %s\n  got:  %s", k, w[k], gv))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(g)) {
		if _, ok := w[k]; !ok {
			diffs = append(diffs, fmt.Sprintf("%q is unexpected, got: %s", k, g[k]))
		}
	}
	return diffs
}

func order(repos ...*repo) []sourceTypes.SourceID {
	ids := make([]sourceTypes.SourceID, 0, len(repos))
	for _, r := range repos {
		ids = append(ids, r.source)
	}
	return ids
}

// TestConnection_Update checks that a database built from the old trees and
// updated to the new ones is, byte for byte, the database built from the new
// trees.
func TestConnection_Update(t *testing.T) {
	type source struct {
		old *repo
		// new is the tree the source is updated to; nil for a source that
		// does not change.
		new *repo
	}
	tests := []struct {
		name    string
		sources func(t *testing.T) []source
		// absent lists keys the updated database must not have.
		absent []string
	}{
		{
			name: "modify a root: conditions, advisories and vulnerabilities",
			sources: func(t *testing.T) []source {
				return []source{{
					old: newRepo(t, "source-a", "c1").
						data("data/ROOT-1.json", "ROOT-1", []string{"ADV-1", "ADV-2"}, []string{"CVE-1", "CVE-2"}, detection("eco:1", "pkg-a", "pkg-b")).
						data("data/ROOT-2.json", "ROOT-2", []string{"ADV-3"}, []string{"CVE-3"}, detection("eco:1", "pkg-b")),
					new: newRepo(t, "source-a", "c2").
						data("data/ROOT-1.json", "ROOT-1", []string{"ADV-2", "ADV-4"}, []string{"CVE-2"}, detection("eco:1", "pkg-b", "pkg-c")).
						data("data/ROOT-2.json", "ROOT-2", []string{"ADV-3"}, []string{"CVE-3"}, detection("eco:1", "pkg-b")),
				}}
			},
			absent: []string{"eco:1 -> index -> pkg-a", "vulnerability -> advisory -> ADV-1", "vulnerability -> vulnerability -> CVE-1"},
		},
		{
			name: "delete the only root of an ecosystem",
			sources: func(t *testing.T) []source {
				return []source{{
					old: newRepo(t, "source-a", "c1").
						data("data/ROOT-1.json", "ROOT-1", []string{"ADV-1"}, []string{"CVE-1"}, detection("eco:1", "pkg-a")).
						data("data/ROOT-2.json", "ROOT-2", []string{"ADV-2"}, []string{"CVE-2"}, detection("eco:2", "pkg-a")),
					new: newRepo(t, "source-a", "c2").
						data("data/ROOT-1.json", "ROOT-1", []string{"ADV-1"}, []string{"CVE-1"}, detection("eco:1", "pkg-a")),
				}}
			},
			absent: []string{"eco:2", "vulnerability -> root -> ROOT-2"},
		},
		{
			name: "delete a root another data source also has",
			sources: func(t *testing.T) []source {
				return []source{
					{
						old: newRepo(t, "source-a", "c1").
							data("data/CVE-1.json", "CVE-1", []string{"ADV-A"}, []string{"CVE-1"}, detection("eco:1", "pkg-a", "pkg-shared")),
						new: newRepo(t, "source-a", "c2"),
					},
					{
						old: newRepo(t, "source-b", "c1").
							data("data/CVE-1.json", "CVE-1", []string{"ADV-B"}, []string{"CVE-1"}, detection("eco:1", "pkg-shared"), detection("eco:2", "pkg-b")),
					},
				}
			},
			absent: []string{"eco:1 -> index -> pkg-a", "vulnerability -> advisory -> ADV-A"},
		},
		{
			name: "add a root, and join a root of the data sources added before and after",
			sources: func(t *testing.T) []source {
				return []source{
					{
						old: newRepo(t, "source-a", "c1").
							data("data/CVE-1.json", "CVE-1", []string{"ADV-A2", "ADV-A1"}, []string{"CVE-1"}, detection("eco:1", "pkg-a")),
					},
					{
						old: newRepo(t, "source-b", "c1").
							data("data/CVE-9.json", "CVE-9", nil, []string{"CVE-9"}),
						new: newRepo(t, "source-b", "c2").
							data("data/CVE-9.json", "CVE-9", nil, []string{"CVE-9"}).
							data("data/CVE-1.json", "CVE-1", []string{"ADV-B"}, []string{"CVE-1"}, detection("eco:1", "pkg-b"), detection("eco:0", "pkg-b")).
							data("data/CVE-2.json", "CVE-2", []string{"ADV-B"}, []string{"CVE-2"}, detection("eco:1", "pkg-b")),
					},
					{
						old: newRepo(t, "source-c", "c1").
							data("data/CVE-1.json", "CVE-1", []string{"ADV-C2", "ADV-C1", "ADV-A1"}, []string{"CVE-1"}, detection("eco:3", "pkg-c"), detection("eco:1", "pkg-a")),
					},
				}
			},
		},
		{
			name: "drop an ecosystem and keys other data sources still have",
			sources: func(t *testing.T) []source {
				return []source{
					{
						old: newRepo(t, "source-a", "c1").
							data("data/CVE-1.json", "CVE-1", []string{"ADV-1"}, []string{"CVE-1"}, detection("eco:1", "pkg-a", "pkg-shared"), detection("eco:2", "pkg-a")),
						new: newRepo(t, "source-a", "c2").
							data("data/CVE-1.json", "CVE-1", []string{"ADV-1"}, []string{"CVE-1"}, detection("eco:1", "pkg-z")),
					},
					{
						old: newRepo(t, "source-b", "c1").
							data("data/CVE-1.json", "CVE-1", []string{"ADV-1"}, []string{"CVE-1"}, detection("eco:1", "pkg-shared"), detection("eco:2", "pkg-b")).
							data("data/CVE-2.json", "CVE-2", nil, []string{"CVE-2"}, detection("eco:1", "pkg-a")),
					},
				}
			},
			absent: []string{"eco:2 -> index -> pkg-a"},
		},
		{
			name: "advisory shared by two roots, and two advisories of one ID",
			sources: func(t *testing.T) []source {
				return []source{
					{
						old: newRepo(t, "source-a", "c1").
							data("data/ROOT-1.json", "ROOT-1", []string{"ADV-1|a", "ADV-1|b", "ADV-2"}, []string{"CVE-1|a", "CVE-1|b"}).
							data("data/ROOT-2.json", "ROOT-2", []string{"ADV-1"}, []string{"CVE-1"}),
						new: newRepo(t, "source-a", "c2").
							data("data/ROOT-1.json", "ROOT-1", []string{"ADV-1|a", "ADV-1|c", "ADV-1|d"}, []string{"CVE-1|b"}),
					},
					{
						old: newRepo(t, "source-b", "c1").
							data("data/ROOT-1.json", "ROOT-1", []string{"ADV-2|x", "ADV-2|y", "ADV-0"}, []string{"CVE-0|x", "CVE-0|y"}),
						new: newRepo(t, "source-b", "c2").
							data("data/ROOT-1.json", "ROOT-1", []string{"ADV-2|x", "ADV-2|y", "ADV-0", "ADV-3"}, []string{"CVE-0|x", "CVE-0|y"}),
					},
				}
			},
		},
		{
			name: "a root changes file, and a file changes root",
			sources: func(t *testing.T) []source {
				return []source{{
					old: newRepo(t, "source-a", "c1").
						data("data/2024/ROOT-1.json", "ROOT-1", []string{"ADV-1"}, []string{"CVE-1"}, detection("eco:1", "pkg-a")).
						data("data/b.json", "ROOT-2", []string{"ADV-2"}, []string{"CVE-2"}, detection("eco:1", "pkg-b")).
						data("data/c.json", "ROOT-3", []string{"ADV-3"}, []string{"CVE-3"}, detection("eco:1", "pkg-c")),
					// ROOT-1 moves to a path sorted before its old one, and
					// b.json and c.json swap their roots.
					new: newRepo(t, "source-a", "c2").
						data("data/2020/ROOT-1.json", "ROOT-1", []string{"ADV-1"}, []string{"CVE-1"}, detection("eco:1", "pkg-a", "pkg-d")).
						data("data/b.json", "ROOT-3", []string{"ADV-3"}, []string{"CVE-3"}, detection("eco:1", "pkg-c")).
						data("data/c.json", "ROOT-2", []string{"ADV-2"}, []string{"CVE-2"}, detection("eco:1", "pkg-b")),
				}}
			},
		},
		{
			name: "microsoft kb, attack, capec and cwe",
			sources: func(t *testing.T) []source {
				return []source{
					{
						old: newRepo(t, "source-a", "c1").
							kb("5000001", "Windows 10").kb("5000002", "Windows 11").kb("5000003", "Windows 11").
							attack(kindTypes.Technique, "T1001", "old").attack(kindTypes.Mitigation, "T1001", "mitigation").attack(kindTypes.Group, "G0001", "group").
							capec("CAPEC-1", "old").capec("CAPEC-2", "gone").
							cwe("CWE-1", "old").cwe("CWE-2", "gone"),
						new: newRepo(t, "source-a", "c2").
							kb("5000001", "Windows 10", "Windows Server 2022").kb("5000004", "Windows 11").
							attack(kindTypes.Technique, "T1001", "new").attack(kindTypes.Group, "G0001", "group").
							capec("CAPEC-1", "new").capec("CAPEC-3", "added").
							cwe("CWE-1", "new").cwe("CWE-3", "added"),
					},
					{
						old: newRepo(t, "source-b", "c1").
							kb("5000002", "Windows 11").
							attack(kindTypes.Technique, "T1001", "b").
							capec("CAPEC-2", "b").
							cwe("CWE-2", "b"),
					},
				}
			},
			absent: []string{"microsoft -> kb -> 5000003", "attack -> mitigation"},
		},
		{
			name: "remove every kb",
			sources: func(t *testing.T) []source {
				return []source{{
					old: newRepo(t, "source-a", "c1").kb("5000001", "Windows 10"),
					new: newRepo(t, "source-a", "c2"),
				}}
			},
			absent: []string{"microsoft"},
		},
		{
			name: "only datasource.json changes",
			sources: func(t *testing.T) []source {
				return []source{{
					old: newRepo(t, "source-a", "c1").data("data/ROOT-1.json", "ROOT-1", []string{"ADV-1"}, nil, detection("eco:1", "pkg-a")),
					new: newRepo(t, "source-a", "c2").data("data/ROOT-1.json", "ROOT-1", []string{"ADV-1"}, nil, detection("eco:1", "pkg-a")),
				}}
			},
		},
	}

	for _, tt := range tests {
		for _, batchSize := range []int{0, 1} {
			for _, walk := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/batch=%d/walk=%t", tt.name, batchSize, walk), func(t *testing.T) {
					sources := tt.sources(t)

					var olds, news []*repo
					for _, s := range sources {
						olds = append(olds, s.old)
						if s.new != nil {
							news = append(news, s.new)
						} else {
							news = append(news, s.old)
						}
					}

					got := buildDB(t, batchSize, olds...)
					for _, s := range sources {
						if s.new == nil {
							continue
						}
						u := dbTypes.SourceUpdate{Old: s.old.files, New: s.new.files, Order: order(olds...)}
						if !walk {
							// As git diff --name-only lists them: every file
							// that differs, datasource.json included.
							for p := range s.old.files {
								if f, ok := s.new.files[p]; !ok || !bytes.Equal(f.Data, s.old.files[p].Data) {
									u.Paths = append(u.Paths, p)
								}
							}
							for p := range s.new.files {
								if _, ok := s.old.files[p]; !ok {
									u.Paths = append(u.Paths, p)
								}
							}
							if u.Paths == nil {
								u.Paths = []string{}
							}
						}
						if err := got.Update(u); err != nil {
							t.Fatalf("Connection.Update() error = %v", err)
						}
						// Applying the same change again changes nothing.
						if err := got.Update(u); err != nil {
							t.Fatalf("Connection.Update() again error = %v", err)
						}
					}

					want := buildDB(t, batchSize, news...)
					if diffs := diffDB(t, want, got); len(diffs) > 0 {
						t.Errorf("Connection.Update() differs from a database built from the new trees:\n%s", strings.Join(diffs, "\n"))
					}

					g, err := walkDB(got.Conn())
					if err != nil {
						t.Fatalf("walk db. error = %v", err)
					}
					for _, k := range tt.absent {
						if _, ok := g[k]; ok {
							t.Errorf("Connection.Update() left %q", k)
						}
					}
				})
			}
		}
	}
}

// randomSources returns the trees of a few data sources that share roots,
// advisories, vulnerabilities, ecosystems and index keys, before and after a
// change. A data source that does not change has the same tree in both.
func randomSources(t *testing.T, r *rand.Rand) (olds, news []*repo) {
	t.Helper()

	pick := func(r *rand.Rand, prefix string, n, max int) []string {
		var ss []string
		for range r.IntN(max + 1) {
			s := fmt.Sprintf("%s-%d", prefix, r.IntN(n))
			// Now and then, a second content of an ID the file already has.
			if slices.ContainsFunc(ss, func(e string) bool { return strings.HasPrefix(e, fmt.Sprintf("%s|", s)) || e == s }) {
				s = fmt.Sprintf("%s|%d", s, r.IntN(1000))
			}
			ss = append(ss, s)
		}
		return ss
	}
	file := func(r *rand.Rand, rp *repo, path, id string) {
		var ds []detectionTypes.Detection
		for _, i := range r.Perm(3)[:r.IntN(4)] {
			var pkgs []string
			for range r.IntN(4) {
				pkgs = append(pkgs, fmt.Sprintf("pkg-%d", r.IntN(5)))
			}
			ds = append(ds, detection(fmt.Sprintf("eco:%d", i), pkgs...))
		}
		rp.data(path, id, pick(r, "ADV", 5, 3), pick(r, "CVE", 5, 3), ds...)
	}
	path := func(r *rand.Rand, id string) string {
		return fmt.Sprintf("data/%d/%s.json", r.IntN(2), id)
	}

	for i := range 2 + r.IntN(3) {
		source := fmt.Sprintf("source-%d", i)
		o, n := newRepo(t, source, "c1"), newRepo(t, source, "c2")
		for j := range 6 {
			id := fmt.Sprintf("ROOT-%d", j)
			if r.IntN(2) == 0 {
				continue
			}
			op := path(r, id)
			file(r, o, op, id)
			switch r.IntN(5) {
			case 0: // removed
			case 1: // unchanged
				n.files[op] = o.files[op]
			case 2: // unchanged, at another path
				n.files[path(r, id)] = o.files[op]
			default: // changed
				file(r, n, path(r, id), id)
			}
		}
		for j := range 6 {
			id := fmt.Sprintf("ROOT-%d", j)
			if slices.ContainsFunc(slices.Collect(maps.Keys(o.files)), func(p string) bool { return strings.HasSuffix(p, fmt.Sprintf("/%s.json", id)) }) {
				continue
			}
			if r.IntN(3) == 0 { // added
				file(r, n, path(r, id), id)
			}
		}
		for j := range 3 {
			if r.IntN(2) == 0 {
				o.kb(fmt.Sprintf("500000%d", j), fmt.Sprintf("product-%d", r.IntN(3)))
			}
			if r.IntN(2) == 0 {
				n.kb(fmt.Sprintf("500000%d", j), fmt.Sprintf("product-%d", r.IntN(3)))
			}
		}
		for _, kind := range []kindTypes.Kind{kindTypes.Technique, kindTypes.Mitigation} {
			if r.IntN(2) == 0 {
				o.attack(kind, "T1001", fmt.Sprintf("name-%d", r.IntN(3)))
			}
			if r.IntN(2) == 0 {
				n.attack(kind, "T1001", fmt.Sprintf("name-%d", r.IntN(3)))
			}
		}
		if r.IntN(2) == 0 {
			o.capec("CAPEC-1", fmt.Sprintf("name-%d", r.IntN(3))).cwe("CWE-1", fmt.Sprintf("name-%d", r.IntN(3)))
		}
		if r.IntN(2) == 0 {
			n.capec("CAPEC-1", fmt.Sprintf("name-%d", r.IntN(3))).cwe("CWE-1", fmt.Sprintf("name-%d", r.IntN(3)))
		}

		olds = append(olds, o)
		if r.IntN(3) == 0 { // a data source that does not change
			news = append(news, o)
		} else {
			news = append(news, n)
		}
	}
	return olds, news
}

// TestConnection_Update_random does the same check as TestConnection_Update
// over random trees: a few data sources that share roots, advisories,
// vulnerabilities, ecosystems and index keys, some of them updated.
func TestConnection_Update_random(t *testing.T) {
	for seed := range uint64(300) {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 0))

			olds, news := randomSources(t, r)

			batchSize := r.IntN(3)
			got := buildDB(t, batchSize, olds...)
			for _, i := range r.Perm(len(olds)) {
				if news[i] == olds[i] {
					continue
				}
				if err := got.Update(dbTypes.SourceUpdate{Old: olds[i].files, New: news[i].files, Order: order(olds...)}); err != nil {
					t.Fatalf("Connection.Update() %s error = %v", olds[i].source, err)
				}
			}

			want := buildDB(t, batchSize, news...)
			if diffs := diffDB(t, want, got); len(diffs) > 0 {
				t.Errorf("Connection.Update() differs from a database built from the new trees:\n%s", strings.Join(diffs, "\n"))
			}
		})
	}
}

func TestConnection_Update_order(t *testing.T) {
	a := newRepo(t, "source-a", "c1").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"})
	bOld := newRepo(t, "source-b", "c1")
	bNew := newRepo(t, "source-b", "c2").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"})
	c := newRepo(t, "source-c", "c1").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"})

	tests := []struct {
		name  string
		order []sourceTypes.SourceID
		want  string
	}{
		{
			name:  "placed by the order the data sources were added in",
			order: order(a, bOld, c),
			want:  `{"id":"CVE-1","vulnerabilities":["CVE-1"],"data_sources":["source-c","source-b","source-a"]}`,
		},
		{
			name: "first without an order, as a data source added last",
			want: `{"id":"CVE-1","vulnerabilities":["CVE-1"],"data_sources":["source-b","source-c","source-a"]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := buildDB(t, 0, a, bOld, c)
			if err := db.Update(dbTypes.SourceUpdate{Old: bOld.files, New: bNew.files, Order: tt.order}); err != nil {
				t.Fatalf("Connection.Update() error = %v", err)
			}
			got, err := walkDB(db.Conn())
			if err != nil {
				t.Fatalf("walk db. error = %v", err)
			}
			if g := string(got["vulnerability -> root -> CVE-1"]); g != tt.want {
				t.Errorf("Connection.Update() root = %s, want %s", g, tt.want)
			}
			if g, w := string(got["datasource -> source-b"]), `{"id":"source-b","name":"source-b","extracted":{"url":"example.com/source-b","commit":"c2"}}`; g != w {
				t.Errorf("Connection.Update() datasource = %s, want %s", g, w)
			}
		})
	}
}

func TestConnection_Update_errors(t *testing.T) {
	a := newRepo(t, "source-a", "c1").data("data/ROOT-1.json", "ROOT-1", []string{"ADV-1"}, nil, detection("eco:1", "pkg-a"))
	a2 := newRepo(t, "source-a", "c2").data("data/ROOT-1.json", "ROOT-1", []string{"ADV-2"}, nil, detection("eco:1", "pkg-b"))
	// The tree of another commit than the one the database was built from.
	a0 := newRepo(t, "source-a", "c0").data("data/ROOT-0.json", "ROOT-0", []string{"ADV-0"}, nil, detection("eco:1", "pkg-a"))
	b := newRepo(t, "source-b", "c1")

	tests := []struct {
		name string
		u    dbTypes.SourceUpdate
	}{
		{name: "no trees", u: dbTypes.SourceUpdate{}},
		{name: "data source not in the database", u: dbTypes.SourceUpdate{Old: b.files, New: b.files}},
		{name: "trees of two data sources", u: dbTypes.SourceUpdate{Old: a.files, New: b.files}},
		{name: "new tree without datasource.json", u: dbTypes.SourceUpdate{Old: a.files, New: fstest.MapFS{}}},
		{name: "path out of the tree", u: dbTypes.SourceUpdate{Old: a.files, New: a2.files, Paths: []string{"../data/ROOT-1.json"}}},
		{name: "listed path in neither tree", u: dbTypes.SourceUpdate{Old: a.files, New: a2.files, Paths: []string{"data/ROOT-1.json", "data/ROOT-2.json"}}},
		{name: "old tree the database does not hold", u: dbTypes.SourceUpdate{Old: a0.files, New: a2.files}},
		{name: "order without a data source of the database", u: dbTypes.SourceUpdate{Old: a.files, New: a2.files, Order: []sourceTypes.SourceID{"source-b", "sourcea"}}},
		{name: "order with a data source twice", u: dbTypes.SourceUpdate{Old: a.files, New: a2.files, Order: []sourceTypes.SourceID{"source-a", "source-a"}}},
		{name: "new file is not json", u: dbTypes.SourceUpdate{Old: a.files, New: fstest.MapFS{
			"datasource.json":  a2.files["datasource.json"],
			"data/ROOT-1.json": &fstest.MapFile{Data: []byte("{")},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := buildDB(t, 0, a)
			if err := db.Update(tt.u); err == nil {
				t.Fatal("Connection.Update() error = nil, want an error")
			}
			// Nothing was written: the database is still the one built from a.
			if diffs := diffDB(t, buildDB(t, 0, a), db); len(diffs) > 0 {
				t.Errorf("Connection.Update() changed the database:\n%s", strings.Join(diffs, "\n"))
			}
		})
	}
}

// An Update that was given a list without some of the files that differ
// finishes, and leaves what they held: running it again with the trees
// compared applies them.
func TestConnection_Update_resume(t *testing.T) {
	old := newRepo(t, "source-a", "c1")
	new := newRepo(t, "source-a", "c2")
	for i := range 6 {
		id := fmt.Sprintf("ROOT-%d", i)
		old.data(fmt.Sprintf("data/%s.json", id), id, []string{fmt.Sprintf("ADV-%d", i)}, []string{"CVE-1"}, detection("eco:1", "pkg-shared", fmt.Sprintf("pkg-%d", i)))
		if i%3 != 0 {
			new.data(fmt.Sprintf("data/%s.json", id), id, []string{fmt.Sprintf("ADV-%d", i+1)}, []string{"CVE-2"}, detection("eco:2", "pkg-shared"))
		}
	}
	new.data("data/ROOT-9.json", "ROOT-9", nil, []string{"CVE-9"}, detection("eco:1", "pkg-9"))

	db := buildDB(t, 1, old)
	if err := db.Update(dbTypes.SourceUpdate{Old: old.files, New: new.files, Paths: []string{"data/ROOT-0.json", "data/ROOT-1.json", "data/ROOT-9.json"}}); err != nil {
		t.Fatalf("Connection.Update() error = %v", err)
	}
	if err := db.Update(dbTypes.SourceUpdate{Old: old.files, New: new.files}); err != nil {
		t.Fatalf("Connection.Update() again error = %v", err)
	}

	if diffs := diffDB(t, buildDB(t, 1, new), db); len(diffs) > 0 {
		t.Errorf("Connection.Update() differs from a database built from the new tree:\n%s", strings.Join(diffs, "\n"))
	}
}

// A database that holds a data source without a commit of its extracted
// repository is told from another by the whole datasource.json.
func TestConnection_Update_loaded(t *testing.T) {
	tree := func(raw string, vulnerabilities ...string) *repo {
		r := newRepo(t, "source-a", "").data("data/ROOT-1.json", "ROOT-1", nil, vulnerabilities)
		r.files["datasource.json"] = &fstest.MapFile{Data: marshalFile(t, &datasourceTypes.DataSource{
			ID:  r.source,
			Raw: []repositoryTypes.Repository{{URL: "example.com/raw", Commit: raw}},
		})}
		return r
	}
	a1, a2, a3 := tree("r1", "CVE-1"), tree("r2", "CVE-2"), tree("r3", "CVE-3")

	db := buildDB(t, 0, a1)
	if err := db.Update(dbTypes.SourceUpdate{Old: a2.files, New: a3.files}); err == nil {
		t.Fatal("Connection.Update() from a tree the database does not hold error = nil, want an error")
	}
	if err := db.Update(dbTypes.SourceUpdate{Old: a1.files, New: a2.files}); err != nil {
		t.Fatalf("Connection.Update() error = %v", err)
	}
	// Run again once it finished: nothing to apply.
	if err := db.Update(dbTypes.SourceUpdate{Old: a1.files, New: a2.files}); err != nil {
		t.Fatalf("Connection.Update() again error = %v", err)
	}
	if err := db.Update(dbTypes.SourceUpdate{Old: a1.files, New: a3.files}); err == nil {
		t.Fatal("Connection.Update() from the tree before the one the database holds error = nil, want an error")
	}
	if diffs := diffDB(t, buildDB(t, 0, a2), db); len(diffs) > 0 {
		t.Errorf("Connection.Update() differs from a database built from the new tree:\n%s", strings.Join(diffs, "\n"))
	}
}

// A root that moves from one file to another leaves its data source and
// joins it again: the order places it, as it does in a root it is new to.
func TestConnection_Update_moved(t *testing.T) {
	a := newRepo(t, "source-a", "c1").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"})
	bOld := newRepo(t, "source-b", "c1").data("data/2024/CVE-1.json", "CVE-1", nil, []string{"CVE-1"})
	bNew := newRepo(t, "source-b", "c2").data("data/2025/CVE-1.json", "CVE-1", nil, []string{"CVE-1"})
	c := newRepo(t, "source-c", "c1").data("data/CVE-1.json", "CVE-1", nil, []string{"CVE-1"})

	db := buildDB(t, 0, a, bOld, c)
	if err := db.Update(dbTypes.SourceUpdate{Old: bOld.files, New: bNew.files, Order: order(a, bOld, c)}); err != nil {
		t.Fatalf("Connection.Update() error = %v", err)
	}
	if diffs := diffDB(t, buildDB(t, 0, a, bNew, c), db); len(diffs) > 0 {
		t.Errorf("Connection.Update() differs from a database built from the new trees:\n%s", strings.Join(diffs, "\n"))
	}
}

// TestConnection_Update_interrupted fails each write of an Update in turn,
// as a commit of the database that fails or a process that is killed does.
// The Update is finished by running it again, and no other is run before.
func TestConnection_Update_interrupted(t *testing.T) {
	injected := errors.New("injected")

	for seed := range uint64(12) {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 2))

			olds, news := randomSources(t, r)
			i := slices.IndexFunc(olds, func(o *repo) bool { return !slices.Contains(news, o) })
			if i < 0 {
				t.Skip("no data source to update")
			}

			u := dbTypes.SourceUpdate{Old: olds[i].files, New: news[i].files, Order: order(olds...)}
			// Another update of the data source: to a tree without a file.
			other := dbTypes.SourceUpdate{Old: olds[i].files, New: newRepo(t, string(olds[i].source), "c9").files, Order: order(olds...)}

			wants := slices.Clone(olds)
			wants[i] = news[i]
			want := buildDB(t, 1, wants...)

			for k := 0; ; k++ {
				db := buildDB(t, 1, olds...)

				n := 0
				db.SetAfterWrite(func() error {
					n++
					if n == k+1 {
						return injected
					}
					return nil
				})
				err := db.Update(u)
				db.SetAfterWrite(nil)
				if err == nil {
					if k == 0 {
						t.Fatal("Connection.Update() error = nil, want the write that fails")
					}
					break
				}
				if !errors.Is(err, injected) {
					t.Fatalf("Connection.Update() write %d error = %v", k, err)
				}

				// The first write fails with nothing written.
				if k > 0 {
					if err := db.Update(other); err == nil || !strings.Contains(err.Error(), "did not finish") {
						t.Fatalf("Connection.Update() write %d, another update error = %v, want it refused as one did not finish", k, err)
					}
				}

				if err := db.Update(u); err != nil {
					t.Fatalf("Connection.Update() write %d, again error = %v", k, err)
				}
				if diffs := diffDB(t, want, db); len(diffs) > 0 {
					t.Fatalf("write %d: Connection.Update() run again differs from a database built from the new trees:\n%s", k, strings.Join(diffs, "\n"))
				}
			}
		})
	}
}
