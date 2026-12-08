package types

import (
	"io/fs"
	"slices"
	"time"

	"github.com/pkg/errors"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
)

var (
	ErrNotFoundMetadata      = errors.New("metadata not found")
	ErrNotFoundRoot          = errors.New("root not found")
	ErrNotFoundAdvisory      = errors.New("advisory not found")
	ErrNotFoundVulnerability = errors.New("vulnerability not found")
	ErrNotFoundEcosystem     = errors.New("ecosystem not found")
	ErrNotFoundIndex         = errors.New("index not found")
	ErrNotFoundDetection     = errors.New("detection not found")
	ErrNotFoundMicrosoftKB   = errors.New("microsoft kb not found")
	ErrNotFoundDataSource    = errors.New("datasource not found")
	ErrNotFoundAttack        = errors.New("attack not found")
	ErrNotFoundCAPEC         = errors.New("capec not found")
	ErrNotFoundCWE           = errors.New("cwe not found")
)

type Metadata struct {
	SchemaVersion uint       `json:"schema_version"`
	CreatedBy     string     `json:"created_by,omitempty"`
	LastModified  time.Time  `json:"last_modified,omitzero"`
	Digest        *string    `json:"digest,omitempty"`
	Downloaded    *time.Time `json:"downloaded,omitempty"`
}

// SourceUpdate is the change of one data source between two trees of its
// extracted repository, for Storage.Update to apply to a database that holds
// the data source as of Old.
type SourceUpdate struct {
	// Old is the tree the database holds the data source from, and New the
	// tree to move it to: each the root of an extracted repository, with
	// datasource.json in it.
	Old fs.FS
	New fs.FS
	// Paths lists the files that differ between Old and New, as
	// slash-separated paths from the root (what git diff --no-renames
	// --name-only prints: a renamed file is listed under both names). Only
	// these files and datasource.json are then read from Old and New, and
	// each of them must be in one of the two at least.
	// A nil Paths has the two trees walked and compared instead.
	Paths []string
	// Order lists the IDs of the data sources of the database in the order
	// they were added, which is the order of the lock it was built from: all
	// of them, or none. It places the data source in the vulnerability roots
	// it joins; without it, the data source is listed first in them, as one
	// added after the others would be.
	Order []sourceTypes.SourceID
}

type VulnerabilityData struct {
	ID              string                           `json:"id,omitempty"`
	Advisories      []VulnerabilityDataAdvisory      `json:"advisories,omitempty"`
	Vulnerabilities []VulnerabilityDataVulnerability `json:"vulnerabilities,omitempty"`
	Detections      []VulnerabilityDataDetection     `json:"detections,omitempty"`
	DataSources     []datasourceTypes.DataSource     `json:"datasources,omitempty"`
}

type VulnerabilityDataAdvisory struct {
	ID       advisoryContentTypes.AdvisoryID                                        `json:"id,omitempty"`
	Contents map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory `json:"contents,omitempty"`
}

type VulnerabilityDataVulnerability struct {
	ID       vulnerabilityContentTypes.VulnerabilityID                                        `json:"id,omitempty"`
	Contents map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability `json:"contents,omitempty"`
}

type VulnerabilityDataDetection struct {
	Ecosystem ecosystemTypes.Ecosystem                                                 `json:"ecosystem,omitempty"`
	Contents  map[dataTypes.RootID]map[sourceTypes.SourceID][]conditionTypes.Condition `json:"contents,omitempty"`
}

type Filter struct {
	Contents    []FilterContentType
	DataSources []sourceTypes.SourceID
	Ecosystems  []ecosystemTypes.Ecosystem
	RootIDs     []dataTypes.RootID
}

type FilterContentType int

const (
	FilterContentTypeAdvisories FilterContentType = iota + 1
	FilterContentTypeVulnerabilities
	FilterContentTypeDetections
	FilterContentTypeDataSources
)

func NewFilterContentType(s string) (FilterContentType, error) {
	switch s {
	case "advisories":
		return FilterContentTypeAdvisories, nil
	case "vulnerabilities":
		return FilterContentTypeVulnerabilities, nil
	case "detections":
		return FilterContentTypeDetections, nil
	case "datasources":
		return FilterContentTypeDataSources, nil
	default:
		return 0, errors.Errorf("unexpected content type. expected: %q, actual: %q", []string{"advisories", "vulnerabilities", "detections", "datasources"}, s)
	}
}

func AllFilterContentTypes() []FilterContentType {
	return []FilterContentType{
		FilterContentTypeAdvisories,
		FilterContentTypeVulnerabilities,
		FilterContentTypeDetections,
		FilterContentTypeDataSources,
	}
}

func (f FilterContentType) String() string {
	switch f {
	case FilterContentTypeAdvisories:
		return "advisories"
	case FilterContentTypeVulnerabilities:
		return "vulnerabilities"
	case FilterContentTypeDetections:
		return "detections"
	case FilterContentTypeDataSources:
		return "datasources"
	default:
		return "unknown"
	}
}

func (f Filter) ApplyShallowly(v VulnerabilityData) VulnerabilityData {
	if !slices.Contains(f.Contents, FilterContentTypeAdvisories) {
		v.Advisories = nil
	}
	if !slices.Contains(f.Contents, FilterContentTypeVulnerabilities) {
		v.Vulnerabilities = nil
	}
	if !slices.Contains(f.Contents, FilterContentTypeDetections) {
		v.Detections = nil
	}
	if !slices.Contains(f.Contents, FilterContentTypeDataSources) {
		v.DataSources = nil
	}

	return v
}

func (f Filter) ApplyToAdvisories(asmm map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory) map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory {
	if len(f.DataSources) == 0 && len(f.Ecosystems) == 0 && len(f.RootIDs) == 0 {
		return asmm
	}

	filtered := make(map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory)
	for sid, asm := range asmm {
		if f.ExcludesDataSource(sid) {
			continue
		}

		for rid, as := range asm {
			if f.ExcludesRootID(rid) {
				continue
			}

			for _, a := range as {
				a.Segments = f.applyToSegments(a.Segments)
				if len(f.Ecosystems) > 0 && len(a.Segments) == 0 {
					continue
				}

				if _, found := filtered[sid]; !found {
					filtered[sid] = make(map[dataTypes.RootID][]advisoryTypes.Advisory)
				}
				filtered[sid][rid] = append(filtered[sid][rid], a)
			}
		}
	}

	return filtered
}

func (f Filter) ApplyToVulnerabilities(vsmm map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability) map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability {
	if len(f.DataSources) == 0 && len(f.Ecosystems) == 0 && len(f.RootIDs) == 0 {
		return vsmm
	}

	filtered := make(map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability)
	for sid, vsm := range vsmm {
		if f.ExcludesDataSource(sid) {
			continue
		}

		for rid, vs := range vsm {
			if f.ExcludesRootID(rid) {
				continue
			}

			for _, v := range vs {
				v.Segments = f.applyToSegments(v.Segments)
				if len(f.Ecosystems) > 0 && len(v.Segments) == 0 {
					continue
				}

				if _, found := filtered[sid]; !found {
					filtered[sid] = make(map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability)
				}
				filtered[sid][rid] = append(filtered[sid][rid], v)
			}
		}
	}

	return filtered
}

func (f Filter) applyToSegments(ss []segmentTypes.Segment) []segmentTypes.Segment {
	if len(f.Ecosystems) == 0 {
		return ss
	}

	filtered := make([]segmentTypes.Segment, 0, len(ss))
	for _, s := range ss {
		if !f.ExcludesEcosystem(s.Ecosystem) {
			filtered = append(filtered, s)
		}
	}

	return filtered
}

func (f Filter) ApplyToDetections(dsm map[sourceTypes.SourceID][]conditionTypes.Condition) map[sourceTypes.SourceID][]conditionTypes.Condition {
	if len(f.DataSources) == 0 {
		return dsm
	}

	filtered := make(map[sourceTypes.SourceID][]conditionTypes.Condition)
	for sid, ds := range dsm {
		if f.ExcludesDataSource(sid) {
			continue
		}

		filtered[sid] = ds
	}

	return filtered
}

func (f Filter) ExcludesDataSource(sid sourceTypes.SourceID) bool {
	if len(f.DataSources) == 0 {
		return false
	}
	return !slices.Contains(f.DataSources, sid)
}

func (f Filter) ExcludesEcosystem(e ecosystemTypes.Ecosystem) bool {
	if len(f.Ecosystems) == 0 {
		return false
	}
	return !slices.Contains(f.Ecosystems, e)
}

func (f Filter) ExcludesRootID(rid dataTypes.RootID) bool {
	if len(f.RootIDs) == 0 {
		return false
	}
	return !slices.Contains(f.RootIDs, rid)
}
