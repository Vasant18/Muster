package bundle

import (
	"regexp"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

// SchemaMajor and SchemaMinor are the manifest version this build writes.
const (
	SchemaMajor = 1
	SchemaMinor = 1 // 1.1 added the names of the files in a skill folder
)

// Schema is the schema string this build writes.
var Schema = model.Schema{Kind: "bundle", Major: SchemaMajor, Minor: SchemaMinor}.String()

// Manifest is bundle.json. Text fields hold what the host reported and are
// hostile.
type Manifest struct {
	Schema          string           `json:"schema"`
	Tenant          string           `json:"tenant"`
	BundleKind      string           `json:"bundle_kind,omitempty"`
	Collector       Collector        `json:"collector"`
	CollectionKeyID string           `json:"collection_key_id,omitempty"`
	CollectedAt     string           `json:"collected_at"`
	Host            Host             `json:"host"`
	Repo            *Repo            `json:"repo,omitempty"`
	Limits          ManifestLimits   `json:"limits"`
	Files           []File           `json:"files"`
	Links           []Link           `json:"links,omitempty"`
	Skipped         []Skipped        `json:"skipped"`
	CredentialFiles []CredentialFile `json:"credential_files,omitempty"`
	Processes       []model.Text     `json:"processes,omitempty"`
}

type Collector struct {
	Kind      string     `json:"kind"`
	Version   model.Text `json:"version"`
	Catalog   model.Text `json:"catalog"`
	Redaction model.Text `json:"redaction"`
}

type Host struct {
	Hostname         model.Text   `json:"hostname"`
	MachineID        model.Text   `json:"machine_id,omitzero"`
	MachineIDPresent bool         `json:"machine_id_present"`
	OS               string       `json:"os"`
	Arch             model.Text   `json:"arch,omitzero"`
	Users            []model.Text `json:"users,omitempty"`
	RanAs            model.Text   `json:"ran_as,omitzero"`
}

type Repo struct {
	Name    model.Text `json:"name,omitzero"`
	Remote  model.Text `json:"remote,omitzero"`
	Commit  model.Text `json:"commit,omitzero"`
	Authors []Author   `json:"authors,omitempty"`
}

type Author struct {
	Path   model.Text   `json:"path,omitzero"`
	Emails []model.Text `json:"emails,omitempty"`
	// Commits counts each e-mail's commits to the file, in the order of Emails.
	Commits []int `json:"commits,omitempty"`
}

type ManifestLimits struct {
	MaxFile  int64 `json:"max_file"`
	MaxFiles int   `json:"max_files"`
	MaxDepth int   `json:"max_depth"`
}

// File describes files/<n>. SHA256 and Size are of the redacted content in
// the bundle; Write fills them in.
type File struct {
	N          int         `json:"n"`
	Path       model.Text  `json:"path"`
	Kind       string      `json:"kind"`
	Scope      string      `json:"scope,omitempty"`
	User       model.Text  `json:"user,omitzero"`
	Project    model.Text  `json:"project,omitzero"`
	SHA256     string      `json:"sha256"`
	Size       int64       `json:"size"`
	OrigSize   *int64      `json:"orig_size,omitempty"`
	Mode       string      `json:"mode"`
	UID        *int        `json:"uid,omitempty"`
	MTime      string      `json:"mtime,omitempty"`
	Redactions *Redactions `json:"redactions,omitempty"`
	Truncated  bool        `json:"truncated,omitzero"`
	// Siblings are the names of the files in the folder of a SKILL.md, by
	// relative path; a name ending in "/" was not looked into. SiblingsCut
	// says that names are missing.
	Siblings    []model.Text `json:"siblings,omitempty"`
	SiblingsCut bool         `json:"siblings_cut,omitzero"`
}

// Bounds of the names listed for one skill folder.
const (
	MaxSiblings     = 100
	MaxSiblingName  = 255
	MaxSiblingDepth = 3
	// MaxSiblingBytes is what all the names of one run may take in the
	// manifest, each as its JSON string and a comma.
	MaxSiblingBytes = 4 << 20
)

type Redactions struct {
	Textual    int `json:"textual"`
	Structural int `json:"structural"`
}

type Link struct {
	Path   model.Text `json:"path"`
	Target model.Text `json:"target"`
}

type Skipped struct {
	Path   model.Text `json:"path"`
	Reason model.Text `json:"reason"`
}

type CredentialFile struct {
	Path         model.Text   `json:"path"`
	Mode         string       `json:"mode"`
	UID          *int         `json:"uid,omitempty"`
	Size         *int64       `json:"size,omitempty"`
	MTime        string       `json:"mtime,omitempty"`
	JSONKeys     []model.Text `json:"json_keys,omitempty"`
	SharedFolder bool         `json:"shared_folder,omitzero"`
}

var (
	keyIDPattern  = regexp.MustCompile(`^([0-9a-f]{16}|none)$`)
	kindPattern   = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9.-]+$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	modePattern   = regexp.MustCompile(`^0[0-7]{3,4}$`)
)

func oneOf(s string, allowed ...string) bool {
	for _, a := range allowed {
		if s == a {
			return true
		}
	}
	return false
}

func dateTime(s string) bool {
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

// check enforces what the schema says, plus that files are numbered 1..n in
// order. It is used on both write and read.
func (m *Manifest) check(lim Limits) bool {
	if _, err := model.CheckSchema(m.Schema, "bundle", SchemaMajor); err != nil {
		return false
	}
	ok := model.ValidSlug(m.Tenant) &&
		(m.BundleKind == "" || oneOf(m.BundleKind, "host", "repo")) &&
		oneOf(m.Collector.Kind, "binary", "script-sh", "script-ps1") &&
		(m.CollectionKeyID == "" || keyIDPattern.MatchString(m.CollectionKeyID)) &&
		dateTime(m.CollectedAt) &&
		m.Host.Hostname.Len() <= 255 && m.Host.MachineID.Len() <= 128 &&
		oneOf(m.Host.OS, "darwin", "linux", "windows", "other") &&
		len(m.Files) <= maxFilesSchema && len(m.Files) <= lim.MaxMembers
	if !ok {
		return false
	}
	for i, f := range m.Files {
		if f.N != i+1 || f.Path.IsZero() || f.Path.Len() > 4096 ||
			!kindPattern.MatchString(f.Kind) || !sha256Pattern.MatchString(f.SHA256) ||
			f.Size < 0 || f.Size > maxFileSchema || f.Size > lim.MaxMember ||
			!modePattern.MatchString(f.Mode) ||
			(f.Scope != "" && !oneOf(f.Scope, "managed", "user", "project", "local", "system", "repo")) ||
			(f.OrigSize != nil && *f.OrigSize < 0) ||
			(f.MTime != "" && !dateTime(f.MTime)) || !siblingsOK(f.Siblings) {
			return false
		}
	}
	for _, c := range m.CredentialFiles {
		if !modePattern.MatchString(c.Mode) || len(c.JSONKeys) > 128 || (c.MTime != "" && !dateTime(c.MTime)) {
			return false
		}
	}
	return true
}

func siblingsOK(names []model.Text) bool {
	return len(names) <= MaxSiblings && !slices.ContainsFunc(names, func(n model.Text) bool {
		return n.IsZero() || len(n.Raw()) > MaxSiblingName
	})
}
