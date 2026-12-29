package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	repoURI    = "https://github.com/Vasant18/Muster"
	docURI     = repoURI + "/blob/main/docs/release.md"
	builderID  = docURI + "#builder"
	buildType  = docURI + "#build-type"
	predicate1 = "https://slsa.dev/provenance/v1"
	statement1 = "https://in-toto.io/Statement/v1"
)

type statement struct {
	Type          string    `json:"_type"`
	Subject       []subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     predicate `json:"predicate"`
}

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type predicate struct {
	BuildDefinition buildDefinition `json:"buildDefinition"`
	RunDetails      runDetails      `json:"runDetails"`
}

type buildDefinition struct {
	BuildType            string             `json:"buildType"`
	ExternalParameters   externalParameters `json:"externalParameters"`
	InternalParameters   internalParameters `json:"internalParameters"`
	ResolvedDependencies []resource         `json:"resolvedDependencies"`
}

type externalParameters struct {
	Repository      string `json:"repository"`
	Ref             string `json:"ref,omitempty"`
	Version         string `json:"version"`
	SourceDateEpoch string `json:"sourceDateEpoch"`
}

type internalParameters struct {
	Command   string            `json:"command"`
	GoVersion string            `json:"goVersion"`
	Build     map[string]string `json:"build"`
	Platforms []string          `json:"platforms"`
}

type resource struct {
	Name   string            `json:"name,omitempty"`
	URI    string            `json:"uri,omitempty"`
	Digest map[string]string `json:"digest,omitempty"`
}

type runDetails struct {
	Builder struct {
		ID string `json:"id"`
	} `json:"builder"`
}

type provenanceInput struct {
	p                  params
	goSumSHA, goModSHA string
	goVersion          string
	build              map[string]string
	platforms          []string
	subjects           map[string]string
}

func buildProvenance(in provenanceInput) ([]byte, error) {
	if err := in.p.check(); err != nil {
		return nil, err
	}
	src := "git+" + repoURI
	ext := externalParameters{Repository: repoURI, Version: in.p.version, SourceDateEpoch: strconv.FormatInt(in.p.epoch, 10)}
	if in.p.tag != "" {
		ext.Ref = "refs/tags/" + in.p.tag
		src += "@" + ext.Ref
	}
	for _, s := range []struct{ what, v string }{{"go.sum", in.goSumSHA}, {"go.mod", in.goModSHA}} {
		if !sha256RE.MatchString(s.v) {
			return nil, fmt.Errorf("the digest of %s is not SHA-256", s.what)
		}
	}
	gov := goVersionRE.FindStringSubmatch(in.goVersion)
	if gov == nil {
		return nil, fmt.Errorf("Go version %s is not a release", show(in.goVersion))
	}
	st := statement{Type: statement1, PredicateType: predicate1}
	names := make([]string, 0, len(in.subjects))
	for n := range in.subjects {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !sha256RE.MatchString(in.subjects[n]) {
			return nil, fmt.Errorf("the digest of %s is not SHA-256", show(n))
		}
		st.Subject = append(st.Subject, subject{n, map[string]string{"sha256": in.subjects[n]}})
	}
	plat := append([]string(nil), in.platforms...)
	sort.Strings(plat)
	st.Predicate.BuildDefinition = buildDefinition{
		BuildType:          buildType,
		ExternalParameters: ext,
		InternalParameters: internalParameters{Command: "make dist", GoVersion: in.goVersion, Build: in.build, Platforms: plat},
		ResolvedDependencies: []resource{
			{URI: src, Digest: map[string]string{"gitCommit": in.p.commit}},
			{Name: "go.mod", Digest: map[string]string{"sha256": in.goModSHA}},
			{Name: "go.sum", Digest: map[string]string{"sha256": in.goSumSHA}},
			{Name: "go toolchain", URI: "pkg:golang/stdlib@" + gov[1]},
		},
	}
	st.Predicate.RunDetails.Builder.ID = builderID
	out, err := marshal(st)
	if err != nil {
		return nil, err
	}
	if err := scan("provenance", out); err != nil {
		return nil, err
	}
	return out, nil
}

// parseStatement reads a provenance file strictly: an unknown field is an error.
func parseStatement(data []byte) (statement, error) {
	var st statement
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&st); err != nil {
		return st, fmt.Errorf("provenance: %v", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return st, fmt.Errorf("provenance: text after the statement")
	}
	return st, nil
}

// statementOf reads the provenance file of a release.
func statementOf(dir string) (statement, string, error) {
	m, err := filepath.Glob(filepath.Join(escapeGlob(dir), "muster-*.intoto.json"))
	if err != nil {
		return statement{}, "", err
	}
	if len(m) != 1 {
		return statement{}, "", fmt.Errorf("want one provenance file in %s, found %d", show(dir), len(m))
	}
	data, err := readLimited(m[0], maxMetadata)
	if err != nil {
		return statement{}, "", err
	}
	st, err := parseStatement(data)
	return st, filepath.Base(m[0]), err
}

// paramsOf reads what the release says it was built from.
func paramsOf(dir string) (params, error) {
	st, file, err := statementOf(dir)
	if err != nil {
		return params{}, err
	}
	bd := st.Predicate.BuildDefinition
	p := params{version: bd.ExternalParameters.Version}
	if ref := bd.ExternalParameters.Ref; ref != "" {
		var ok bool
		if p.tag, ok = strings.CutPrefix(ref, "refs/tags/"); !ok {
			return p, fmt.Errorf("provenance: ref %s is not a tag", show(ref))
		}
	}
	if len(bd.ResolvedDependencies) == 0 {
		return p, fmt.Errorf("provenance: no source")
	}
	p.commit = bd.ResolvedDependencies[0].Digest["gitCommit"]
	if p.epoch, err = strconv.ParseInt(bd.ExternalParameters.SourceDateEpoch, 10, 64); err != nil {
		return p, fmt.Errorf("provenance: source date epoch: %v", err)
	}
	if want := "muster-" + p.version + ".intoto.json"; file != want {
		return p, fmt.Errorf("provenance file %s is not called %s", show(file), want)
	}
	return p, p.check()
}
