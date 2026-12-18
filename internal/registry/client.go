// Package registry talks to the backing docker registry using tokens regauth
// mints for itself.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/store"
)

const internalSubject = "regauth"

var ErrNotFound = errors.New("not found in registry")

// ErrBadReference is returned for a repository name, tag or digest that the
// registry couldn't accept, before it's put in a request path.
var ErrBadReference = errors.New("invalid repository, tag or digest")

// refRE matches a tag or a digest, per the distribution reference grammar.
var refRE = regexp.MustCompile(`^(?:\w[\w.-]{0,127}|[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,})$`)

// refPath returns /v2/<repo>/<kind>/<ref>, refusing anything that could
// change the path's shape.
func refPath(repo, kind, ref string) (string, error) {
	if !store.ValidRepoName(repo) || !refRE.MatchString(ref) {
		return "", ErrBadReference
	}
	return "/v2/" + repo + "/" + kind + "/" + ref, nil
}

var acceptManifests = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

type Client struct {
	BaseURL string
	Issuer  *auth.Issuer
	HTTP    *http.Client
}

func New(baseURL string, issuer *auth.Issuer) *Client {
	return &Client{BaseURL: baseURL, Issuer: issuer, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

func (c *Client) do(ctx context.Context, method, path string, access []auth.ResourceActions, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	tok, _, err := c.Issuer.Issue(internalSubject, access)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, ErrNotFound
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("registry %s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func repoAccess(repo string, actions ...string) []auth.ResourceActions {
	return []auth.ResourceActions{{Type: "repository", Name: repo, Actions: actions}}
}

// paginate follows Link: <...>; rel="next" headers.
func (c *Client) paginate(ctx context.Context, path string, access []auth.ResourceActions, each func(io.Reader) error) error {
	for path != "" {
		resp, err := c.do(ctx, http.MethodGet, path, access, "")
		if err != nil {
			return err
		}
		err = each(resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		path = nextLink(resp.Header.Get("Link"))
	}
	return nil
}

func nextLink(h string) string {
	if h == "" || !strings.Contains(h, `rel="next"`) {
		return ""
	}
	start, end := strings.IndexByte(h, '<'), strings.IndexByte(h, '>')
	if start < 0 || end <= start {
		return ""
	}
	u, err := url.Parse(h[start+1 : end])
	if err != nil {
		return ""
	}
	return u.RequestURI()
}

func (c *Client) Catalog(ctx context.Context) ([]string, error) {
	var out []string
	err := c.paginate(ctx, "/v2/_catalog?n=1000", []auth.ResourceActions{{Type: "registry", Name: "catalog", Actions: []string{"*"}}}, func(r io.Reader) error {
		var body struct {
			Repositories []string `json:"repositories"`
		}
		if err := json.NewDecoder(r).Decode(&body); err != nil {
			return err
		}
		out = append(out, body.Repositories...)
		return nil
	})
	return out, err
}

func (c *Client) Tags(ctx context.Context, repo string) ([]string, error) {
	var out []string
	err := c.paginate(ctx, "/v2/"+repo+"/tags/list?n=1000", repoAccess(repo, "pull"), func(r io.Reader) error {
		var body struct {
			Tags []string `json:"tags"`
		}
		if err := json.NewDecoder(r).Decode(&body); err != nil {
			return err
		}
		out = append(out, body.Tags...)
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return out, err
}

type ManifestHead struct {
	Digest    string
	MediaType string
	Size      int64
}

func (c *Client) HeadManifest(ctx context.Context, repo, ref string) (*ManifestHead, error) {
	path, err := refPath(repo, "manifests", ref)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, http.MethodHead, path, repoAccess(repo, "pull"), acceptManifests)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	size, _ := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
	return &ManifestHead{
		Digest:    resp.Header.Get("Docker-Content-Digest"),
		MediaType: resp.Header.Get("Content-Type"),
		Size:      size,
	}, nil
}

// DeleteManifest deletes a manifest by digest (which untags every tag that
// points at it).
func (c *Client) DeleteManifest(ctx context.Context, repo, digest string) error {
	path, err := refPath(repo, "manifests", digest)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodDelete, path, repoAccess(repo, "pull", "delete"), "")
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Image describes a manifest for display.
type Image struct {
	Digest    string
	MediaType string
	// For single-platform manifests.
	Platform  string
	Size      int64 // config + layers, compressed
	Created   time.Time
	Layers    int
	Labels    map[string]string
	Config    *ImageConfig
	Platforms []Image // for indexes / manifest lists
}

type ImageConfig struct {
	Entrypoint   []string
	Cmd          []string
	WorkingDir   string
	User         string
	ExposedPorts []string
	Env          []string
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
		Variant      string `json:"variant"`
	} `json:"platform"`
	Annotations map[string]string `json:"annotations"`
}

type manifest struct {
	MediaType string       `json:"mediaType"`
	Config    descriptor   `json:"config"`
	Layers    []descriptor `json:"layers"`
	Manifests []descriptor `json:"manifests"`
}

// Inspect fetches a manifest (and its config, or child manifests for an index).
func (c *Client) Inspect(ctx context.Context, repo, ref string) (*Image, error) {
	return c.inspect(ctx, repo, ref, true)
}

func (c *Client) inspect(ctx context.Context, repo, ref string, recurse bool) (*Image, error) {
	path, err := refPath(repo, "manifests", ref)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, http.MethodGet, path, repoAccess(repo, "pull"), acceptManifests)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var m manifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&m); err != nil {
		return nil, err
	}
	img := &Image{Digest: resp.Header.Get("Docker-Content-Digest"), MediaType: resp.Header.Get("Content-Type")}
	if len(m.Manifests) > 0 {
		for _, d := range m.Manifests {
			// Skip buildkit attestation manifests.
			if d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
				continue
			}
			child := Image{Digest: d.Digest, MediaType: d.MediaType, Size: d.Size}
			if d.Platform != nil {
				child.Platform = platformString(d.Platform.OS, d.Platform.Architecture, d.Platform.Variant)
			}
			if recurse {
				if ci, err := c.inspect(ctx, repo, d.Digest, false); err == nil {
					ci.Platform = child.Platform
					child = *ci
				}
			}
			img.Platforms = append(img.Platforms, child)
		}
		return img, nil
	}
	img.Size = m.Config.Size
	for _, l := range m.Layers {
		img.Size += l.Size
	}
	img.Layers = len(m.Layers)
	if m.Config.Digest != "" {
		if cfg, err := c.config(ctx, repo, m.Config.Digest); err == nil {
			img.Created = cfg.Created
			img.Labels = cfg.Config.Labels
			if img.Platform == "" {
				img.Platform = platformString(cfg.OS, cfg.Architecture, cfg.Variant)
			}
			ic := &ImageConfig{Entrypoint: cfg.Config.Entrypoint, Cmd: cfg.Config.Cmd, WorkingDir: cfg.Config.WorkingDir, User: cfg.Config.User, Env: cfg.Config.Env}
			for p := range cfg.Config.ExposedPorts {
				ic.ExposedPorts = append(ic.ExposedPorts, p)
			}
			img.Config = ic
		}
	}
	return img, nil
}

type imageConfig struct {
	Created      time.Time `json:"created"`
	Architecture string    `json:"architecture"`
	OS           string    `json:"os"`
	Variant      string    `json:"variant"`
	Config       struct {
		Labels       map[string]string   `json:"Labels"`
		Entrypoint   []string            `json:"Entrypoint"`
		Cmd          []string            `json:"Cmd"`
		WorkingDir   string              `json:"WorkingDir"`
		User         string              `json:"User"`
		Env          []string            `json:"Env"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
	} `json:"config"`
}

func (c *Client) config(ctx context.Context, repo, digest string) (*imageConfig, error) {
	path, err := refPath(repo, "blobs", digest)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, http.MethodGet, path, repoAccess(repo, "pull"), "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var cfg imageConfig
	return &cfg, json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&cfg)
}

func platformString(os, arch, variant string) string {
	if os == "" && arch == "" {
		return ""
	}
	s := os + "/" + arch
	if variant != "" {
		s += "/" + variant
	}
	return s
}
