package imagedataloader

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	gcrv1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func platformImage(t *testing.T, os, arch string) gcrv1.Image {
	t.Helper()

	img, err := random.Image(256, 1)
	require.NoError(t, err)

	cfg, err := img.ConfigFile()
	require.NoError(t, err)

	cfg = cfg.DeepCopy()
	cfg.OS = os
	cfg.Architecture = arch

	img, err = mutate.ConfigFile(img, cfg)
	require.NoError(t, err)

	return img
}

func platformChild(t *testing.T, os, arch string) mutate.IndexAddendum {
	t.Helper()

	return mutate.IndexAddendum{
		Add: platformImage(t, os, arch),
		Descriptor: gcrv1.Descriptor{
			Platform: &gcrv1.Platform{OS: os, Architecture: arch},
		},
	}
}

func platformChildWithVersion(t *testing.T, os, arch, version string) mutate.IndexAddendum {
	t.Helper()

	return mutate.IndexAddendum{
		Add: platformImage(t, os, arch),
		Descriptor: gcrv1.Descriptor{
			Platform: &gcrv1.Platform{OS: os, Architecture: arch, OSVersion: version},
		},
	}
}

func startRegistry(t *testing.T) string {
	t.Helper()

	server := httptest.NewServer(registry.New())
	t.Cleanup(server.Close)

	parsed, err := url.Parse(server.URL)
	require.NoError(t, err)

	return parsed.Host
}

func TestFetchImageData_IndexPlatformSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		children      []mutate.IndexAddendum
		wantArch      string
		wantIndex     bool
		wantPlatforms []string
		wantErr       string
	}{{
		name:          "single arm64 image is selected",
		children:      []mutate.IndexAddendum{platformChild(t, "linux", "arm64")},
		wantArch:      "arm64",
		wantPlatforms: []string{"linux/arm64"},
	}, {
		name: "buildkit attestation does not make the index ambiguous",
		children: []mutate.IndexAddendum{
			platformChild(t, "linux", "arm64"),
			platformChild(t, "unknown", "unknown"),
		},
		wantArch:      "arm64",
		wantPlatforms: []string{"linux/arm64"},
	}, {
		name:          "single amd64 image is unchanged",
		children:      []mutate.IndexAddendum{platformChild(t, "linux", "amd64")},
		wantArch:      "amd64",
		wantPlatforms: []string{"linux/amd64"},
	}, {
		name: "multi platform index is kept as index",
		children: []mutate.IndexAddendum{
			platformChild(t, "linux", "amd64"),
			platformChild(t, "linux", "arm64"),
		},
		wantIndex:     true,
		wantPlatforms: []string{"linux/amd64", "linux/arm64"},
	}, {
		name: "windows-only multi platform index is kept as index",
		children: []mutate.IndexAddendum{
			platformChildWithVersion(t, "windows", "amd64", "10.0.14393.9512"),
			platformChildWithVersion(t, "windows", "amd64", "10.0.17763.9245"),
		},
		wantIndex:     true,
		wantPlatforms: []string{"windows/amd64:10.0.14393.9512", "windows/amd64:10.0.17763.9245"},
	}, {
		name: "windows index with empty OS version",
		children: []mutate.IndexAddendum{
			platformChildWithVersion(t, "windows", "amd64", ""),
			platformChildWithVersion(t, "windows", "amd64", "10.0.17763.9245"),
		},
		wantIndex:     true,
		wantPlatforms: []string{"windows/amd64", "windows/amd64:10.0.17763.9245"},
	}, {
		name: "windows index with empty OS version in the second child",
		children: []mutate.IndexAddendum{
			platformChildWithVersion(t, "windows", "amd64", "10.0.17763.9245"),
			platformChildWithVersion(t, "windows", "amd64", ""),
		},
		wantIndex:     true,
		wantPlatforms: []string{"windows/amd64:10.0.17763.9245", "windows/amd64"},
	}, {
		name: "multi platform index without default platform is preserved",
		children: []mutate.IndexAddendum{
			platformChild(t, "linux", "arm64"),
			platformChild(t, "linux", "s390x"),
		},
		wantIndex:     true,
		wantPlatforms: []string{"linux/arm64", "linux/s390x"},
	}, {
		name: "windows index with multiple architectures is preserved",
		children: []mutate.IndexAddendum{
			platformChild(t, "windows", "amd64"),
			platformChild(t, "windows", "arm64"),
		},
		wantIndex:     true,
		wantPlatforms: []string{"windows/amd64", "windows/arm64"},
	}, {
		name:    "index holding no images is left to platform selection",
		wantErr: "no child with platform linux/amd64",
	}}

	host := startRegistry(t)

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			image := fmt.Sprintf("%s/test/index-%d:v1", host, i)
			ref, err := name.ParseReference(image)
			require.NoError(t, err)
			require.NoError(t, remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, tt.children...)))

			fetcher, err := New(nil, nil, nil)
			require.NoError(t, err)

			data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Empty(t, data.PlatformsOmitted)
			if tt.wantIndex {
				assert.Nil(t, data.ConfigData)
				assert.Nil(t, data.Manifest)
				assert.NotNil(t, data.ImageIndex)
			} else {
				assert.Equal(t, tt.wantArch, data.ConfigData.Architecture)
				assert.NotNil(t, data.ImageIndex)
			}
			assert.Equal(t, tt.wantPlatforms, platformStrings(data.Platforms))

			indexDigest, err := mutate.AppendManifests(empty.Index, tt.children...).Digest()
			require.NoError(t, err)
			assert.Equal(t, indexDigest.String(), data.Digest)
		})
	}
}

func platformStrings(platforms []PlatformDescriptor) []string {
	out := make([]string, 0, len(platforms))
	for _, p := range platforms {
		out = append(out, p.Platform.String())
	}
	return out
}

func TestFetchImageData_PlainManifest(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	image := fmt.Sprintf("%s/test/plain:v1", host)

	ref, err := name.ParseReference(image)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, platformImage(t, "linux", "arm64")))

	fetcher, err := New(nil, nil, nil)
	require.NoError(t, err)

	data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "arm64", data.ConfigData.Architecture)
	assert.Nil(t, data.ImageIndex)
	assert.Nil(t, data.Platforms)
}

func TestFetchImageData_PlatformsLoadAsOwnImages(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	image := fmt.Sprintf("%s/test/platforms:v1", host)
	ref, err := name.ParseReference(image)
	require.NoError(t, err)

	users := map[string]string{"amd64": "10001", "arm64": "10002"}
	children := make([]mutate.IndexAddendum, 0, len(users))
	for _, arch := range []string{"amd64", "arm64"} {
		child := platformChild(t, "linux", arch)
		cfg, err := child.Add.(gcrv1.Image).ConfigFile()
		require.NoError(t, err)
		cfg = cfg.DeepCopy()
		cfg.Config.User = users[arch]
		child.Add, err = mutate.ConfigFile(child.Add.(gcrv1.Image), cfg)
		require.NoError(t, err)
		children = append(children, child)
	}
	idx := mutate.AppendManifests(empty.Index, children...)
	require.NoError(t, remote.WriteIndex(ref, idx))

	fetcher, err := New(nil, nil, nil)
	require.NoError(t, err)

	data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
	require.NoError(t, err)
	assert.Nil(t, data.ConfigData)
	assert.Nil(t, data.Manifest)
	assert.NotNil(t, data.ImageIndex)
	require.Len(t, data.Platforms, 2)
	assert.Equal(t, data.Platforms, data.Data().Platforms)

	indexManifest, err := idx.IndexManifest()
	require.NoError(t, err)
	for i, p := range data.Platforms {
		entry := indexManifest.Manifests[i]
		assert.Equal(t, entry.Digest.String(), p.Digest)
		assert.Equal(t, string(entry.MediaType), p.MediaType)
		assert.Equal(t, entry.Size, p.Size)
		assert.Equal(t, entry.Platform.String(), p.Platform.String())
		assert.Equal(t, fmt.Sprintf("%s/test/platforms@%s", host, p.Digest), p.Reference)

		_, err := name.ParseReference(p.Reference)
		require.NoError(t, err)

		child, err := fetcher.FetchImageData(context.TODO(), p.Reference, nil, nil)
		require.NoError(t, err)
		require.NotNil(t, child.ConfigData)
		require.NotNil(t, child.Manifest)
		assert.Equal(t, p.Platform.Architecture, child.ConfigData.Architecture)
		assert.Equal(t, users[p.Platform.Architecture], child.ConfigData.Config.User)
		assert.Equal(t, p.Digest, child.Digest)
		assert.Nil(t, child.ImageIndex)
		assert.Nil(t, child.Platforms)
	}
}

func TestFetchImageData_NestedIndexIsListedNotExpanded(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	image := fmt.Sprintf("%s/test/nested:v1", host)
	ref, err := name.ParseReference(image)
	require.NoError(t, err)

	nestedChild := platformChild(t, "linux", "s390x")
	nestedChildDigest, err := nestedChild.Add.Digest()
	require.NoError(t, err)
	nested := mutate.AppendManifests(empty.Index, nestedChild)
	nestedDigest, err := nested.Digest()
	require.NoError(t, err)

	idx := mutate.AppendManifests(
		empty.Index,
		platformChild(t, "linux", "amd64"),
		platformChild(t, "linux", "arm64"),
		mutate.IndexAddendum{
			Add:        nested,
			Descriptor: gcrv1.Descriptor{Platform: &gcrv1.Platform{OS: "linux", Architecture: "s390x"}},
		},
		mutate.IndexAddendum{
			Add:        mutate.AppendManifests(empty.Index, platformChild(t, "linux", "ppc64le")),
			Descriptor: gcrv1.Descriptor{Platform: &gcrv1.Platform{OS: "unknown", Architecture: "unknown"}},
		},
	)
	require.NoError(t, remote.WriteIndex(ref, idx))

	fetcher, err := New(nil, nil, nil)
	require.NoError(t, err)

	data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
	require.NoError(t, err)
	assert.Nil(t, data.ConfigData)
	assert.Nil(t, data.Manifest)
	assert.Equal(t, []string{"linux/amd64", "linux/arm64", "linux/s390x"}, platformStrings(data.Platforms))

	assert.Equal(t, string(types.OCIImageIndex), data.Platforms[2].MediaType)
	assert.Equal(t, nestedDigest.String(), data.Platforms[2].Digest)
	for _, p := range data.Platforms {
		assert.NotEqual(t, nestedChildDigest.String(), p.Digest)
	}
}

// an index whose entries are a single image next to a nested index, or a nested index
// alone, is kept as an index: no entry's metadata stands for the whole
// an index entry labelled with an artifact type is still an entry a runtime may pull, so
// it is listed like any other and loads as its own image
func TestFetchImageData_LabelledEntryIsListed(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	image := fmt.Sprintf("%s/test/labelled:v1", host)
	ref, err := name.ParseReference(image)
	require.NoError(t, err)

	labelled := platformChild(t, "linux", "arm64")
	labelled.ArtifactType = "application/vnd.example.label"
	require.NoError(t, remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, platformChild(t, "linux", "amd64"), labelled)))

	fetcher, err := New(nil, nil, nil)
	require.NoError(t, err)

	data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
	require.NoError(t, err)
	assert.Nil(t, data.ConfigData)
	assert.Equal(t, []string{"linux/amd64", "linux/arm64"}, platformStrings(data.Platforms))

	child, err := fetcher.FetchImageData(context.TODO(), data.Platforms[1].Reference, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, child.ConfigData)
	assert.Equal(t, "arm64", child.ConfigData.Architecture)
}

func TestFetchImageData_NestedIndexKeepsIndex(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	nested := func() mutate.IndexAddendum {
		return mutate.IndexAddendum{
			Add:        mutate.AppendManifests(empty.Index, platformChild(t, "linux", "s390x")),
			Descriptor: gcrv1.Descriptor{Platform: &gcrv1.Platform{OS: "linux", Architecture: "s390x"}},
		}
	}

	tests := []struct {
		name          string
		children      []mutate.IndexAddendum
		wantPlatforms []string
	}{{
		name:          "one image and one nested index",
		children:      []mutate.IndexAddendum{platformChild(t, "linux", "amd64"), nested()},
		wantPlatforms: []string{"linux/amd64", "linux/s390x"},
	}, {
		name:          "nested index alone",
		children:      []mutate.IndexAddendum{nested()},
		wantPlatforms: []string{"linux/s390x"},
	}}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			image := fmt.Sprintf("%s/test/nested-keep-%d:v1", host, i)
			ref, err := name.ParseReference(image)
			require.NoError(t, err)
			require.NoError(t, remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, tt.children...)))

			fetcher, err := New(nil, nil, nil)
			require.NoError(t, err)

			data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
			require.NoError(t, err)
			assert.Nil(t, data.ConfigData)
			assert.Nil(t, data.Manifest)
			assert.NotNil(t, data.ImageIndex)
			assert.Equal(t, tt.wantPlatforms, platformStrings(data.Platforms))
		})
	}
}

func TestFetchImageData_IndexBounds(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)

	imageChildren := func(n int) []mutate.IndexAddendum {
		children := make([]mutate.IndexAddendum, 0, n)
		for i := range n {
			children = append(children, platformChildWithVersion(t, "linux", "amd64", fmt.Sprintf("%d", i)))
		}
		return children
	}

	t.Run("platform entries at the limit are listed", func(t *testing.T) {
		image := fmt.Sprintf("%s/test/bounds-ok:v1", host)
		ref, err := name.ParseReference(image)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, imageChildren(maxPlatformEntries)...)))

		fetcher, err := New(nil, nil, nil)
		require.NoError(t, err)
		data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
		require.NoError(t, err)
		assert.Len(t, data.Platforms, maxPlatformEntries)
	})

	// the index itself still loads, so a caller that never reads the list, such as a
	// signature check on the index digest, is unaffected; the list is left out rather
	// than cut short, and the reason is recorded
	t.Run("platform entries above the limit leave the list out", func(t *testing.T) {
		image := fmt.Sprintf("%s/test/bounds-platforms:v1", host)
		ref, err := name.ParseReference(image)
		require.NoError(t, err)
		idx := mutate.AppendManifests(empty.Index, imageChildren(maxPlatformEntries+1)...)
		require.NoError(t, remote.WriteIndex(ref, idx))

		fetcher, err := New(nil, nil, nil)
		require.NoError(t, err)
		data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
		require.NoError(t, err)
		indexDigest, err := idx.Digest()
		require.NoError(t, err)
		assert.Equal(t, indexDigest.String(), data.Digest)
		assert.NotNil(t, data.ImageIndex)
		assert.Nil(t, data.ConfigData)
		assert.Nil(t, data.Manifest)
		assert.Nil(t, data.Platforms)
		assert.Equal(t, fmt.Sprintf("image index has %d platform entries, more than the %d listed", maxPlatformEntries+1, maxPlatformEntries), data.PlatformsOmitted)
	})

	t.Run("index entries above the limit leave the list out before filtering", func(t *testing.T) {
		manifest := gcrv1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex}
		for i := range maxIndexEntries + 1 {
			manifest.Manifests = append(manifest.Manifests, gcrv1.Descriptor{
				MediaType: types.OCIManifestSchema1,
				Digest:    gcrv1.Hash{Algorithm: "sha256", Hex: fmt.Sprintf("%064x", i)},
				Size:      1,
				Platform:  &gcrv1.Platform{OS: "linux", Architecture: "amd64", OSVersion: fmt.Sprintf("%d", i)},
			})
		}
		manifestBytes, err := json.Marshal(manifest)
		require.NoError(t, err)

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/bounds-index/manifests/v1":
				w.Header().Set("Content-Type", string(types.OCIImageIndex))
				_, _ = w.Write(manifestBytes)
			default:
				t.Errorf("unexpected request %s", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(server.Close)
		parsed, err := url.Parse(server.URL)
		require.NoError(t, err)

		fetcher, err := New(nil, nil, nil)
		require.NoError(t, err)
		data, err := fetcher.FetchImageData(context.TODO(), fmt.Sprintf("%s/test/bounds-index:v1", parsed.Host), nil, nil)
		require.NoError(t, err)
		assert.NotNil(t, data.ImageIndex)
		assert.Nil(t, data.Platforms)
		assert.Equal(t, fmt.Sprintf("image index has %d entries, more than the %d listed", maxIndexEntries+1, maxIndexEntries), data.PlatformsOmitted)
	})
}

func TestDescribesPlatformEntry(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		desc gcrv1.Descriptor
		want bool
	}{{
		name: "oci image manifest",
		desc: gcrv1.Descriptor{MediaType: types.OCIManifestSchema1, Platform: &gcrv1.Platform{OS: "linux", Architecture: "arm64"}},
		want: true,
	}, {
		name: "docker image manifest",
		desc: gcrv1.Descriptor{MediaType: types.DockerManifestSchema2, Platform: &gcrv1.Platform{OS: "linux", Architecture: "amd64"}},
		want: true,
	}, {
		name: "image without a platform",
		desc: gcrv1.Descriptor{MediaType: types.OCIManifestSchema1},
		want: true,
	}, {
		name: "buildkit attestation",
		desc: gcrv1.Descriptor{MediaType: types.OCIManifestSchema1, Platform: &gcrv1.Platform{OS: "unknown", Architecture: "unknown"}},
		want: false,
	}, {
		name: "oci config artifactType",
		desc: gcrv1.Descriptor{MediaType: types.OCIManifestSchema1, ArtifactType: string(types.OCIConfigJSON), Platform: &gcrv1.Platform{OS: "windows", Architecture: "amd64"}},
		want: true,
	}, {
		// a runtime selects by platform alone, so the artifact type does not hide an entry
		name: "image manifest labelled with another artifact type",
		desc: gcrv1.Descriptor{MediaType: types.OCIManifestSchema1, ArtifactType: "application/vnd.cncf.notary.signature", Platform: &gcrv1.Platform{OS: "linux", Architecture: "arm64"}},
		want: true,
	}, {
		name: "nested oci index with a platform",
		desc: gcrv1.Descriptor{MediaType: types.OCIImageIndex, Platform: &gcrv1.Platform{OS: "linux", Architecture: "arm64"}},
		want: true,
	}, {
		name: "nested docker manifest list without a platform",
		desc: gcrv1.Descriptor{MediaType: types.DockerManifestList},
		want: true,
	}, {
		name: "nested index with an unknown platform",
		desc: gcrv1.Descriptor{MediaType: types.OCIImageIndex, Platform: &gcrv1.Platform{OS: "unknown", Architecture: "unknown"}},
		want: false,
	}, {
		name: "nested index labelled with another artifact type",
		desc: gcrv1.Descriptor{MediaType: types.OCIImageIndex, ArtifactType: "application/vnd.cncf.notary.signature", Platform: &gcrv1.Platform{OS: "linux", Architecture: "amd64"}},
		want: true,
	}, {
		name: "no media type",
		desc: gcrv1.Descriptor{},
		want: false,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, describesPlatformEntry(tt.desc))
		})
	}
}

func TestFetchImageData_OCI11WindowsOnlyIndex(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(server.Close)
	parsed, err := url.Parse(server.URL)
	require.NoError(t, err)

	image := fmt.Sprintf("%s/test/win-oci11:v1", parsed.Host)
	ref, err := name.ParseReference(image)
	require.NoError(t, err)

	idx := mutate.AppendManifests(
		empty.Index,
		platformChildWithVersion(t, "windows", "amd64", "10.0.17763"),
		platformChildWithVersion(t, "windows", "amd64", "10.0.20348"),
	)
	require.NoError(t, remote.WriteIndex(ref, idx))

	fetcher, err := New(nil, nil, nil)
	require.NoError(t, err)

	data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
	require.NoError(t, err)
	assert.Nil(t, data.Manifest)
	assert.Nil(t, data.ConfigData)
	assert.NotNil(t, data.ImageIndex)
	assert.Equal(t, []string{"windows/amd64:10.0.17763", "windows/amd64:10.0.20348"}, platformStrings(data.Platforms))
}

// A platform option on the remote options does not narrow a multi-platform index either:
// every platform stays reachable through its own descriptor.
func TestFetchImageData_ExplicitPlatformKeepsIndex(t *testing.T) {
	t.Parallel()

	host := startRegistry(t)
	image := fmt.Sprintf("%s/test/explicit-platform:v1", host)
	ref, err := name.ParseReference(image)
	require.NoError(t, err)

	idx := mutate.AppendManifests(
		empty.Index,
		platformChild(t, "linux", "arm64"),
		platformChild(t, "linux", "s390x"),
	)
	require.NoError(t, remote.WriteIndex(ref, idx))

	fetcher, err := New(nil, []remote.Option{remote.WithPlatform(gcrv1.Platform{OS: "linux", Architecture: "arm64"})}, nil)
	require.NoError(t, err)

	data, err := fetcher.FetchImageData(context.TODO(), image, nil, nil)
	require.NoError(t, err)
	assert.Nil(t, data.Manifest)
	assert.Nil(t, data.ConfigData)
	assert.NotNil(t, data.ImageIndex)
	assert.Equal(t, []string{"linux/arm64", "linux/s390x"}, platformStrings(data.Platforms))
}

func TestFetchImageData_ErrorBranches(t *testing.T) {
	t.Parallel()

	t.Run("corrupt config blob fails ConfigFile", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/badcfg/manifests/v1":
				w.Header().Set("Content-Type", string(types.OCIManifestSchema1))
				_, _ = w.Write([]byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},"layers":[]}`))
			case "/v2/test/badcfg/blobs/sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a":
				w.WriteHeader(http.StatusNotFound)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(server.Close)
		parsed, err := url.Parse(server.URL)
		require.NoError(t, err)

		fetcher, err := New(nil, nil, nil)
		require.NoError(t, err)
		_, err = fetcher.FetchImageData(context.TODO(), fmt.Sprintf("%s/test/badcfg:v1", parsed.Host), nil, nil)
		require.Error(t, err)
	})

	t.Run("malformed index manifest fails FindManifests", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/test/badidx/manifests/v1":
				w.Header().Set("Content-Type", string(types.OCIImageIndex))
				_, _ = w.Write([]byte(`{not-json`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(server.Close)
		parsed, err := url.Parse(server.URL)
		require.NoError(t, err)

		fetcher, err := New(nil, nil, nil)
		require.NoError(t, err)
		_, err = fetcher.FetchImageData(context.TODO(), fmt.Sprintf("%s/test/badidx:v1", parsed.Host), nil, nil)
		require.Error(t, err)
	})
}

// A multi-platform index is described from its manifest alone: no child manifest is
// requested, so the registry serving the children is never consulted.
func TestFetchImageData_MultiPlatformIndexRequestsNoChild(t *testing.T) {
	t.Parallel()

	child := platformChild(t, "linux", "amd64")
	amd64Digest, err := child.Add.Digest()
	require.NoError(t, err)
	idx := mutate.AppendManifests(
		empty.Index,
		child,
		platformChild(t, "linux", "arm64"),
	)
	idxBytes, err := idx.RawManifest()
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/test/index-only/manifests/v1":
			w.Header().Set("Content-Type", string(types.DockerManifestList))
			_, _ = w.Write(idxBytes)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	parsed, err := url.Parse(server.URL)
	require.NoError(t, err)

	fetcher, err := New(nil, nil, nil)
	require.NoError(t, err)
	data, err := fetcher.FetchImageData(context.TODO(), fmt.Sprintf("%s/test/index-only:v1", parsed.Host), nil, nil)
	require.NoError(t, err)
	assert.Nil(t, data.Manifest)
	assert.Nil(t, data.ConfigData)
	require.Len(t, data.Platforms, 2)
	assert.Equal(t, amd64Digest.String(), data.Platforms[0].Digest)
	assert.Equal(t, fmt.Sprintf("%s/test/index-only@%s", parsed.Host, amd64Digest), data.Platforms[0].Reference)
}
