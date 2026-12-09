package imagedataloader

import (
	"context"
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
		name      string
		children  []mutate.IndexAddendum
		wantArch  string
		wantIndex bool
		wantErr   string
	}{{
		name:     "single arm64 image is selected",
		children: []mutate.IndexAddendum{platformChild(t, "linux", "arm64")},
		wantArch: "arm64",
	}, {
		name: "buildkit attestation does not make the index ambiguous",
		children: []mutate.IndexAddendum{
			platformChild(t, "linux", "arm64"),
			platformChild(t, "unknown", "unknown"),
		},
		wantArch: "arm64",
	}, {
		name:     "single amd64 image is unchanged",
		children: []mutate.IndexAddendum{platformChild(t, "linux", "amd64")},
		wantArch: "amd64",
	}, {
		name: "multi platform index still resolves linux/amd64",
		children: []mutate.IndexAddendum{
			platformChild(t, "linux", "amd64"),
			platformChild(t, "linux", "arm64"),
		},
		wantArch: "amd64",
	}, {
		name: "windows-only multi platform index is kept as index",
		children: []mutate.IndexAddendum{
			platformChildWithVersion(t, "windows", "amd64", "10.0.14393.9512"),
			platformChildWithVersion(t, "windows", "amd64", "10.0.17763.9245"),
		},
		wantIndex: true,
	}, {
		name: "windows index with empty OS version",
		children: []mutate.IndexAddendum{
			platformChildWithVersion(t, "windows", "amd64", ""),
			platformChildWithVersion(t, "windows", "amd64", "10.0.17763.9245"),
		},
		wantIndex: true,
	}, {
		name: "windows index with empty OS version in the second child",
		children: []mutate.IndexAddendum{
			platformChildWithVersion(t, "windows", "amd64", "10.0.17763.9245"),
			platformChildWithVersion(t, "windows", "amd64", ""),
		},
		wantIndex: true,
	}, {
		name: "multi platform index without default platform is preserved",
		children: []mutate.IndexAddendum{
			platformChild(t, "linux", "arm64"),
			platformChild(t, "linux", "s390x"),
		},
		wantIndex: true,
	}, {
		name: "windows index with multiple architectures is preserved",
		children: []mutate.IndexAddendum{
			platformChild(t, "windows", "amd64"),
			platformChild(t, "windows", "arm64"),
		},
		wantIndex: true,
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
			if tt.wantIndex {
				assert.Nil(t, data.ConfigData)
				assert.Nil(t, data.Manifest)
				assert.NotNil(t, data.ImageIndex)
			} else {
				assert.Equal(t, tt.wantArch, data.ConfigData.Architecture)
				assert.NotNil(t, data.ImageIndex)
			}

			indexDigest, err := mutate.AppendManifests(empty.Index, tt.children...).Digest()
			require.NoError(t, err)
			assert.Equal(t, indexDigest.String(), data.Digest)
		})
	}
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
}

func TestDescribesImage(t *testing.T) {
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
		name: "docker config artifactType",
		desc: gcrv1.Descriptor{MediaType: types.DockerManifestSchema2, ArtifactType: string(types.DockerConfigJSON), Platform: &gcrv1.Platform{OS: "windows", Architecture: "amd64"}},
		want: true,
	}, {
		name: "oci config artifactType",
		desc: gcrv1.Descriptor{MediaType: types.OCIManifestSchema1, ArtifactType: string(types.OCIConfigJSON), Platform: &gcrv1.Platform{OS: "windows", Architecture: "amd64"}},
		want: true,
	}, {
		name: "referrer",
		desc: gcrv1.Descriptor{MediaType: types.OCIManifestSchema1, ArtifactType: "application/vnd.cncf.notary.signature"},
		want: false,
	}, {
		name: "nested index",
		desc: gcrv1.Descriptor{MediaType: types.OCIImageIndex},
		want: false,
	}, {
		name: "no media type",
		desc: gcrv1.Descriptor{},
		want: false,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, describesImage(tt.desc))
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
}

func TestFetchImageData_ExplicitPlatformSelection(t *testing.T) {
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
	require.NotNil(t, data.Manifest)
	require.NotNil(t, data.ConfigData)
	assert.Equal(t, "arm64", data.ConfigData.Architecture)
	assert.NotNil(t, data.ImageIndex)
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

func TestFetchImageData_PropagatesRegistryErrorWithPlatformPhrase(t *testing.T) {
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
		case "/v2/test/regerr/manifests/v1":
			w.Header().Set("Content-Type", string(types.DockerManifestList))
			_, _ = w.Write(idxBytes)
		case fmt.Sprintf("/v2/test/regerr/manifests/%s", amd64Digest):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"code":"MANIFEST_UNKNOWN","message":"no child with platform linux/amd64"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	parsed, err := url.Parse(server.URL)
	require.NoError(t, err)

	fetcher, err := New(nil, nil, nil)
	require.NoError(t, err)
	_, err = fetcher.FetchImageData(context.TODO(), fmt.Sprintf("%s/test/regerr:v1", parsed.Host), nil, nil)
	require.Error(t, err)
}
