package imagedataloader

import (
	"fmt"

	"github.com/google/go-containerregistry/pkg/logs"
	"github.com/google/go-containerregistry/pkg/name"
	gcrv1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	unknownPlatform = "unknown"

	// maxIndexEntries bounds the entries of an image index before they are filtered,
	// maxPlatformEntries the platform entries kept on the result. Both are well above
	// what multi-platform builds produce, including their attestation manifests.
	maxIndexEntries    = 128
	maxPlatformEntries = 32
)

// PlatformDescriptor describes one entry of an image index that a runtime may pull.
type PlatformDescriptor struct {
	// Reference is the repository of the index joined with the entry digest ("repo@sha256:..."),
	// ready to be loaded as its own image.
	Reference string          `json:"reference"`
	Digest    string          `json:"digest"`
	MediaType string          `json:"mediaType"`
	Size      int64           `json:"size"`
	Platform  *gcrv1.Platform `json:"platform,omitempty"`
}

// platformDescriptors lists the entries of an index that a runtime may pull, in index
// order, built from the index manifest alone so that no child is fetched. Nested indexes
// are listed as entries and not expanded.
func platformDescriptors(ref name.Reference, index gcrv1.ImageIndex) ([]PlatformDescriptor, error) {
	manifest, err := index.IndexManifest()
	if err != nil {
		return nil, err
	}
	if n := len(manifest.Manifests); n > maxIndexEntries {
		return nil, fmt.Errorf("image index has %d entries, more than the %d supported", n, maxIndexEntries)
	}

	var platforms []PlatformDescriptor
	for _, d := range manifest.Manifests {
		if !describesPlatformEntry(d) {
			continue
		}
		platforms = append(platforms, PlatformDescriptor{
			Reference: ref.Context().Digest(d.Digest.String()).String(),
			Digest:    d.Digest.String(),
			MediaType: string(d.MediaType),
			Size:      d.Size,
			Platform:  d.Platform.DeepCopy(),
		})
	}
	if n := len(platforms); n > maxPlatformEntries {
		return nil, fmt.Errorf("image index has %d platform entries, more than the %d supported", n, maxPlatformEntries)
	}
	return platforms, nil
}

// imageForDescriptor resolves a descriptor to an image when it is a manifest, or an index
// holding a single image. An index holding several images is preserved as an index: its
// entries are exposed through PlatformDescriptor rather than narrowed to one of them.
func imageForDescriptor(desc *remote.Descriptor) (gcrv1.Image, bool, error) {
	index, err := desc.ImageIndex()
	if err != nil {
		// ImageIndex rejects a descriptor only on its media type, so this is the ordinary
		// single manifest case rather than a fault, and there is no index to pick a child
		// from. Image resolves such a descriptor directly, and returns the same error for
		// the media types neither call supports, so continuing here hides nothing.
		logs.Debug.Printf("%s is not an image index, resolving the descriptor directly: %v", desc.Digest, err)
		image, err := desc.Image()
		return image, err == nil, err
	}

	// decide on the same entry set that PlatformDescriptor exposes, so that an index
	// advertising several entries never reports the metadata of one of them
	entries, err := partial.FindManifests(index, describesPlatformEntry)
	if err != nil {
		return nil, false, err
	}

	// A single image can be resolved directly. For multiple entries no child is picked, as
	// each platform entry is loadable on its own through its PlatformDescriptor. A single
	// nested index is kept as well: its own entries are reached through that descriptor.
	switch {
	case len(entries) == 0:
		image, err := desc.Image()
		return image, err == nil, err

	case len(entries) == 1 && entries[0].MediaType.IsImage():
		image, err := index.Image(entries[0].Digest)
		return image, err == nil, err

	default:
		return nil, false, nil
	}
}

// referrers carry a non-image artifact type, buildkit attestations an unknown platform;
// OCI 1.1 registries may populate ArtifactType on image descriptors with the config media type.
func describesImage(desc gcrv1.Descriptor) bool {
	if !desc.MediaType.IsImage() || !isImageArtifactType(desc.ArtifactType) {
		return false
	}
	return hasKnownPlatform(desc.Platform)
}

// describesPlatformEntry extends describesImage with nested indexes, since a runtime may
// pull a platform image from one of them. The same artifact type filter applies, so a
// referrer index is not mistaken for one.
func describesPlatformEntry(desc gcrv1.Descriptor) bool {
	if desc.MediaType.IsIndex() {
		return isImageArtifactType(desc.ArtifactType) && hasKnownPlatform(desc.Platform)
	}
	return describesImage(desc)
}

// hasKnownPlatform accepts a missing platform and rejects the unknown marker that
// attestation manifests carry in place of an OS or architecture.
func hasKnownPlatform(platform *gcrv1.Platform) bool {
	if platform == nil {
		return true
	}
	return platform.OS != unknownPlatform && platform.Architecture != unknownPlatform
}

func isImageArtifactType(artifactType string) bool {
	switch artifactType {
	case "", string(types.DockerConfigJSON), string(types.OCIConfigJSON):
		return true
	default:
		return false
	}
}
