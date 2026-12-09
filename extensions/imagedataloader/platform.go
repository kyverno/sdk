package imagedataloader

import (
	"strings"

	"github.com/google/go-containerregistry/pkg/logs"
	gcrv1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const unknownPlatform = "unknown"

// imageForDescriptor resolves a descriptor to an image when a child can be selected
// unambiguously. It preserves indexes when no child matches the requested platform.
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

	images, err := partial.FindManifests(index, describesImage)
	if err != nil {
		return nil, false, err
	}

	// A single image can be resolved directly. For multiple images, honor the descriptor's
	// configured platform via desc.Image() and preserve the index if no child matches it.
	switch len(images) {
	case 0:
		image, err := desc.Image()
		return image, err == nil, err

	case 1:
		image, err := index.Image(images[0].Digest)
		return image, err == nil, err

	default:
		image, err := desc.Image()
		if err != nil && strings.HasPrefix(err.Error(), "no child with platform ") {
			return nil, false, nil
		}
		return image, err == nil, err
	}
}

// referrers carry a non-image artifact type, buildkit attestations an unknown platform;
// OCI 1.1 registries may populate ArtifactType on image descriptors with the config media type.
func describesImage(desc gcrv1.Descriptor) bool {
	if !desc.MediaType.IsImage() || !isImageArtifactType(desc.ArtifactType) {
		return false
	}
	if desc.Platform == nil {
		return true
	}
	return desc.Platform.OS != unknownPlatform && desc.Platform.Architecture != unknownPlatform
}

func isImageArtifactType(artifactType string) bool {
	switch artifactType {
	case "", string(types.DockerConfigJSON), string(types.OCIConfigJSON):
		return true
	default:
		return false
	}
}
