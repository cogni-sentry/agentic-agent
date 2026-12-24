package plugin

import (
	"context"

	"github.com/ai-asset-discovery/internal/platformfetch"
)

// PlatformAPIMaterialization is the bounded metadata returned after an
// authorized platform API has been normalized into the connector export layout.
// Root is temporary and owned by the caller; the credential value never leaves
// the fetch layer.
type PlatformAPIMaterialization struct {
	Root      string   `json:"root"`
	Surface   string   `json:"surface"`
	Files     []string `json:"files"`
	Pages     int      `json:"pages"`
	Bytes     int64    `json:"bytes"`
	Truncated bool     `json:"truncated,omitempty"`
	Issues    []string `json:"issues,omitempty"`
}

// MaterializePlatformAPI fetches an explicitly authorized inventory source
// into root. The source is a JSON file with an HTTPS origin allowlist, resource
// paths, pagination and credential-source settings. It is opt-in: no source
// means no network request.
func MaterializePlatformAPI(ctx context.Context, root, sourcePath string) (PlatformAPIMaterialization, error) {
	result, err := platformfetch.NewFetcher().MaterializeFromFile(ctx, root, sourcePath)
	if err != nil {
		return PlatformAPIMaterialization{}, err
	}
	return PlatformAPIMaterialization{
		Root: result.Root, Surface: result.Surface, Files: result.Files,
		Pages: result.Pages, Bytes: result.Bytes, Truncated: result.Truncated,
		Issues: append([]string(nil), result.Issues...),
	}, nil
}
