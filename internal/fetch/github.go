package fetch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrGitHubRateLimited indicates that the GitHub API returned HTTP 403 or 429.
var ErrGitHubRateLimited = errors.New("GitHub API rate limit reached")

// GitHubRelease models the subset of a GitHub Releases API entry used by
// runtime and application update checks.
type GitHubRelease struct {
	TagName     string        `json:"tag_name"`
	Name        string        `json:"name"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	PublishedAt string        `json:"published_at"`
	CreatedAt   string        `json:"created_at"`
	HTMLURL     string        `json:"html_url"`
	Assets      []GitHubAsset `json:"assets"`
}

// GitHubAsset models one downloadable asset attached to a GitHub release.
type GitHubAsset struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
}

// NextLink returns the rel="next" target of an RFC 8288 Link header.
func NextLink(h string) string {
	for _, part := range strings.Split(h, ",") {
		seg := strings.Split(part, ";")
		if len(seg) < 2 {
			continue
		}
		isNext := false
		for _, p := range seg[1:] {
			if strings.TrimSpace(p) == `rel="next"` {
				isNext = true
			}
		}
		if isNext {
			return strings.Trim(strings.TrimSpace(seg[0]), "<>")
		}
	}
	return ""
}

// FetchGitHubReleases retrieves up to maxPages pages of releases from
// "<apiBase>/repos/<repo>/releases?per_page=100", following only Link headers
// that remain under apiBase. When maxPages <= 0, it fetches 1 page.
func FetchGitHubReleases(ctx context.Context, client *http.Client, apiBase, repo string, maxPages int) ([]GitHubRelease, error) {
	if maxPages <= 0 {
		maxPages = 1
	}
	base := strings.TrimRight(apiBase, "/")
	url := fmt.Sprintf("%s/repos/%s/releases?per_page=100", base, repo)
	var all []GitHubRelease
	for page := 0; url != "" && page < maxPages; page++ {
		batch, next, err := fetchGitHubReleasesPage(ctx, client, url)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if !strings.HasPrefix(next, base+"/") {
			next = ""
		}
		url = next
	}
	return all, nil
}

func fetchGitHubReleasesPage(ctx context.Context, client *http.Client, url string) ([]GitHubRelease, string, error) {
	req, err := NewRequest(ctx, url)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := clientOr(client).Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return nil, "", fmt.Errorf("%w; try again later (HTTP %d)", ErrGitHubRateLimited, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var rels []GitHubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rels); err != nil {
		return nil, "", err
	}
	return rels, NextLink(resp.Header.Get("Link")), nil
}
