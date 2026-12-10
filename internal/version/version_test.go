package version

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.2.0", "v0.2.1", -1},
		{"v0.2.1", "v0.2.1", 0},
		{"v0.10.0", "v0.2.9", 1},
		{"v1.0.0", "v0.9.9", 1},
		{"dev", "v0.2.1", -1},
		{"v0.2.9-alpha.1", "v0.2.9", -1},
		{"v0.2.9", "v0.2.9-alpha.1", 1},
		{"v0.2.9-dev-66da194", "v0.2.9", -1},
		{"v0.2.8", "v0.2.9-dev-66da194", -1},
		{"v0.2.9-dev-66da194", "v0.2.8", 1},
		{"v0.2.9-alpha.2", "v0.2.9-alpha.10", -1},
		{"v0.2.9-alpha", "v0.2.9-alpha.1", -1},
		{"v0.2.9-alpha.1", "v0.2.9-alpha.1", 0},
	}
	for _, tc := range cases {
		if got := Compare(tc.a, tc.b); got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckUpdateFindsNewerStableOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"tag_name":"runtime-3731afd","draft":false,"prerelease":false,"html_url":"https://example.test/rt","assets":[]},
			{"tag_name":"dev","draft":false,"prerelease":true,"html_url":"https://example.test/dev","assets":[]},
			{"tag_name":"v0.3.0-alpha.1","draft":false,"prerelease":false,"html_url":"https://example.test/alpha-unmarked","assets":[]},
			{"tag_name":"v0.3.0-rc1","draft":false,"prerelease":true,"html_url":"https://example.test/rc","assets":[]},
			{"tag_name":"v0.4.0","draft":true,"prerelease":false,"html_url":"https://example.test/draft","assets":[]},
			{"tag_name":"v0.2.0","draft":false,"prerelease":false,"html_url":"https://example.test/v0.2.0","assets":[]},
			{
				"tag_name":"v0.2.2",
				"draft":false,
				"prerelease":false,
				"published_at":"2026-11-29T00:00:00Z",
				"html_url":"https://github.com/Nwflower/Reims-Go/releases/tag/v0.2.2",
				"assets":[
					{"name":"reims-go-cli-v0.2.2-windows-amd64.exe","size":11000000,"browser_download_url":"https://example.test/cli.exe","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
					{"name":"reims-go-v0.2.2-windows-amd64.exe","size":14000000,"browser_download_url":"https://example.test/gui.exe","digest":"sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
					{"name":"reims-go-v0.2.2-windows-amd64.zip","size":6000000,"browser_download_url":"https://example.test/gui.zip"}
				]
			}
		]`))
	}))
	defer srv.Close()

	src := Source{APIBase: srv.URL, Repo: "Nwflower/Reims-Go", Client: srv.Client()}
	info, err := src.CheckUpdate(context.Background(), "v0.2.1", ChannelStable)
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	if !info.HasUpdate {
		t.Fatalf("expected HasUpdate=true, got %+v", info)
	}
	if info.Latest != "v0.2.2" {
		t.Fatalf("Latest = %q, want v0.2.2", info.Latest)
	}
	if info.AssetName != "reims-go-v0.2.2-windows-amd64.exe" || info.DownloadURL != "https://example.test/gui.exe" {
		t.Fatalf("unexpected asset: %+v", info)
	}
	wantSum := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if info.AssetSHA256 != wantSum {
		t.Fatalf("AssetSHA256 = %q, want %q", info.AssetSHA256, wantSum)
	}

	// Same version reports up to date.
	upToDate, err := src.CheckUpdate(context.Background(), "v0.2.2", ChannelStable)
	if err != nil {
		t.Fatalf("CheckUpdate(same): %v", err)
	}
	if upToDate.HasUpdate {
		t.Fatalf("expected HasUpdate=false when already on latest: %+v", upToDate)
	}

	// Prerelease of the released stable version upgrades to stable.
	for _, pre := range []string{"v0.2.2-alpha.1", "v0.2.2-dev-66da194"} {
		preInfo, err := src.CheckUpdate(context.Background(), pre, ChannelStable)
		if err != nil {
			t.Fatalf("CheckUpdate(%s): %v", pre, err)
		}
		if !preInfo.HasUpdate || preInfo.Latest != "v0.2.2" {
			t.Fatalf("CheckUpdate(%s) = %+v, want HasUpdate=true Latest=v0.2.2", pre, preInfo)
		}
	}

	// Prerelease of a newer version does not downgrade to an older stable release.
	ahead, err := src.CheckUpdate(context.Background(), "v0.2.3-dev-66da194", ChannelStable)
	if err != nil {
		t.Fatalf("CheckUpdate(ahead): %v", err)
	}
	if ahead.HasUpdate {
		t.Fatalf("expected HasUpdate=false for newer dev build: %+v", ahead)
	}
}

func TestCheckUpdateChannels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{
				"tag_name":"dev",
				"name":"Reims-Go Dev (v0.2.9-dev-0123456)",
				"draft":false,
				"prerelease":true,
				"published_at":"2026-11-30T07:00:00Z",
				"html_url":"https://github.com/Nwflower/Reims-Go/releases/tag/dev",
				"assets":[
					{"name":"reims-go-v0.2.9-dev-0123456-windows-amd64.exe","size":15000000,"browser_download_url":"https://example.test/dev.exe"},
					{"name":"SHA256SUMS.txt","size":200,"browser_download_url":"https://example.test/dev/SHA256SUMS.txt"}
				]
			},
			{
				"tag_name":"v0.2.9-alpha.1",
				"name":"Reims-Go v0.2.9-alpha.1 (Alpha)",
				"draft":false,
				"prerelease":true,
				"published_at":"2026-11-29T12:00:00Z",
				"html_url":"https://github.com/Nwflower/Reims-Go/releases/tag/v0.2.9-alpha.1",
				"assets":[
					{"name":"reims-go-v0.2.9-alpha.1-windows-amd64.exe","size":14500000,"browser_download_url":"https://example.test/alpha.exe"},
					{"name":"SHA256SUMS.txt","size":200,"browser_download_url":"https://example.test/alpha/SHA256SUMS.txt"}
				]
			},
			{
				"tag_name":"v0.2.8",
				"name":"Reims-Go v0.2.8",
				"draft":false,
				"prerelease":false,
				"published_at":"2026-11-28T00:00:00Z",
				"html_url":"https://github.com/Nwflower/Reims-Go/releases/tag/v0.2.8",
				"assets":[
					{"name":"reims-go-v0.2.8-windows-amd64.exe","size":14000000,"browser_download_url":"https://example.test/stable.exe"},
					{"name":"SHA256SUMS.txt","size":200,"browser_download_url":"https://example.test/stable/SHA256SUMS.txt"}
				]
			}
		]`))
	}))
	defer srv.Close()

	src := Source{APIBase: srv.URL, Repo: "Nwflower/Reims-Go", Client: srv.Client()}

	// Stable channel ignores alpha and dev.
	st, err := src.CheckUpdate(context.Background(), "v0.2.8", ChannelStable)
	if err != nil {
		t.Fatalf("stable: %v", err)
	}
	if st.HasUpdate || st.Latest != "v0.2.8" || st.Channel != ChannelStable {
		t.Fatalf("stable = %+v, want HasUpdate=false Latest=v0.2.8 Channel=stable", st)
	}

	// Alpha channel picks v0.2.9-alpha.1 (ignoring dev).
	al, err := src.CheckUpdate(context.Background(), "v0.2.8", ChannelAlpha)
	if err != nil {
		t.Fatalf("alpha: %v", err)
	}
	if !al.HasUpdate || al.Latest != "v0.2.9-alpha.1" || al.Channel != ChannelAlpha || al.DownloadURL != "https://example.test/alpha.exe" {
		t.Fatalf("alpha = %+v", al)
	}

	// Dev channel extracts version from rolling dev asset and detects update across non-monotonic SHAs.
	dv, err := src.CheckUpdate(context.Background(), "v0.2.9-dev-fffffff", ChannelDev)
	if err != nil {
		t.Fatalf("dev: %v", err)
	}
	if !dv.HasUpdate || dv.Latest != "v0.2.9-dev-0123456" || dv.Channel != ChannelDev || dv.DownloadURL != "https://example.test/dev.exe" {
		t.Fatalf("dev non-monotonic SHA = %+v", dv)
	}

	// Dev channel reports up to date when SHA matches.
	dvSame, err := src.CheckUpdate(context.Background(), "v0.2.9-dev-0123456", ChannelDev)
	if err != nil {
		t.Fatalf("dev same: %v", err)
	}
	if dvSame.HasUpdate {
		t.Fatalf("expected HasUpdate=false when already on same dev SHA: %+v", dvSame)
	}

	if KeepsPreviousInstall(ChannelStable) || !KeepsPreviousInstall(ChannelAlpha) || !KeepsPreviousInstall(ChannelDev) {
		t.Fatal("KeepsPreviousInstall must be false for stable and true for alpha/dev")
	}
}

func TestCheckUpdateNilClientPreservesGitHubHeaders(t *testing.T) {
	var gotUA, gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	src := Source{APIBase: srv.URL, Repo: "Nwflower/Reims-Go"}
	if _, err := src.CheckUpdate(context.Background(), "v0.2.8", ChannelStable); err != nil {
		t.Fatalf("CheckUpdate with nil Client: %v", err)
	}
	if gotUA != "reims-go" || gotAccept != "application/vnd.github+json" {
		t.Fatalf("headers = (UA=%q, Accept=%q), want (reims-go, application/vnd.github+json)", gotUA, gotAccept)
	}
}
