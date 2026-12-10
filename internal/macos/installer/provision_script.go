package installer

import (
	"bytes"
	_ "embed"
	"encoding/xml"
	"fmt"
	"strings"
)

//go:embed provision_script.sh.tmpl
var rawProvisionScriptTmpl string

func shSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func xmlEscapeText(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// renderLocalUserPlistXML builds the Apple dslocal user plist XML directly in
// Go so special printable ASCII characters in FullName (such as $, `, \, &) are
// safely XML-escaped and never subject to shell expansion.
func renderLocalUserPlistXML(cfg ProvisionConfig, shadowB64, userUUID string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>ShadowHashData</key>
  <array>
    <data>%s</data>
  </array>
  <key>authentication_authority</key>
  <array>
    <string>;ShadowHash;HASHLIST:&lt;SALTED-SHA512-PBKDF2&gt;</string>
  </array>
  <key>generateduid</key>
  <array>
    <string>%s</string>
  </array>
  <key>gid</key>
  <array>
    <string>%d</string>
  </array>
  <key>home</key>
  <array>
    <string>/Users/%s</string>
  </array>
  <key>name</key>
  <array>
    <string>%s</string>
  </array>
  <key>passwd</key>
  <array>
    <string>********</string>
  </array>
  <key>realname</key>
  <array>
    <string>%s</string>
  </array>
  <key>shell</key>
  <array>
    <string>/bin/zsh</string>
  </array>
  <key>uid</key>
  <array>
    <string>%d</string>
  </array>
</dict>
</plist>
`, shadowB64, userUUID, provisionUserGID, cfg.AccountName, cfg.AccountName, xmlEscapeText(cfg.FullName), provisionUserUID)
}

// renderProvisionScript creates an original POSIX shell script used either as
// the `postinstall` inside provision.pkg (isPostinstall=true, executed under
// macOS bootinstalld on live `/`) or as the standalone Recovery fallback script
// `provision-offline.sh` (isPostinstall=false, executed against an offline Data volume).
func renderProvisionScript(cfg ProvisionConfig, shadowB64, userUUID string, isPostinstall bool) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("set -eu\n\n")
	if isPostinstall {
		b.WriteString("TARGET_ARG=\"${3:-/}\"\n")
		b.WriteString("SCRIPT_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n")
		b.WriteString("GT_SRC=\"$SCRIPT_DIR/guest-tools\"\n")
		b.WriteString("GT_PREFIX=\"\"\n")
	} else {
		b.WriteString("TARGET_ARG=\"${1:-}\"\n")
		b.WriteString("SCRIPT_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n")
		b.WriteString("GT_SRC=\"$SCRIPT_DIR\"\n")
		b.WriteString("GT_PREFIX=\"gt-\"\n")
	}

	fmt.Fprintf(&b, "ACCOUNT=%s\n", shSingleQuote(cfg.AccountName))
	fmt.Fprintf(&b, "FULL_NAME=%s\n", shSingleQuote(cfg.FullName))
	fmt.Fprintf(&b, "APPEARANCE=%s\n", shSingleQuote(cfg.Appearance))
	fmt.Fprintf(&b, "USER_UID=%d\n", provisionUserUID)
	fmt.Fprintf(&b, "USER_GID=%d\n", provisionUserGID)
	fmt.Fprintf(&b, "USER_UUID=%s\n", shSingleQuote(userUUID))
	fmt.Fprintf(&b, "SHADOW_B64=%s\n", shSingleQuote(shadowB64))
	fmt.Fprintf(&b, "SERIAL_MARKER=%s\n\n", shSingleQuote(ProvisionSerialReadyMarker))

	userPlistXML := renderLocalUserPlistXML(cfg, shadowB64, userUUID)

	liveRootGuard := ""
	if isPostinstall {
		liveRootGuard = `        # Only allow live "/" when running inside a booted macOS system (bootinstalld),
        # never inside macOS Recovery / Installer Base System (which contains /System/Installation/CDIS).
        if [ "$cand" = "/" ] && [ ! -d "/System/Installation/CDIS" ] && [ -d "/private/var/db/dslocal/nodes/Default" ]; then
            echo ""
            return 0
        fi
`
	}

	body := strings.ReplaceAll(rawProvisionScriptTmpl, "\r\n", "\n")
	replacer := strings.NewReplacer(
		"__REIMS_LIVE_ROOT_GUARD__", liveRootGuard,
		"__REIMS_USER_PLIST_XML__", userPlistXML,
	)
	b.WriteString(replacer.Replace(body))
	return b.String()
}
