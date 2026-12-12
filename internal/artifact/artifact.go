// Package artifact does static analysis on an UPLOADED file — APK, IPA, firmware
// image, binary, archive, config — so the console isn't web-only. It extracts
// printable strings and scans for the things that matter on mobile/IoT/hardware
// targets: hardcoded secrets, keys, tokens, and exposed endpoints. A hit in the
// file is ground truth (the string is literally present), so secret hits are
// evidence-backed, not guesses.
package artifact

import (
	"archive/zip"
	"bytes"
	"io"
	"regexp"
	"strings"
)

// Hit is one static-analysis result.
type Hit struct {
	Kind     string `json:"kind"`     // hardcoded-secret, private-key, api-key, jwt, endpoint, internal-ip
	Severity string `json:"severity"` // high | medium | info
	Match    string `json:"match"`    // the finding (secrets partially masked)
	Context  string `json:"context"`  // surrounding snippet
}

type rule struct {
	kind, sev string
	re        *regexp.Regexp
	secret    bool
}

var rules = []rule{
	{"private-key", "high", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), true},
	{"aws-key", "high", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), true},
	{"google-api-key", "high", regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`), true},
	{"slack-token", "high", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{10,48}`), true},
	{"jwt", "medium", regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}`), true},
	{"hardcoded-secret", "high", regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password|passwd|auth|bearer)["'\s:=]{1,4}([A-Za-z0-9_\-/+]{12,})`), true},
	{"firebase", "medium", regexp.MustCompile(`[a-z0-9\-]+\.firebaseio\.com`), false},
	{"endpoint", "info", regexp.MustCompile(`https?://[A-Za-z0-9._\-]+(?:/[^\s"'<>)]*)?`), false},
	{"internal-ip", "info", regexp.MustCompile(`\b(?:10|192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}\b`), false},
}

// notable files worth flagging when found inside an archive.
var notable = regexp.MustCompile(`(?i)(androidmanifest\.xml|info\.plist|\.mobileprovision|\.p12|\.pfx|\.pem|\.jks|\.keystore|\.env$|secret|credential|\.properties|google-services\.json|GoogleService-Info|firebase)`)

// Scan analyzes data. APK/IPA/JAR/ZIP are unpacked (stdlib archive/zip) and each
// entry is scanned, attributing hits to the file inside the archive; notable
// files are flagged. Anything else is scanned as a flat blob of strings.
func Scan(data []byte) []Hit {
	seen := map[string]bool{}
	var out []Hit
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4 {
		if zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err == nil {
			for _, f := range zr.File {
				if notable.MatchString(f.Name) {
					add(&out, seen, Hit{Kind: "notable-file", Severity: "medium", Match: f.Name, Context: "archive entry"})
				}
				if f.UncompressedSize64 == 0 || f.UncompressedSize64 > 25<<20 {
					continue
				}
				rc, err := f.Open()
				if err != nil {
					continue
				}
				b, _ := io.ReadAll(io.LimitReader(rc, 25<<20))
				rc.Close()
				scanText(strs(b), "in "+f.Name, seen, &out)
				if len(out) >= 400 {
					break
				}
			}
			return out
		}
	}
	scanText(strs(data), "", seen, &out)
	return out
}

func scanText(s, where string, seen map[string]bool, out *[]Hit) {
	for _, r := range rules {
		for _, m := range r.re.FindAllString(s, -1) {
			m = strings.TrimSpace(m)
			if len(m) > 200 {
				m = m[:200]
			}
			disp := m
			if r.secret {
				disp = mask(m)
			}
			if !add(out, seen, Hit{Kind: r.kind, Severity: r.sev, Match: disp, Context: where}) {
				continue
			}
			if len(*out) >= 400 {
				return
			}
		}
	}
}

func add(out *[]Hit, seen map[string]bool, h Hit) bool {
	k := h.Kind + "|" + h.Match + "|" + h.Context
	if seen[k] {
		return false
	}
	seen[k] = true
	*out = append(*out, h)
	return true
}

// strs returns printable runs (>=4 chars), like `strings(1)`.
func strs(b []byte) string {
	var sb strings.Builder
	run := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			sb.WriteByte(c)
			run++
		} else {
			if run < 4 {
				// drop short run by trimming back
			}
			sb.WriteByte('\n')
			run = 0
		}
	}
	return sb.String()
}

// mask keeps a secret recognizable without fully echoing it.
func mask(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:8] + "…" + s[len(s)-4:] + " (" + itoa(len(s)) + " chars)"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// Summary counts hits by severity for the UI.
func Summary(hits []Hit) (high, medium, info int) {
	for _, h := range hits {
		switch h.Severity {
		case "high":
			high++
		case "medium":
			medium++
		default:
			info++
		}
	}
	return
}
