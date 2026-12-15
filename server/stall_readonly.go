package server

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Task 84 had 43 Bash [auto stall check] blocks, but 21 of the blocked commands
// were pure local reads/analysis (cat/grep/sed/ls on extracted APK smali or
// HTML files), not target probes. stallExemptReadTools can only exempt tool
// names, so Bash local reads need a conservative command classification.
//
// The classifier is deliberately narrow: it exempts only simple command
// lists/pipelines made entirely of read-only local shell utilities, with no
// network/device/script interpreter or file redirection. Anything ambiguous
// stays counted as a probe (a missed exemption costs one nudge; a wrong
// exemption would weaken the stall guard).
var localReadBashCommands = map[string]bool{
	"cd": true, "ls": true, "ll": true, "cat": true, "head": true, "tail": true,
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "sed": true, "awk": true,
	"find": true, "wc": true, "sort": true, "uniq": true, "cut": true, "tr": true,
	"strings": true, "stat": true, "file": true, "jq": true, "echo": true,
	"printf": true, "true": true, "pwd": true, "basename": true, "dirname": true,
	"realpath": true, "readlink": true, "xxd": true, "hexdump": true, "base64": true,
	"sha256sum": true, "md5sum": true, "shasum": true, "diff": true, "nl": true,
	"less": true, "more": true, "test": true, "[": true, "date": true, "sleep": true, "seq": true,
}

var localReadBashRejected = regexp.MustCompile(`(?i)(https?://|\b(?:curl|wget|nc|ncat|nmap|ffuf|httpx|openssl|adb|frida|ghidra|python[0-9.]*|node|ruby|perl|php|ssh|scp|sftp|telnet|dig|nslookup|host|ping|traceroute|socat|subprocess|requests|urllib|http\.client|socket|websocket|chmod|chown|rm|mv|cp|tee|touch|mkdir|eval|exec|for|while|if|case|until)\b|\$\(|` + "`" + `)`)

var (
	benignRedirectRE = regexp.MustCompile(`(?:\s*2>\s*/dev/null|\s*2>&1|\s*1?>\s*/dev/null)`)
	redirectRE       = regexp.MustCompile(`[<>]`)
)

// splitShellSegments splits a simple command list on &&, ||, ; and | outside
// single/double quotes; quoted regex alternation (grep -E "a|b") must not be
// mistaken for a pipeline.
func splitShellSegments(cmd string) []string {
	var segs []string
	var b strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if c == '\\' && i+1 < len(cmd) {
			b.WriteByte(c)
			i++
			b.WriteByte(cmd[i])
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			switch {
			case c == ';':
				segs = append(segs, b.String())
				b.Reset()
				continue
			case c == '|':
				segs = append(segs, b.String())
				b.Reset()
				if i+1 < len(cmd) && cmd[i+1] == '|' {
					i++
				}
				continue
			case c == '&' && i+1 < len(cmd) && cmd[i+1] == '&':
				segs = append(segs, b.String())
				b.Reset()
				i++
				continue
			}
		}
		b.WriteByte(c)
	}
	segs = append(segs, b.String())
	return segs
}

func isLocalReadOnlyBash(input []byte) bool {
	var a struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(input, &a); err != nil {
		return false
	}
	cmd := strings.TrimSpace(a.Command)
	if cmd == "" || localReadBashRejected.MatchString(cmd) {
		return false
	}
	cleaned := benignRedirectRE.ReplaceAllString(cmd, " ")
	if redirectRE.MatchString(cleaned) {
		return false
	}
	for _, seg := range splitShellSegments(cleaned) {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		first := strings.Trim(fields[0], `"'`)
		if first == "" || strings.Contains(first, "=") || !localReadBashCommands[first] {
			return false
		}
	}
	return true
}
