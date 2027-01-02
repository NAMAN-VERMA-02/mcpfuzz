package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// colours reports whether w shows ANSI colours. See https://no-color.org.
func colours(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTerminal(f) && enableANSI(f)
}

// progressLine shows one line that is overwritten and then removed. Logs get nothing.
func progressLine(w io.Writer) (show func(string), done func()) {
	if !colours(w) {
		return nil, func() {}
	}
	return func(s string) { fmt.Fprintf(w, "\r\x1b[K%s ...", s) }, func() { fmt.Fprint(w, "\r\x1b[K") }
}

const (
	bold   = "1"
	dim    = "2"
	red    = "1;31"
	green  = "32"
	yellow = "33"
)

const textWidth = 92

// writeText prints the report for a person.
func writeText(w io.Writer, v view, colour bool, htmlFile string) {
	paint := func(code, s string) string {
		if !colour {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	headline := green
	switch v.ExitCode {
	case 1, 3:
		headline = red
	case 2:
		headline = yellow
	}
	fmt.Fprintf(w, "\n%s\n%s\n\n", paint(headline, v.Headline), paint(dim, v.Command))
	for _, a := range v.Areas {
		code := map[string]string{"ok": green, "bad": red, "look": yellow, "none": dim}[a.State]
		fmt.Fprintf(w, "  %-9s %s %s\n", a.Name, paint(code, fmt.Sprintf("%-5s", a.Word())), a.Text)
	}
	line := func(label, text string) {
		if text == "" {
			return
		}
		for i, l := range wrap(text, textWidth-12) {
			if i > 0 {
				label = ""
			}
			fmt.Fprintf(w, "      %s %s\n", paint(dim, fmt.Sprintf("%-5s", label)), l)
		}
	}
	unknown := "?"
	if v.ExitCode == 3 {
		unknown = "FIX"
	}
	for _, section := range []struct {
		word, code string
		groups     []group
	}{{"FIX", red, v.Problems}, {unknown, yellow, v.Unknown}, {"look", yellow, v.Look}} {
		for _, g := range section.groups {
			fmt.Fprintf(w, "\n%s %s\n", paint(section.code, fmt.Sprintf("%-5s", section.word)), paint(bold, g.Title))
			line("tool", list(g.Tools, 8))
			for i, s := range g.Saw {
				if i == 3 {
					line("", fmt.Sprintf("and %d more like this, all in the --json and --html reports", len(g.Saw)-3))
					break
				}
				line("saw", s)
			}
			line("proof", g.Evidence)
			line("fix", g.Fix)
			line("why", g.Source)
		}
	}
	if v.ExitCode == 3 {
		if v.ServerStderr != "" {
			fmt.Fprintf(w, "\nWhat the server printed:\n  | %s\n", strings.ReplaceAll(v.ServerStderr, "\n", "\n  | "))
		}
	} else {
		fmt.Fprintf(w, "\n%s\n", strings.Join([]string{
			count(len(v.Tools), "tool"), count(v.Passed, "check") + " passed", fmt.Sprintf("%.1f s", v.Seconds)}, ", "))
	}
	if v.Attack != "" {
		fmt.Fprintf(w, "\nNo tool was called. To try real attacks on your own server, isolated in Docker:\n  %s\n", v.Attack)
	}
	if htmlFile != "" {
		fmt.Fprintf(w, "\nReport: %s\n", htmlFile)
	} else if len(v.Problems)+len(v.Look) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(dim, "Add --html report.html for a page you can share."))
	}
}

func list(names []string, max int) string {
	if len(names) > max {
		return strings.Join(names[:max], ", ") + fmt.Sprintf(" and %d more", len(names)-max)
	}
	return strings.Join(names, ", ")
}

// wrap breaks text at spaces, and inside a word only when the word does not fit on a line.
// Addresses stay in one piece, so that a terminal can open them.
func wrap(text string, width int) []string {
	var lines []string
	var cur []rune
	for _, w := range strings.Fields(text) {
		word := []rune(w)
		if len(cur) > 0 && len(cur)+1+len(word) > width {
			lines = append(lines, string(cur))
			cur = nil
		}
		for len(word) > width && !isURL(w) {
			lines = append(lines, string(word[:width]))
			word = word[width:]
		}
		if len(cur) > 0 {
			cur = append(cur, ' ')
		}
		cur = append(cur, word...)
	}
	return append(lines, string(cur))
}
