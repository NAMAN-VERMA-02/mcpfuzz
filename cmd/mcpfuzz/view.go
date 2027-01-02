package main

import (
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/NAMAN-VERMA-02/mcpfuzz/internal/scan"
)

// view is a report arranged for a person: four answers, then what to do. The terminal
// output and the HTML page both show it.
type view struct {
	*scan.Report
	Command  string
	Headline string
	Areas    []area
	Problems []group // must be fixed
	Look     []group // suspicious text and advice; never fail a scan
	Unknown  []group // could not be checked
	Passed   int
	Attack   string // the command that would try real attacks, if some tool is worth it
}

type area struct{ Name, Question, State, Text string } // State is ok, bad, look or none

// Word is the answer in one word.
func (a area) Word() string {
	return map[string]string{"ok": "ok", "bad": "FIX", "look": "look", "none": "-"}[a.State]
}

// group is every check with the same ID and status.
type group struct {
	scan.Rule
	ID       string
	Status   scan.Status
	Tools    []string
	Saw      []string
	Evidence string
}

var plainName = regexp.MustCompile(`^\w[\w.-]*$`)

func newView(r *scan.Report) view {
	v := view{Report: r, Command: joinCommand(r.Target)}
	for _, c := range r.Checks {
		switch c.Status {
		case scan.Pass:
			v.Passed++
		case scan.Finding:
			v.Problems = add(v.Problems, c)
		case scan.Inconclusive:
			v.Unknown = add(v.Unknown, c)
		default:
			v.Look = add(v.Look, c)
		}
	}
	switch {
	case r.Verdict == scan.VerdictCouldNotRun:
		v.Headline = "Nothing was checked: " + lowerFirst(v.Unknown[0].Title)
	case len(v.Problems) > 0:
		v.Headline = count(len(v.Problems), "problem") + " to fix"
	case r.Verdict == scan.VerdictInconclusive:
		v.Headline = "No problem found, but " + count(len(v.Unknown), "check") + " could not run"
	default:
		v.Headline = "No problems found"
	}
	starts := fmt.Sprintf("first answer after %.1f s", r.StartupSeconds)
	if r.Transport == "http" {
		starts = "it is running and answers"
	} else if r.StartupSeconds == 0 {
		starts = "it starts and answers"
	}
	var order []string
	for _, a := range []struct{ name, question, area, passed string }{
		{"Starts", "Does it start?", scan.AreaStart, starts},
		{"Clients", "Will Claude and OpenAI accept its tools?", scan.AreaClients, "no known reason to refuse them"},
		{"Safety", "Is it safe?", scan.AreaSafety, "no attack worked"},
		{"Protocol", "Does it follow the spec?", scan.AreaProtocol, "follows " + r.ProtocolVersion},
	} {
		got := v.area(a.area, a.passed)
		order = append(order, a.area)
		got.Name, got.Question = a.name, a.question
		v.Areas = append(v.Areas, got)
	}
	for _, groups := range [][]group{v.Problems, v.Look, v.Unknown} { // the same order as the answers
		slices.SortStableFunc(groups, func(a, b group) int {
			return slices.Index(order, a.Area) - slices.Index(order, b.Area)
		})
	}
	var risky []string
	for _, t := range r.Tools {
		// The server chose the name, and people paste this command into a shell.
		if len(t.RiskyParams) > 0 && plainName.MatchString(t.Name) {
			risky = append(risky, t.Name)
		}
	}
	if len(risky) > 0 && r.Mode == "passive" && r.Transport == "stdio" {
		v.Attack = "mcpfuzz --active --image <your image> --allow-tools " + strings.Join(risky, ",") +
			" --allowed-root /work --i-own-this-target -- <server command>"
	}
	return v
}

func (v *view) area(id, passed string) area {
	in := func(gs []group) int {
		n := 0
		for _, g := range gs {
			if g.Area == id {
				n++
			}
		}
		return n
	}
	problems, look, unknown := in(v.Problems), in(v.Look), in(v.Unknown)
	ran := slices.ContainsFunc(v.Checks, func(c scan.Check) bool { return c.Area == id })
	a := area{State: "ok", Text: passed}
	switch {
	case problems > 0:
		a.State, a.Text = "bad", count(problems, "problem")
		if look > 0 {
			a.Text += fmt.Sprintf(", %d more to look at", look)
		}
	case v.Verdict == scan.VerdictCouldNotRun && unknown > 0:
		a.State, a.Text = "bad", "no"
	case unknown > 0:
		a.State, a.Text = "none", count(unknown, "check")+" could not run"
	case look > 0:
		a.State, a.Text = "look", fmt.Sprintf("works, %d to look at", look)
		if id == scan.AreaSafety {
			a.Text = fmt.Sprintf("%d to look at", look)
			if v.Mode == "passive" {
				a.Text += "; no attack was tried"
			}
		}
	case id == scan.AreaSafety && v.Mode == "passive" && v.Verdict != scan.VerdictCouldNotRun:
		a.State, a.Text = "none", "descriptions look clean; no attack was tried"
	case !ran && (id != scan.AreaStart || v.Transport != "http" || v.Era == ""):
		a.State, a.Text = "none", "not checked"
	}
	return a
}

func add(gs []group, c scan.Check) []group {
	i := slices.IndexFunc(gs, func(g group) bool { return g.ID == c.ID && g.Status == c.Status })
	if i < 0 {
		gs = append(gs, group{Rule: scan.Rules[c.ID], ID: c.ID, Status: c.Status, Evidence: c.Evidence})
		i = len(gs) - 1
		if c.Source != "" { // for the protocol version this server speaks
			gs[i].Source = c.Source
		}
	}
	g := &gs[i]
	where := c.Tool
	if c.Param != "" {
		where += "." + c.Param
	}
	if where != "" && !slices.Contains(g.Tools, where) {
		g.Tools = append(g.Tools, where)
	}
	if !slices.Contains(g.Saw, c.Detail) {
		g.Saw = append(g.Saw, c.Detail)
	}
	return gs
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// plainWord needs no quotes. It may hold *** in place of a secret, and a web address.
var plainWord = regexp.MustCompile(`^[\w./:=@%+,~?*\\-]+$`)

// joinCommand writes a command so that it can be copied: splitCommand gives the same words back.
func joinCommand(argv []string) string {
	words := slices.Clone(argv)
	for i, w := range words {
		switch {
		case plainWord.MatchString(w):
		case !strings.Contains(w, "'"):
			words[i] = "'" + w + "'"
		default:
			words[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(w) + `"`
		}
	}
	return strings.Join(words, " ")
}

func lowerFirst(s string) string { return strings.ToLower(s[:1]) + s[1:] }

//go:embed report.html
var reportHTML string

// html/template escapes everything the server said. The page also forbids scripts.
var page = template.Must(template.New("report").Parse(reportHTML))

func writeHTML(file string, v view) error {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	if err := page.Execute(f, v); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
