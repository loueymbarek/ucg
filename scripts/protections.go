//go:build ignore

// Removes each protection of UCG once, and checks that a test notices it. The files are
// never changed: a changed copy goes to the compiler with "-overlay".
//
//	go run scripts/protections.go            every protection
//	go run scripts/protections.go ledger     only names with this text
//	go run scripts/protections.go " text: "  only the changes in protections.txt
//	go run scripts/protections.go -list      shows the protections only
//
// It finds them in the code: each condition that ends in a refusal (if or case), each part of such a
// condition, and each part of an answer "yes, allowed". It builds the tests once, with a
// switch for each protection, and notes in which test which protection refuses something.
// Then it removes one after the other and runs those tests, the quickest first.
// scripts/protections.txt adds the protections that are not a condition, and the reasons
// for those that no test can notice.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// A change removes one protection: with a switch around the text, or with other text.
type change struct {
	name, file string
	from, to   int
	before     string // goes in front of the text; %d is the number of the switch
	other      string // replaces the text, when before is empty
	first      string // the test to try first
}

// A probe is one test, and the protections that refuse something in it.
type probe struct {
	dir, binary, name string
	time              time.Duration
	reaches           map[int]bool
}

// passesOn is a plain "the call before failed". Many of these calls fail only when the
// computer is broken, so they are counted apart; read them when they are new.
var passesOn = regexp.MustCompile(`: err [!=]= nil( #\d+)?$`)

var (
	work     string
	workers  = flag.Int("workers", 6, "tests at the same time")
	failed   = map[string]probe{} // the tests that noticed something
	printing sync.Mutex
)

func main() {
	list := flag.Bool("list", false, "show the protections only")
	flag.Parse()
	changes, accepted := read("scripts/protections.txt")
	for _, pattern := range []string{"internal/*/*.go", "cmd/*/*.go"} {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			if !strings.HasSuffix(f, "_test.go") && !strings.HasPrefix(f, "internal/lab/") && !strings.HasPrefix(f, "cmd/attack-lab/") {
				changes = append(changes, find(f)...)
			}
		}
	}
	seen := map[string]int{}
	for i, c := range changes { // the same condition twice in one function
		if seen[c.name]++; seen[c.name] > 1 {
			changes[i].name += fmt.Sprintf(" #%d", seen[c.name])
		}
		seen[changes[i].name] = max(seen[changes[i].name], 1)
	}
	for name := range accepted {
		if seen[name] == 0 {
			stop("protections.txt accepts something that does not exist: " + name)
		}
	}
	var todo []int
	for i, c := range changes {
		if strings.Contains(c.name, flag.Arg(0)) {
			todo = append(todo, i)
			if *list {
				fmt.Println(c.name)
			}
		}
	}
	if *list {
		return
	}
	if len(todo) == 0 {
		stop("no protection has this text in its name")
	}
	os.Exit(run(changes, accepted, todo))
}

func run(changes []change, accepted map[string]string, todo []int) int {
	var err error
	if work, err = os.MkdirTemp("", "ucg-protections-"); err != nil {
		stop(err.Error())
	}
	defer os.RemoveAll(work)
	var switches []int
	for i, c := range changes {
		if c.before != "" {
			switches = append(switches, i)
		}
	}
	overlay := write("switches", changes, switches)
	probes := build("switches", overlay)
	each(len(probes), func(i int) {
		p := &probes[i]
		trace := filepath.Join(work, fmt.Sprintf("trace-%d", i))
		start := time.Now()
		if out, ok := p.run(overlay, -1, trace, 5*time.Minute); !ok {
			stop("this test fails before a protection is removed: " + p.name + "\n" + out)
		}
		p.time, p.reaches = time.Since(start), map[int]bool{}
		data, _ := os.ReadFile(trace)
		for _, line := range strings.Fields(string(data)) {
			var n int
			fmt.Sscan(line, &n)
			p.reaches[n] = true
		}
	})
	sort.SliceStable(probes, func(i, j int) bool { return probes[i].time < probes[j].time })
	fmt.Printf("%d tests, %d protections\n", len(probes), len(todo))

	count, missed := map[string]int{}, []string{}
	each(len(todo), func(i int) {
		n := todo[i]
		c := changes[n]
		result, detail := "NEVER", "no test makes it refuse"
		tests, flags := probes, overlay
		if c.before == "" {
			dir := fmt.Sprintf("change-%d", n)
			defer os.RemoveAll(filepath.Join(work, dir)) // each one has about 400 MB
			flags = write(dir, changes, []int{n})
			tests = build(dir, flags)
			sort.SliceStable(tests, func(i, j int) bool { return tests[i].name == c.first && tests[j].name != c.first })
		}
		for _, p := range tests {
			if c.before != "" && !p.reaches[n] {
				continue
			}
			if result, detail = "MISSED", ""; p.time == 0 {
				p.time = time.Minute
			}
			limit := 20*time.Second + 5*p.time
			out, ok := p.run(flags, n, "", limit)
			if !ok {
				_, ok = p.run(flags, n, "", limit) // once can be chance, or a busy computer
			}
			if !ok {
				result, detail = "caught", p.name
				if strings.Contains(out, "panic: test timed out") {
					detail += " (it never ended)"
				}
				printing.Lock()
				failed[p.dir+p.name] = p
				printing.Unlock()
				break
			}
		}
		reached := result == "MISSED"
		if passesOn.MatchString(c.name) && (result == "NEVER" || result == "MISSED") {
			result, detail = "error", map[string]string{"NEVER": "no test makes this call fail", "MISSED": "a test makes it fail, and a later step refuses too"}[result]
		}
		if why := accepted[c.name]; why != "" {
			if result == "caught" {
				result, detail = "NEEDLESS", "a test notices it, so remove it from protections.txt: "+detail
			} else {
				result, detail = "accepted", why
			}
		}
		printing.Lock()
		defer printing.Unlock()
		if result == "error" && reached {
			count["reached"]++
		}
		if count[result]++; result != "caught" && result != "accepted" && result != "error" {
			missed = append(missed, c.name)
		}
		fmt.Printf("%-8s %s   %s\n", result, c.name, detail)
	})
	// A test that also fails without a change proves nothing.
	var again []probe
	for _, p := range probes {
		if _, noticed := failed[p.dir+p.name]; noticed {
			again = append(again, p)
		}
	}
	each(len(again), func(i int) {
		if out, ok := again[i].run(overlay, -1, "", 5*time.Minute); !ok {
			stop("this test also fails without a change, so the results are worth nothing: " + again[i].name + "\n" + out)
		}
	})
	fmt.Printf("\n%d protections removed: %d noticed by a test, %d accepted with a reason, %d only pass on an error and no test notices it (%d of them are reached by a test), %d NOT NOTICED\n", len(todo), count["caught"], count["accepted"], count["error"], count["reached"], len(missed))
	if len(missed) > 0 {
		return 1
	}
	return 0
}

func stop(why string) {
	fmt.Fprintln(os.Stderr, why)
	printing.Lock() // for good: without its files, every other test fails and proves nothing
	if work != "" {
		os.RemoveAll(work)
	}
	os.Exit(2)
}

func each(n int, do func(int)) {
	var wait sync.WaitGroup
	next := make(chan int)
	for range *workers {
		wait.Go(func() {
			for i := range next {
				do(i)
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wait.Wait()
}

// write makes the changed copies of the files, and returns the flag for the compiler.
func write(dir string, changes []change, use []int) string {
	dir = filepath.Join(work, dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		stop(err.Error())
	}
	replace := map[string]string{}
	put := func(path, text string) {
		whole, _ := filepath.Abs(path)
		replace[whole] = filepath.Join(dir, strings.ReplaceAll(path, "/", "_"))
		if err := os.WriteFile(replace[whole], []byte(text), 0o600); err != nil {
			stop(err.Error())
		}
	}
	files := map[string][]int{}
	for _, n := range use {
		files[changes[n].file] = append(files[changes[n].file], n)
	}
	for file, ns := range files {
		source, err := os.ReadFile(file)
		if err != nil {
			stop(err.Error())
		}
		if c := changes[ns[0]]; c.before == "" {
			put(file, string(source[:c.from])+c.other+string(source[c.to:]))
			continue
		}
		open, shut := map[int]string{}, map[int]string{}
		sort.Slice(ns, func(i, j int) bool { return changes[ns[i]].to > changes[ns[j]].to }) // the outer one first
		for _, n := range ns {
			open[changes[n].from] += fmt.Sprintf(changes[n].before, n)
			shut[changes[n].to] = ")" + shut[changes[n].to]
		}
		var b strings.Builder
		for i := range len(source) + 1 {
			b.WriteString(shut[i] + open[i])
			if i < len(source) {
				b.WriteByte(source[i])
			}
		}
		put(file, b.String())
		parsed, err := parser.ParseFile(token.NewFileSet(), file, source, parser.PackageClauseOnly)
		if err != nil {
			stop(err.Error())
		}
		put(filepath.Join(filepath.Dir(file), "ucg_removed.go"), strings.Replace(helper, "PACKAGE", parsed.Name.Name, 1))
	}
	data, _ := json.Marshal(map[string]any{"Replace": replace})
	path := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		stop(err.Error())
	}
	return "-overlay=" + path
}

const helper = `package PACKAGE

import (
	"os"
	"strconv"
	"sync"
)

var (
	ucgNumber = os.Getenv("UCG_REMOVED")
	ucgTrace  = os.Getenv("UCG_TRACE")
	ucgSeen   sync.Map
)

// ucgRefuse is a condition that refuses something. Without it, nothing is refused.
func ucgRefuse(n int, refuse bool) bool {
	return refuse && !ucgRemoved(n)
}

// ucgAllow is a part of an answer that allows something. Without it, more is allowed.
func ucgAllow(n int, allow bool) bool {
	return allow || ucgRemoved(n)
}

// ucgRemoved reports whether this protection is removed now. It is only asked when
// that makes a difference.
func ucgRemoved(n int) bool {
	if ucgTrace != "" {
		if _, old := ucgSeen.LoadOrStore(n, true); !old {
			if f, err := os.OpenFile(ucgTrace, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				f.WriteString(strconv.Itoa(n) + "\n")
				f.Close()
			}
		}
	}
	return strconv.Itoa(n) == ucgNumber
}
`

func environment(overlay string) []string {
	return append(os.Environ(), "GOFLAGS="+os.Getenv("GOFLAGS")+" "+overlay)
}

// build builds the tests of all packages, and returns one probe for each test.
func build(dir, overlay string) (probes []probe) {
	tests, _ := filepath.Glob("*/*/*_test.go")
	dirs := map[string]bool{}
	for _, t := range tests {
		dirs[filepath.Dir(t)] = true
	}
	bin := filepath.Join(work, dir, "bin") + "/"
	os.MkdirAll(bin, 0o700)
	args := []string{"test", "-c", "-vet=off", "-o", bin}
	for d := range dirs {
		args = append(args, "./"+d)
	}
	cmd := exec.Command("go", args...)
	cmd.Env = environment(overlay)
	if out, err := cmd.CombinedOutput(); err != nil {
		stop("cannot build the tests of " + dir + ":\n" + string(out))
	}
	for d := range dirs {
		p := probe{dir: d, binary: bin + filepath.Base(d) + ".test"}
		cmd := exec.Command(p.binary, "-test.list", "^Test")
		cmd.Dir = d
		out, err := cmd.Output()
		if err != nil {
			stop("cannot list the tests of " + d)
		}
		for _, p.name = range strings.Fields(string(out)) {
			probes = append(probes, p)
		}
	}
	return probes
}

func (p probe) run(overlay string, removed int, trace string, limit time.Duration) (string, bool) {
	cmd := exec.Command(p.binary, "-test.run", "^"+p.name+"$", "-test.failfast", "-test.timeout", limit.String())
	cmd.Dir = p.dir
	// Tests that build a program build the changed one too, and give it the switch.
	cmd.Env = append(environment(overlay), fmt.Sprintf("UCG_REMOVED=%d", removed), "UCG_TRACE="+trace)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// read returns the changes and the accepted names in a file:
//
//	change <file> | <old text> | <new text> | <test to try first>
//	accept <name> | <reason>
func read(path string) ([]change, map[string]string) {
	data, err := os.ReadFile(path)
	if err != nil {
		stop(err.Error())
	}
	var changes []change
	accepted := map[string]string{}
	for line := range strings.Lines(string(data)) {
		kind, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		p := strings.Split(rest, " | ")
		switch {
		case kind == "" || kind == "#":
		case kind == "accept" && len(p) == 2:
			accepted[p[0]] = p[1]
		case kind == "change" && len(p) == 4:
			source, err := os.ReadFile(p[0])
			if err != nil || bytes.Count(source, []byte(p[1])) != 1 {
				stop("the old text must be in the file exactly once: " + line)
			}
			from := bytes.Index(source, []byte(p[1]))
			changes = append(changes, change{name: p[0] + " text: " + p[1], file: p[0], from: from, to: from + len(p[1]), other: p[2], first: p[3]})
		default:
			stop("cannot read: " + line)
		}
	}
	return changes, accepted
}

// find returns the protections in one file.
func find(path string) (changes []change) {
	source, err := os.ReadFile(path)
	if err != nil {
		stop(err.Error())
	}
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, source, 0)
	if err != nil {
		stop(err.Error())
	}
	at := func(p token.Pos) int { return files.Position(p).Offset }
	for _, d := range file.Decls {
		f, ok := d.(*ast.FuncDecl)
		if !ok || f.Body == nil {
			continue
		}
		add := func(e ast.Expr, always string) {
			from, to := at(e.Pos()), at(e.End())
			old := string(source[from:to])
			changes = append(changes, change{path + " " + f.Name.Name + ": " + strings.Join(strings.Fields(old), " "), path, from, to, always, "", ""})
		}
		parts := func(e ast.Expr, op token.Token, always string) {
			all := split(e, op)
			for _, p := range all {
				add(p, always)
			}
		}
		ast.Inspect(f.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.IfStmt:
				if refuses(n.Body.List) {
					if len(split(n.Cond, token.LOR)) > 1 {
						parts(n.Cond, token.LOR, "ucgRefuse(%d, ")
					} else {
						add(n.Cond, "ucgRefuse(%d, ")
					}
				}
			case *ast.SwitchStmt:
				if n.Tag != nil {
					break
				}
				for _, s := range n.Body.List {
					if c := s.(*ast.CaseClause); refuses(c.Body) {
						for _, e := range c.List {
							parts(e, token.LOR, "ucgRefuse(%d, ")
						}
					}
				}
			case *ast.ReturnStmt:
				for _, r := range n.Results {
					if len(split(r, token.LAND)) > 1 {
						parts(r, token.LAND, "ucgAllow(%d, ")
					}
				}
			}
			return true
		})
	}
	return changes
}

func split(e ast.Expr, op token.Token) []ast.Expr {
	switch x := e.(type) {
	case *ast.ParenExpr:
		if len(split(x.X, op)) > 1 {
			return split(x.X, op)
		}
	case *ast.BinaryExpr:
		if x.Op == op {
			return append(split(x.X, op), split(x.Y, op)...)
		}
	}
	return []ast.Expr{e}
}

// answers are the functions that refuse a request without leaving the function.
var answers = map[string]bool{"fail": true, "refuse": true, "refused": true, "unavailable": true, "notNow": true, "noSignIn": true, "notSignedIn": true, "show": true}

// refuses reports whether a block leaves the function or the round of a loop, or
// ends with an answer that refuses.
func refuses(list []ast.Stmt) bool {
	if len(list) == 0 {
		return false
	}
	switch s := list[len(list)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return s.Tok == token.CONTINUE || s.Tok == token.BREAK
	case *ast.ExprStmt:
		if c, ok := s.X.(*ast.CallExpr); ok {
			switch f := c.Fun.(type) {
			case *ast.Ident:
				return answers[f.Name]
			case *ast.SelectorExpr:
				return answers[f.Sel.Name]
			}
		}
	}
	return false
}
