package main

// Home secrets: credentials that live in the home directory rather than in a
// project — SSH and GPG private keys, cloud and CLI tokens, the keychain,
// browser and messenger data — and the commands and environment variables that
// print them.
//
// Secret material is closed, the configs beside it are not: ~/.ssh/config,
// ~/.aws/config and ~/.gnupg/gpg.conf stay open, so asking the agent to edit
// dotfiles keeps working. Where a tool keeps its token in a file of its own
// (~/.config/glab-cli, ~/.config/github-copilot) the whole directory is closed.
//
// Paths are checked the way the file system would see them: `~`, `$HOME`,
// variables assigned earlier in the same command, the directory the command
// has `cd`d into by then, symlinks and unquoted globs are all resolved before
// the catalogue is consulted. Commands that read a whole tree — `rg`,
// `grep -r`, `tar`, `cp -r`, `find -exec` — are refused on any directory above
// a secret, since they read it without naming it.
//
// A credential command or a secret variable is refused when its value would
// reach the agent: printed, written to a file, or passed through a filter that
// prints it. Handing it to another command — `NPM_TOKEN=$(gh auth token) yarn`,
// `curl -H "Authorization: Bearer $(gcloud auth print-access-token)"`,
// `aws ecr get-login-password | docker login --password-stdin` — uses the
// secret without reading it, and passes. Where such a command may send it is
// a question about exfiltration, not about reading.
//
// What a plain reading of the command cannot see still passes: a path decoded
// or assembled at run time, a script that opens the file itself. Closing that
// takes an OS sandbox, not a hook.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// homeRule names one secret location under the home directory. The path is
// relative to home and lower case — APFS is case-insensitive — and a segment
// may be a shell pattern.
type homeRule struct {
	path string
	dir  bool
	// open reports whether an entry below a directory rule is not secret;
	// rest is its path below the directory.
	open func(rest string) bool
}

var homeRules = []homeRule{
	{path: ".ssh", dir: true, open: sshOpen},
	{path: ".gnupg", dir: true, open: gnupgOpen},
	{path: ".aws/credentials"},
	{path: ".aws/sso/cache", dir: true},
	{path: ".aws/cli/cache", dir: true},
	{path: ".netrc"},
	{path: ".git-credentials"},
	{path: ".npmrc"},
	{path: ".yarnrc.yml"},
	{path: ".pypirc"},
	{path: ".docker/config.json"},
	{path: ".cargo/credentials"},
	{path: ".cargo/credentials.toml"},
	{path: ".terraform.d/credentials.tfrc.json"},
	{path: ".m2/settings-security.xml"},
	{path: ".codex/auth.json"},
	{path: ".gemini/oauth_creds.json"},
	{path: ".wrangler/config", dir: true},
	{path: ".appstoreconnect/private_keys", dir: true},
	{path: ".private_keys", dir: true},
	{path: ".fastlane/spaceship", dir: true},
	{path: ".config/sops", dir: true},
	{path: ".config/gcloud/credentials.db"},
	{path: ".config/gcloud/access_tokens.db"},
	{path: ".config/gcloud/application_default_credentials.json"},
	{path: ".config/gcloud/legacy_credentials", dir: true},
	{path: ".config/gcloud/logs", dir: true},
	{path: ".config/op", dir: true},
	{path: ".config/1password", dir: true},
	{path: ".config/anthropic/credentials", dir: true},
	{path: ".config/github-copilot", dir: true},
	{path: ".config/glab-cli", dir: true},
	{path: ".config/context7", dir: true},
	{path: ".config/sanity", dir: true},
	{path: ".config/gcx/config.yaml*"},
	{path: ".config/ralphex", dir: true},
	{path: ".config/mcp-gdrive", dir: true},
	{path: ".config/agterm-remote/push", dir: true},
	{path: ".config/jared/*.session"},
	{path: "library/keychains", dir: true},
	{path: "library/cookies", dir: true},
	{path: "library/messages", dir: true},
	{path: "library/mail", dir: true},
	{path: "library/safari", dir: true},
	{path: "library/preferences/.wrangler/config", dir: true},
	{path: "library/group containers/*.ru.keepcoder.telegram*", dir: true},
	{path: "library/group containers/*.com.1password*", dir: true},
	{path: "library/application support/telegram*", dir: true},
	{path: "library/application support/google/chrome", dir: true},
	{path: "library/application support/arc", dir: true},
	{path: "library/application support/firefox", dir: true},
	{path: "library/application support/bravesoftware", dir: true},
	{path: "library/application support/microsoft edge", dir: true},
	{path: "library/application support/chromium", dir: true},
	{path: "library/application support/vivaldi", dir: true},
}

// sshOpen: everything in ~/.ssh is a key unless it is a config, a host list or
// a public key. Key files are named freely (hcloud, vdsina, csb), so the
// directory is closed by default.
func sshOpen(rest string) bool {
	first, _, _ := strings.Cut(rest, "/")
	return first == "config" || first == "config.d" ||
		strings.Contains(first, "known_hosts") || strings.HasSuffix(first, ".pub")
}

// gnupgOpen: the configs and the public keyring.
func gnupgOpen(rest string) bool {
	return !strings.Contains(rest, "/") && (strings.HasSuffix(rest, ".conf") ||
		rest == "pubring.kbx" || rest == "pubring.kbx~" || rest == "pubring.gpg" ||
		rest == "trustdb.gpg" || rest == "sshcontrol")
}

// relation is where a path stands against the catalogue, weakest first.
type relation int

const (
	unrelated relation = iota
	above              // a directory above a secret location, home included
	atDir              // a secret directory itself: naming it is not reading it
	inside             // a secret, or an entry of a secret directory
)

func hasGlob(s string) bool { return strings.ContainsAny(s, "*?[") }

// segMatch matches a catalogue segment against a path segment. With glob set
// the path segment is a shell pattern, which — as in the shell — does not
// match a leading dot unless it starts with one.
func segMatch(rule, seg string, glob bool) bool {
	if ok, _ := filepath.Match(rule, seg); ok {
		return true
	}
	if !glob || !hasGlob(seg) {
		return false
	}
	if strings.HasPrefix(rule, ".") && !strings.HasPrefix(seg, ".") {
		return false
	}
	ok, _ := filepath.Match(seg, rule)
	return ok
}

// classify places a home-relative, lower-case path ("" for home itself)
// against the catalogue.
func classify(rel string, glob bool) relation {
	var segs []string
	if rel != "" {
		segs = strings.Split(rel, "/")
	}
	if glob {
		for i, s := range segs {
			if strings.Contains(s, "**") {
				return classifyDeep(segs[:i], segs[len(segs)-1])
			}
		}
	}
	best := unrelated
	for _, r := range homeRules {
		rs := strings.Split(r.path, "/")
		n := min(len(segs), len(rs))
		ok := true
		for i := 0; i < n && ok; i++ {
			ok = segMatch(rs[i], segs[i], glob)
		}
		if !ok {
			continue
		}
		switch {
		case len(segs) < len(rs):
			best = max(best, above)
		case len(segs) == len(rs) && r.dir:
			best = max(best, atDir)
		case len(segs) == len(rs):
			return inside
		case r.dir && (r.open == nil || !r.open(strings.Join(segs[len(rs):], "/"))):
			return inside
		}
	}
	return best
}

// classifyDeep judges a zsh recursive glob, prefix/**/last: it reaches a
// secret when the prefix is at or above one and last could name one.
// `~/**/*.jar` does not; `~/.config/**/*.json` does.
func classifyDeep(prefix []string, last string) relation {
	r := classify(strings.Join(prefix, "/"), true)
	switch {
	case r == unrelated:
		return unrelated
	case r >= atDir, strings.Trim(last, "*") == "":
		return inside
	}
	for _, rule := range homeRules {
		base := rule.path[strings.LastIndex(rule.path, "/")+1:]
		if segMatch(base, last, true) {
			return inside
		}
	}
	return above
}

// homeCheck holds what one decision needs to resolve paths.
type homeCheck struct {
	home  string
	homes []string // home, and home with symlinks resolved
	cwd   string
	vars  map[string]string // assignments made by the command itself
	memo  map[relKey]relation
}

type relKey struct {
	path, base string
	glob       bool
}

func newHomeCheck(home, cwd string) *homeCheck {
	c := &homeCheck{home: home, cwd: cwd, vars: map[string]string{}, memo: map[relKey]relation{}}
	c.homes = []string{strings.ToLower(filepath.Clean(home))}
	if r, err := filepath.EvalSymlinks(home); err == nil && !strings.EqualFold(r, home) {
		c.homes = append(c.homes, strings.ToLower(r))
	}
	return c
}

var varRef = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)

// expand resolves `~`, `~user`, `$HOME` and other variables in a path as the
// shell would. A variable it knows nothing about is left as written.
func (c *homeCheck) expand(p string) string {
	switch {
	case p == "~":
		p = c.home
	case strings.HasPrefix(p, "~/"):
		p = c.home + p[1:]
	case strings.HasPrefix(p, "~"+filepath.Base(c.home)):
		p = c.home + p[1+len(filepath.Base(c.home)):]
	}
	if !strings.Contains(p, "$") {
		return p
	}
	return varRef.ReplaceAllStringFunc(p, func(m string) string {
		name := varRef.FindStringSubmatch(m)[1]
		if name == "HOME" {
			return c.home
		}
		if v, ok := c.vars[name]; ok {
			return v
		}
		if v, ok := os.LookupEnv(name); ok && v != "" {
			return v
		}
		return m
	})
}

// resolveExisting follows symlinks through the longest part of the path that
// exists, and keeps the rest as written.
func resolveExisting(p string) string {
	rest := ""
	for q := p; ; {
		if r, err := filepath.EvalSymlinks(q); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(q)
		if parent == q {
			return p
		}
		rest = filepath.Join(filepath.Base(q), rest)
		q = parent
	}
}

// shellGlob expands a pattern on disk as the shell would: a segment that does
// not start with a dot does not match dotfiles.
func shellGlob(pattern string) []string {
	matches, _ := filepath.Glob(pattern)
	psegs := strings.Split(pattern, "/")
	var out []string
	for _, m := range matches {
		msegs := strings.Split(m, "/")
		hidden := false
		for i := 0; i < len(psegs) && i < len(msegs) && !hidden; i++ {
			hidden = hasGlob(psegs[i]) && strings.HasPrefix(msegs[i], ".") && !strings.HasPrefix(psegs[i], ".")
		}
		if !hidden {
			out = append(out, m)
		}
		if len(out) == 256 {
			break
		}
	}
	return out
}

// homeRel returns an absolute path relative to home, lower case.
func (c *homeCheck) homeRel(abs string) (string, bool) {
	a := strings.ToLower(abs)
	for _, h := range c.homes {
		if a == h {
			return "", true
		}
		if strings.HasPrefix(a, h+"/") {
			return a[len(h)+1:], true
		}
	}
	return "", false
}

// relationOf returns the strongest relation of a path, taken relative to base
// unless absolute, both as written and with symlinks resolved. With glob set
// the path is an unquoted shell pattern: braces are expanded, and a glob is
// expanded on disk when it matches anything and judged as a pattern when it
// does not.
func (c *homeCheck) relationOf(p, base string, glob bool) relation {
	key := relKey{p, base, glob}
	if r, ok := c.memo[key]; ok {
		return r
	}
	r := c.relationOfUncached(p, base, glob)
	c.memo[key] = r
	return r
}

func (c *homeCheck) relationOfUncached(p, base string, glob bool) relation {
	if isBareName(p) && !(glob && strings.ContainsAny(p, "*?[{")) {
		abs := filepath.Join(base, p)
		if _, err := os.Lstat(abs); err != nil {
			return unrelated
		}
		return c.pathRelation(abs, false)
	}
	p = c.expand(p)
	if p == "" {
		return unrelated
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	// A name only known at run time — `~/.ssh/$(…)`, `~/.ssh/$KEY` — reaches
	// into whatever directory it follows.
	if i := strings.IndexAny(p, opaque+"$"); i >= 0 {
		dir := p[:i]
		if strings.HasSuffix(dir, "/") && c.pathRelation(filepath.Clean(dir), false) >= atDir {
			return inside
		}
		return unrelated
	}
	p = filepath.Clean(p)
	alts := []string{p}
	if glob {
		alts = expandBraces(p)
	}
	best := unrelated
	for _, alt := range alts {
		if glob && hasGlob(alt) && !strings.Contains(alt, "**") {
			if matches := shellGlob(alt); len(matches) > 0 {
				for _, m := range matches {
					best = max(best, c.pathRelation(m, false))
				}
				continue
			}
		}
		best = max(best, c.pathRelation(alt, glob && hasGlob(alt)))
	}
	return best
}

func (c *homeCheck) pathRelation(abs string, glob bool) relation {
	best := unrelated
	if rel, ok := c.homeRel(abs); ok {
		best = classify(rel, glob)
	}
	if best == inside || glob {
		return best
	}
	if real := resolveExisting(abs); real != abs {
		if rel, ok := c.homeRel(real); ok {
			best = max(best, classify(rel, false))
		}
	}
	return best
}

// pathPieces splits a word into the paths it may hold: `--key=~/.ssh/id`,
// `open('/Users/me/.netrc')`, `-v ~/.aws:/root/.aws`, `-d @~/.netrc`.
func pathPieces(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || strings.ContainsRune(`'"=,;:()|&<>@`+"`", r)
	})
}

// isBareName is a piece with no directory and no leading dot or tilde — a word
// like `status`, `config` or `deploy.pem`. Most such words are not paths at
// all, so one only counts when it names a file that exists.
func isBareName(p string) bool {
	return !strings.ContainsAny(p, "/$"+opaque) && !strings.HasPrefix(p, ".") && !strings.HasPrefix(p, "~")
}

// wordGlob reports whether a word has unquoted glob or brace characters, the
// only ones the shell expands. `"count(*)"` and `'s/.*//'` are text.
func wordGlob(w *syntax.Word) bool {
	for _, p := range w.Parts {
		if lit, ok := p.(*syntax.Lit); ok && strings.ContainsAny(lit.Value, "*?[{") {
			return true
		}
	}
	return false
}

// shellHomeSecrets returns what a shell command reads of the home secrets:
// secret paths it names, trees above a secret it walks, credentials and secret
// variables whose values it prints.
func shellHomeSecrets(cmd, cwd, home string) []string {
	return newHomeCheck(home, cwd).shell(cmd, cwd, 0)
}

type cdEvent struct {
	offset uint
	dir    string
}

func (c *homeCheck) shell(cmd, cwd string, depth int) []string {
	f, err := parseShell(cmd)
	if err != nil {
		// Unparsed: every piece of text, read literally, against cwd and home.
		var hits []string
		for _, p := range pathPieces(cmd) {
			if !isBareName(p) && (c.relationOf(p, cwd, false) == inside || c.relationOf(p, c.home, false) == inside) {
				hits = append(hits, p)
			}
		}
		return hits
	}

	c.collectVars(f)
	fl := newFlow(f)
	exempt := listingWords(f)
	for w := range proseWords(f) {
		exempt[w] = true
	}

	// Relative paths are taken from the directory the command is in at that
	// point: the working directory, then wherever the last cd before it went.
	var cds []cdEvent
	baseAt := func(n syntax.Node) string {
		dir := cwd
		for _, e := range cds {
			if e.offset <= n.Pos().Offset() {
				dir = e.dir
			}
		}
		return dir
	}
	// -C / --directory gives one command a directory of its own.
	callDir := map[*syntax.Word]string{}

	var hits []string
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				break
			}
			raw := callArgs(n)
			base := baseAt(n)
			if label := envDump(raw); label != "" && fl.prints(n, true) {
				hits = append(hits, label)
			}
			args := unwrap(raw)
			if len(args) == 0 {
				break
			}
			bases := []string{base}
			if name := commandName(args[0]); name == "cd" || name == "pushd" {
				for _, w := range n.Args[1:] {
					exempt[w] = true
				}
				if dir, ok := c.cdTarget(args, base); ok {
					cds = append(cds, cdEvent{n.End().Offset(), dir})
				}
			}
			if d, ok := dirFlag(args); ok {
				if dir, ok := c.dirFrom(d, base); ok {
					bases = append(bases, dir)
					for _, w := range n.Args {
						callDir[w] = dir
					}
				}
			}
			if label := credentialCommand(args); label != "" && fl.prints(n, false) {
				hits = append(hits, label)
			}
			for _, op := range treeOperands(args) {
				for _, b := range bases {
					if c.relationOf(op, b, true) != unrelated {
						hits = append(hits, commandName(args[0])+" "+op)
						break
					}
				}
			}
			if script, ok := innerScript(args); ok && depth < 3 {
				hits = append(hits, c.shell(script, base, depth+1)...)
			}
		case *syntax.DeclClause:
			if label := declDump(n); label != "" && fl.prints(n, true) {
				hits = append(hits, label)
			}
		case *syntax.Word:
			if exempt[n] {
				return true
			}
			glob := wordGlob(n)
			bases := []string{baseAt(n)}
			if d, ok := callDir[n]; ok {
				bases = append(bases, d)
			}
			for _, p := range pathPieces(wordText(n)) {
				if strings.HasPrefix(p, "-") {
					continue
				}
				for _, b := range bases {
					if c.relationOf(p, b, glob) == inside {
						hits = append(hits, p)
						break
					}
				}
			}
		}
		return true
	})
	// Secret variables last: by now the walk has marked the variables that
	// hold a credential the command captured.
	return append(hits, fl.secretParams(f)...)
}

// messageFlags take prose — a commit message, a PR body — in git and gh.
var messageFlags = map[string]bool{
	"-m": true, "--message": true, "-b": true, "--body": true, "-t": true, "--title": true, "--notes": true,
}

// proseWords returns words that are text written somewhere, not paths opened:
// the body of a here-document that cat or tee writes to a file, and commit
// messages and PR bodies given to git and gh. A path named in them —
// "deny reads of ~/.config/**" — is not read. Expansions inside them are still
// checked: a secret variable written into a file is still written out.
func proseWords(f *syntax.File) map[*syntax.Word]bool {
	out := map[*syntax.Word]bool{}
	syntax.Walk(f, func(n syntax.Node) bool {
		st, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		raw := callArgs(call)
		args := unwrap(raw)
		if len(args) == 0 {
			return true
		}
		switch commandName(args[0]) {
		case "cat", "tee":
			for _, r := range st.Redirs {
				if r.Hdoc != nil {
					if _, toFile := outputFile(st); toFile || commandName(args[0]) == "tee" {
						out[r.Hdoc] = true
					}
				}
			}
		case "git", "gh":
			for i, a := range raw {
				name, _, inline := strings.Cut(a, "=")
				switch {
				case messageFlags[a] && i+1 < len(call.Args):
					out[call.Args[i+1]] = true
				case inline && messageFlags[name]:
					out[call.Args[i]] = true
				}
			}
		}
		return true
	})
	return out
}

// collectVars records the literal assignments a command makes, so that
// `D=~/.ssh; cat $D/id_ed25519` reads as what it is.
func (c *homeCheck) collectVars(f *syntax.File) {
	syntax.Walk(f, func(n syntax.Node) bool {
		if a, ok := n.(*syntax.Assign); ok && a.Name != nil && a.Value != nil {
			if v := wordText(a.Value); !strings.Contains(v, opaque) {
				c.vars[a.Name.Value] = c.expand(v)
			}
		}
		return true
	})
}

// dirFrom resolves a directory a command names, relative to base.
func (c *homeCheck) dirFrom(target, base string) (string, bool) {
	target = c.expand(target)
	if target == "" || strings.ContainsAny(target, opaque+"$") {
		return "", false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(base, target)
	}
	return filepath.Clean(target), true
}

// cdTarget returns where cd or pushd goes. `cd -` goes back to a directory the
// command does not show.
func (c *homeCheck) cdTarget(args []string, base string) (string, bool) {
	if len(args) == 1 {
		return c.home, true
	}
	ops := positionals(args[1:])
	if len(ops) == 0 {
		return "", false
	}
	return c.dirFrom(ops[0], base)
}

// dirFlag returns the -C / --directory a command is given: tar, git, make.
func dirFlag(args []string) (string, bool) {
	for i, a := range args {
		switch {
		case (a == "-C" || a == "--directory") && i+1 < len(args):
			return args[i+1], true
		case strings.HasPrefix(a, "--directory="):
			return strings.TrimPrefix(a, "--directory="), true
		}
	}
	return "", false
}

// shortFlag reports whether a word is a cluster of short flags that includes
// one of letters: `-rn` has r.
func shortFlag(a, letters string) bool {
	return len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a[1:], letters)
}

func anyArg(args []string, pred func(string) bool) bool {
	for _, a := range args {
		if pred(a) {
			return true
		}
	}
	return false
}

// operands returns the words that are neither flags nor remote paths.
func operands(args []string) []string {
	var ops []string
	for _, a := range args {
		if a == "-" || strings.HasPrefix(a, "-") || strings.Contains(a, "://") {
			continue
		}
		if i := strings.IndexByte(a, ':'); i > 0 && !strings.Contains(a[:i], "/") {
			continue // host:path
		}
		ops = append(ops, a)
	}
	return ops
}

// treeOperands returns the directories a command reads whole, if it is one
// that does: a recursive search, an archive or a recursive copy. A recursive
// search with no path walks the working directory.
func treeOperands(args []string) []string {
	name, rest := commandName(args[0]), args[1:]
	orDot := func(p []string) []string {
		if len(p) == 0 {
			return []string{"."}
		}
		return p
	}
	switch name {
	case "rg", "ag", "ack":
		return orDot(searchPaths(name, rest))
	case "grep", "egrep", "fgrep", "ugrep", "ug":
		if anyArg(rest, func(a string) bool {
			return shortFlag(a, "rR") || a == "--recursive" || a == "--dereference-recursive" ||
				a == "--directories=recurse"
		}) {
			return orDot(searchPaths(name, rest))
		}
	case "find", "bfs":
		if anyArg(rest, func(a string) bool {
			return a == "-exec" || a == "-execdir" || a == "-ok" || a == "-okdir"
		}) {
			return orDot(findPaths(rest))
		}
	case "tar", "bsdtar", "gtar", "zip", "7z", "7za", "ditto", "rsync", "scp", "rclone":
		return operands(rest)
	case "cp":
		if anyArg(rest, func(a string) bool { return shortFlag(a, "rRa") || a == "--recursive" || a == "--archive" }) {
			return operands(rest)
		}
	}
	return nil
}

// innerScript returns the script a shell is handed to run: `bash -c '…'`,
// `zsh -lc '…'`, `eval …`.
func innerScript(args []string) (string, bool) {
	switch commandName(args[0]) {
	case "sh", "bash", "zsh", "dash", "ksh":
		for i, a := range args[1:] {
			if shortFlag(a, "c") && i+2 < len(args) {
				return args[i+2], true
			}
		}
	case "eval":
		return strings.Join(args[1:], " "), len(args) > 1
	}
	return "", false
}

func positionals(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

func hasSeq(words []string, seq ...string) bool {
	for i := 0; i+len(seq) <= len(words); i++ {
		match := true
		for j, s := range seq {
			match = match && words[i+j] == s
		}
		if match {
			return true
		}
	}
	return false
}

// securityValueFlags are the options of `security find-*-password` that take a
// value, so a w or g inside their value is not a flag.
const securityValueFlags = "acCdDGjlprPsSt"

// securityPrints reports whether `security find-*-password` was asked to print
// the password (-w, -g), reading short-flag clusters like `-gs name`.
func securityPrints(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		for k := 1; k < len(a); k++ {
			switch {
			case a[k] == 'w' || a[k] == 'g':
				return true
			case strings.IndexByte(securityValueFlags, a[k]) >= 0:
				if k == len(a)-1 {
					i++ // the value is the next word
				}
				k = len(a)
			}
		}
	}
	return false
}

// credentialCommand returns a label when a command outputs a credential.
func credentialCommand(args []string) string {
	name := commandName(args[0])
	pos := positionals(args[1:])
	first := ""
	if len(pos) > 0 {
		first = pos[0]
	}
	switch {
	case name == "security":
		after := args[1:]
		for i, a := range after {
			if a == first {
				after = after[i+1:]
				break
			}
		}
		switch first {
		case "find-generic-password", "find-internet-password":
			if securityPrints(after) {
				return "security " + first + " -w"
			}
		case "dump-keychain":
			if anyArg(after, func(a string) bool { return shortFlag(a, "d") }) {
				return "security dump-keychain -d"
			}
		case "export":
			return "security export"
		}
	case name == "gh":
		if hasSeq(pos, "auth", "token") {
			return "gh auth token"
		}
		if hasSeq(pos, "auth", "status") && anyArg(args, func(a string) bool { return a == "-t" || a == "--show-token" }) {
			return "gh auth status --show-token"
		}
	case name == "gcloud":
		for _, p := range pos {
			if p == "print-access-token" || p == "print-identity-token" || p == "config-helper" {
				return "gcloud " + p
			}
		}
	case name == "aws":
		switch {
		case hasSeq(pos, "configure", "export-credentials"):
			return "aws configure export-credentials"
		case hasSeq(pos, "configure", "get") && len(pos) > 2 && secretName.MatchString(pos[2]):
			return "aws configure get " + pos[2]
		case anyArg(pos, func(p string) bool { return p == "get-login-password" || p == "get-authorization-token" }):
			return "aws " + strings.Join(pos[:min(2, len(pos))], " ")
		}
	case name == "op":
		switch {
		case first == "read" || first == "inject" || first == "run":
			return "op " + first
		case hasSeq(pos, "item", "get") || hasSeq(pos, "document", "get"):
			return "op " + pos[0] + " get"
		}
	case name == "git":
		if hasSeq(pos, "credential", "fill") || hasSeq(pos, "credential", "get") {
			return "git credential fill"
		}
		for i, p := range pos {
			if strings.HasPrefix(p, "credential-") && i+1 < len(pos) && pos[i+1] == "get" {
				return "git " + p + " get"
			}
		}
	case strings.HasPrefix(name, "git-credential-") || strings.HasPrefix(name, "docker-credential-"):
		if first == "get" {
			return name + " get"
		}
	case name == "kubectl":
		if hasSeq(pos, "config", "view") && anyArg(args, func(a string) bool { return a == "--raw" || a == "--raw=true" }) {
			return "kubectl config view --raw"
		}
	case name == "chezmoi":
		if first == "cat" || first == "execute-template" {
			return "chezmoi " + first
		}
	case name == "npm" || name == "yarn" || name == "pnpm":
		if hasSeq(pos, "config", "get") && len(pos) > 2 && secretName.MatchString(pos[2]) {
			return name + " config get " + pos[2]
		}
	case name == "printenv":
		for _, p := range pos {
			if isSecretVar(p) {
				return "printenv " + p
			}
		}
	}
	return ""
}

// envDump returns a label when a command prints the whole environment, which
// holds tokens: bare `env`, `sudo env`, `printenv`, `set`. export and declare
// are parsed as declarations; see declDump.
func envDump(raw []string) string {
	name := commandName(raw[0])
	if (name == "command" || name == "builtin") && len(raw) > 1 && strings.HasPrefix(raw[1], "-") {
		return "" // command -v env: a lookup
	}
	args := unwrap(raw)
	if len(args) == 0 {
		// A wrapper with nothing to run: bare `env` prints the environment.
		for _, a := range raw {
			if commandName(a) == "env" {
				return "env"
			}
		}
		return ""
	}
	switch commandName(args[0]) {
	case "printenv":
		if len(positionals(args[1:])) == 0 {
			return "printenv"
		}
	case "set":
		if len(args) == 1 {
			return "set"
		}
	}
	return ""
}

// declDump returns a label when export, declare or typeset is given no names,
// which prints every variable: `export`, `export -p`, `declare -x`.
func declDump(d *syntax.DeclClause) string {
	for _, a := range d.Args {
		if !a.Naked || a.Value == nil {
			return ""
		}
		v := wordText(a.Value)
		if !strings.HasPrefix(v, "-") || v == "-f" || v == "-F" {
			return ""
		}
	}
	switch d.Variant.Value {
	case "export", "declare", "typeset":
		return d.Variant.Value
	}
	return ""
}

// secretName matches the name of a variable or setting that holds a secret.
var secretName = regexp.MustCompile(`(?i)(token|secret|passw|passphrase|api_?key|access_?key|private_?key|_auth)`)

// notSecretSuffix marks variables that name where a secret is, not the secret:
// SSH_AUTH_SOCK, GOOGLE_APPLICATION_CREDENTIALS, NPM_TOKEN_FILE.
var notSecretSuffix = regexp.MustCompile(`(?i)(_sock|_path|_file|_dir|_url|_host|_id)$`)

func isSecretVar(name string) bool {
	return secretName.MatchString(name) && !notSecretSuffix.MatchString(name)
}

// flow follows where a value goes: to the agent, or into another command.
type flow struct {
	file    *syntax.File
	parent  map[syntax.Node]syntax.Node
	locals  map[string]bool // variables the command assigns itself
	tainted map[string]bool // variables that hold a credential it captured
	tests   map[*syntax.ParamExp]bool
}

func newFlow(f *syntax.File) *flow {
	fl := &flow{file: f, parent: map[syntax.Node]syntax.Node{}, locals: map[string]bool{},
		tainted: map[string]bool{}, tests: testParams(f)}
	var stack []syntax.Node
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if len(stack) > 0 {
			fl.parent[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		if a, ok := n.(*syntax.Assign); ok && a.Name != nil && !a.Naked {
			fl.locals[a.Name.Value] = true
		}
		return true
	})
	return fl
}

// passthrough commands forward what they read to their output, so a value
// piped into them still reaches the agent.
var passthrough = map[string]bool{
	"cat": true, "head": true, "tail": true, "grep": true, "egrep": true, "fgrep": true,
	"rg": true, "ugrep": true, "ug": true, "sed": true, "awk": true, "gawk": true, "tr": true,
	"cut": true, "base64": true, "xxd": true, "od": true, "hexdump": true, "strings": true,
	"jq": true, "yq": true, "tee": true, "sort": true, "uniq": true, "fold": true, "rev": true,
	"column": true, "less": true, "more": true, "pbcopy": true, "iconv": true, "openssl": true,
	"nl": true, "paste": true, "fmt": true, "echo": true, "printf": true, "xargs": true,
	"node": true, "perl": true, "ruby": true, "sh": true, "bash": true, "zsh": true,
}

// printers are commands whose output carries their arguments: a value handed
// to one is as good as printed, unless their own output is consumed.
var printers = map[string]bool{
	"echo": true, "printf": true, "print": true, "printenv": true, "cat": true, "tee": true,
	"sed": true, "awk": true, "gawk": true, "jq": true, "yq": true, "node": true, "perl": true,
	"ruby": true, "php": true, "deno": true, "bun": true, "osascript": true, "sh": true,
	"bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
}

func isPython(name string) bool { return strings.HasPrefix(name, "python") }

// consumes reports whether a later pipeline stage swallows the value instead
// of passing it on: a command that is not a filter (docker login
// --password-stdin), a count, or — for an environment dump, whose values are
// what is secret — a filter that keeps only the names.
func consumes(st *syntax.Stmt, env bool) bool {
	c, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Args) == 0 {
		return false
	}
	args := unwrap(callArgs(c))
	if len(args) == 0 {
		return false
	}
	name, rest := commandName(args[0]), args[1:]
	switch name {
	case "wc":
		return true
	case "grep", "egrep", "fgrep", "rg", "ugrep", "ug":
		return anyArg(rest, func(a string) bool {
			return shortFlag(a, "clLq") || a == "--count" || a == "--quiet" || a == "--files-with-matches" ||
				env && (shortFlag(a, "o") || a == "--only-matching")
		})
	case "cut":
		return env && anyArg(rest, func(a string) bool { return a == "-d=" || a == "-d" }) &&
			anyArg(rest, func(a string) bool { return a == "-f1" || a == "1" })
	case "sed":
		return env && anyArg(rest, func(a string) bool { return strings.Contains(a, "=.*") })
	}
	return !passthrough[name] && !isPython(name)
}

// outputFile returns where a statement's standard output is redirected.
func outputFile(st *syntax.Stmt) (string, bool) {
	for _, r := range st.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut,
			syntax.RdrAllClob, syntax.AppAllClob:
			if r.N == nil || r.N.Value == "1" {
				return wordText(r.Word), true
			}
		}
	}
	return "", false
}

// prints reports whether the output of a command — a CallExpr or DeclClause —
// reaches the agent: shown, written to a file, or handed to something that
// prints it.
func (fl *flow) prints(cmd syntax.Node, env bool) bool {
	s, ok := fl.parent[cmd].(*syntax.Stmt)
	if !ok {
		return true
	}
	top, last := s, s
	var pipe *syntax.BinaryCmd
	for {
		b, ok := fl.parent[top].(*syntax.BinaryCmd)
		if !ok || (b.Op != syntax.Pipe && b.Op != syntax.PipeAll) {
			break
		}
		pipe = b
		up, ok := fl.parent[b].(*syntax.Stmt)
		if !ok {
			break
		}
		top = up
	}
	if pipe != nil {
		stages := pipeStages(pipe)
		i := len(stages)
		for k, st := range stages {
			if st == s {
				i = k
			}
		}
		for _, st := range stages[min(i+1, len(stages)):] {
			if consumes(st, env) {
				return false
			}
		}
		last = stages[len(stages)-1]
	}
	if target, ok := outputFile(last); ok {
		return target != "/dev/null"
	}
	for n := syntax.Node(top); ; {
		switch p := fl.parent[n].(type) {
		case nil, *syntax.File:
			return true
		case *syntax.ProcSubst:
			return false
		case *syntax.CmdSubst:
			return fl.valuePrints(p)
		default:
			n = p
		}
	}
}

// valuePrints reports whether the value of an expansion — $(…) or $NAME —
// reaches the agent. Assigned to a variable, it taints the variable; handed to
// a command as an argument, it reaches the agent only if that command prints
// it; in a here-document it is written out.
func (fl *flow) valuePrints(n syntax.Node) bool {
	var w *syntax.Word
	var owner syntax.Node
climb:
	for cur := n; ; {
		switch p := fl.parent[cur].(type) {
		case *syntax.Word:
			w, cur = p, p
		case *syntax.DblQuoted, *syntax.ParamExp, *syntax.ArrayElem, *syntax.ArrayExpr:
			cur = p
		default:
			owner = p
			break climb
		}
	}
	switch o := owner.(type) {
	case *syntax.Assign:
		if o.Name != nil {
			fl.tainted[o.Name.Value] = true
		}
		return false
	case *syntax.CallExpr:
		if len(o.Args) > 0 && o.Args[0] == w {
			return true // run as a command, it ends up in the error message
		}
		args := unwrap(callArgs(o))
		if len(args) == 0 {
			return true
		}
		if name := commandName(args[0]); printers[name] || isPython(name) {
			return fl.prints(o, false)
		}
		return false
	case *syntax.Redirect:
		return o.Hdoc == w || o.Op == syntax.WordHdoc
	case *syntax.UnaryTest, *syntax.BinaryTest, *syntax.ParenTest, *syntax.TestClause,
		*syntax.ArithmExp, *syntax.ArithmCmd, *syntax.BinaryArithm, *syntax.UnaryArithm:
		return false
	}
	return true
}

// secretParams returns the secret variables whose values the command prints:
// ones whose name says they hold a secret and that the command does not set
// itself, and ones it filled from a credential. Taint spreads through
// assignments, so this runs until it settles.
func (fl *flow) secretParams(f *syntax.File) []string {
	var hits []string
	done := map[*syntax.ParamExp]bool{}
	for round := 0; round < 4; round++ {
		before := len(fl.tainted)
		syntax.Walk(f, func(n syntax.Node) bool {
			p, ok := n.(*syntax.ParamExp)
			if !ok || done[p] || fl.tests[p] {
				return true
			}
			name, ok := valueParam(p)
			if !ok || !(fl.tainted[name] || isSecretVar(name) && !fl.locals[name]) {
				return true
			}
			done[p] = true
			if fl.valuePrints(p) {
				hits = append(hits, "$"+name)
			}
			return true
		})
		if len(fl.tainted) == before {
			break
		}
	}
	return hits
}

// valueParam returns the variable an expansion yields the value of.
// `${#TOKEN}` and `${TOKEN:+set}` only say whether it is there.
func valueParam(p *syntax.ParamExp) (string, bool) {
	if p.Param == nil || p.Length || p.Excl {
		return "", false
	}
	if p.Exp != nil && (p.Exp.Op == syntax.AlternateUnset || p.Exp.Op == syntax.AlternateUnsetOrNull) {
		return "", false
	}
	return p.Param.Value, true
}

// testParams returns the expansions a test only compares: `[ -n "$TOKEN" ]`
// asks whether it is set, it does not print it. A command substitution inside
// a test is a command like any other.
func testParams(f *syntax.File) map[*syntax.ParamExp]bool {
	out := map[*syntax.ParamExp]bool{}
	collect := func(n syntax.Node) {
		syntax.Walk(n, func(m syntax.Node) bool {
			switch m := m.(type) {
			case *syntax.CmdSubst, *syntax.ProcSubst:
				return false
			case *syntax.ParamExp:
				out[m] = true
			}
			return true
		})
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.TestClause:
			collect(n)
		case *syntax.CallExpr:
			if len(n.Args) > 0 {
				if name := commandName(wordText(n.Args[0])); name == "test" || name == "[" {
					for _, w := range n.Args[1:] {
						collect(w)
					}
				}
			}
		}
		return true
	})
	return out
}

// fileHomeSecret reports whether a file tool's path is a home secret.
func fileHomeSecret(path, cwd, home string) bool {
	if path == "" {
		return false
	}
	return newHomeCheck(home, cwd).relationOf(path, cwd, false) == inside
}

// searchHomeSecret reports whether a Grep over path (the working directory
// when empty) would read a home secret.
func searchHomeSecret(path, cwd, home string) bool {
	if path == "" {
		path = cwd
	}
	return newHomeCheck(home, cwd).relationOf(path, cwd, false) != unrelated
}
