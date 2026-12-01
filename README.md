# nkt-cc-hooks

`PreToolUse` hooks for [Claude Code](https://claude.com/claude-code), in one small Go binary. Each
hook is a subcommand:

| hook | what it stops |
|---|---|
| [`wide-search`](#wide-search) | searches that sweep the whole disk or your home directory |
| [`secrets`](#secrets) | reading or writing `.env` files, sops age keys and the credentials in your home directory, whichever tool the agent uses |

Both run in a few milliseconds and read the hook payload on stdin. Shell commands are read with a
real shell parser, [mvdan.cc/sh](https://github.com/mvdan/sh) — the one behind `shfmt` — so quoting,
escapes, pipelines, keywords, assignments, redirects and command substitutions are taken apart the
way the shell would, not guessed at with regular expressions. Commands are parsed as bash, then as
zsh; replaying 44k real commands, only one (itself broken) defeated both.

## Install

Requires Go 1.26+ to build.

```sh
git clone https://github.com/nkt/nkt-cc-hooks
cd nkt-cc-hooks
go test ./...
go build -trimpath -ldflags="-s -w" -o ~/.claude/hooks/bin/nkt-cc-hooks .
```

Then register the hooks in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Grep|Glob|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/Users/you/.claude/hooks/bin/nkt-cc-hooks",
            "args": ["wide-search"],
            "statusMessage": "Checking search scope..."
          }
        ]
      },
      {
        "matcher": "Read|Edit|Write|NotebookEdit|Grep|Glob|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/Users/you/.claude/hooks/bin/nkt-cc-hooks",
            "args": ["secrets", "--allow", ".env.development"],
            "timeout": 10,
            "statusMessage": "Checking for secret files..."
          }
        ]
      }
    ]
  }
}
```

The path must be absolute — `~` is not expanded there. With `args`, Claude Code runs the binary
directly rather than through a shell. Per the Claude Code docs, a `Bash` matcher also covers the
shell commands Claude starts with the Monitor tool and the shell calls Code Mode makes from code.

## wide-search

`find / -iname "*.jar"` on a developer machine walks millions of inodes, takes tens of seconds, and
almost always answers a question that `find . -name "*.jar"` would have answered instantly. This hook
intercepts those calls before they run and tells the model what to do instead.

### What it blocks

Only three roots: `/`, your home directory, and the directory that holds all homes (`/Users`,
`/home`). Everything narrower is your business — a sibling repo, `~/projects`, `~/.gradle/caches`
and `/opt/homebrew` all pass through untouched.

It understands the tools that take a place to walk — `find`/`bfs`, `grep`/`egrep`/`fgrep`,
`ugrep`/`ug`, `rg`, `ag`, `fd`/`fdfind` — plus Claude Code's own `Grep` and `Glob` tools, including an
absolute `Glob` pattern like `/**/*.jar`. Every simple command the parser finds is checked — in a
pipeline, after `&&`, inside `if`/`for`/`{ }`, inside `$(…)` even within double quotes — and
wrappers with their own flags are unwrapped (`sudo -u root`, `timeout 30`, `env X=1`, `xargs -I{}`,
`nice -n 5`). Absolute binary paths (`/usr/bin/find`) are resolved to their name. Here-document
bodies are data, not commands, and are left alone.

Claude Code's shell runs `find` as an embedded bfs, which accepts a path anywhere on the command line,
so every word of a `find` that is not an option, a predicate or a predicate's value counts as a path.
`find / -maxdepth 0` only looks at `/` itself and passes.

```
find / -name "*.ts"                       blocked
sudo find ~ -maxdepth 3 -name "id_rsa"    blocked
echo hi && rg foo /Users/you              blocked
find -name x /                            blocked
Grep(path="$HOME")                        blocked
Glob(pattern="/**/*.jar")                 blocked

find . -name "*.ts"                       allowed
rg -n foo ~/projects/other-repo/src       allowed
find ~/.gradle/caches -iname "*.jar"      allowed
ls /                                      allowed  (not a search)
```

### Escalation

A guardrail that cannot be overridden is a guardrail you end up deleting, so a genuinely intended
global search costs one confirmation rather than being walled off:

| | first attempt | same root again |
|---|---|---|
| **main thread** | `deny` + explanation | `ask` — the user confirms |
| **subagent** | `deny` + explanation | `deny` + "the main thread can ask" |

Two details in that table were learned the hard way, by reading eight days of real transcripts:

**"Already warned" is tracked per agent, not per session.** Subagents inherit their parent's
`session_id`, so a session-wide ledger made a subagent's *first* attempt look like a repeat of a
warning that had landed in some other context — sometimes hours earlier, sometimes in a sibling
agent running in parallel. The hook keys its state on `agent_id`, which the payload sets only inside
a subagent.

**Escalation stays a `deny` inside a subagent.** Claude Code can route a subagent's permission
prompt to the main session, but that interrupts you over something the subagent can fix on its own
by naming a narrower directory — and in a headless run nobody is there to answer at all. The refusal
tells the subagent to pick a concrete directory or hand the question back to the main thread, which
can ask.

For what it's worth, the transcripts also settled the question the escalation path exists for: in
12 out of 12 cases where the explanation actually reached the model, the very next command was
correctly scoped. Models take the hint the first time. It's the plumbing around the hint that needs
the care.

### Tuning

Everything worth changing is a map or a constant near the top of `widesearch.go`:

- `searchCmds` — the commands whose arguments name a place to walk.
- `wideRoots` — what counts as too wide. Deliberately narrow; add `~/projects` here if you want
  cross-repo searches challenged too.
- `denyBody` / `subTail` / `askFmt` / `subRepeatFmt` — the text the model reads. `denyBody` names a
  package cache, a build directory and `node_modules` as legitimate out-of-project targets, because
  that is what wide searches are almost always after. Replaying 52k historical calls, the 103 the
  hook refuses split almost evenly between JVM jars, SwiftPM checkouts and another project's
  `node_modules`. Swap the examples for whatever your stack actually uses — a hint naming the wrong
  ecosystem is worse than no hint.

State lives in `~/.claude/hooks/state/wide-search/<session>__<agent>`, one line per warned root, and
is pruned after seven idle days.

### Scope

A command that parses as neither bash nor zsh cannot be checked, so it is refused, with the parser's
error and a request to fix the syntax or rewrite it in plain bash. Replaying 44k real commands found
one such command, and it was broken anyway.

This is a guardrail against wasted time, not a security boundary. Anything that hides the path from
a plain reading of the command — a variable, a path assembled at runtime, a `cd` into the root before
a relative search — passes straight through, by design.
Every case in `TestRegressionsFromHistory` is a real false positive — a slash inside a quoted
pattern, a comment marker, a pipe inside a regex — found by replaying historical `Bash` calls
through an earlier implementation.

## secrets

Keeps the agent out of secret files: `.env`, `.env.*`, `*.env`, and everything under
`~/.config/sops`. sops-encrypted files (`*.sops.*`) are deliberately open: they hold ciphertext,
so reading or diffing one reveals nothing — decrypting does, and `sops -d` / `sops exec-env` belong
in `permissions.deny`. `.env.example`, `.sample`, `.template`, `.dist`, `.schema` and `.d.ts` are not
secrets. It checks the path of `Read`, `Edit`, `Write` and `NotebookEdit`, the `path` and `glob` of
`Grep`, the `path` of `Glob`, and every file a shell command names — in any word the parser finds:
arguments, assignments, redirect targets, here-document bodies, loop lists, substitutions. A command
that does not parse is checked as raw text, which is stricter, never looser (and `wide-search`
refuses it outright).

A `permissions.deny` rule like `Read(**/.env*)` looks like the obvious tool for this and is not: it
makes Claude Code's Bash analyzer prompt on any command that touches a directory that *may contain*
a denied file. A hook fires only on a concrete path or command, so it never causes those prompts.

```
cat .env.local                            blocked
node --env-file=.env x.js                 blocked
cat .env*                                 blocked  (the glob could expand to a secret)
rg TOKEN -g '*.env'                       blocked
Read(apps/web/.env.production)            blocked

cat .env.example                          allowed
node -e "console.log(process.env.HOME)"   allowed  (process.env is not a file)
NODE_ENV=production yarn build            allowed
direnv allow .envrc                       allowed
```

### Opening some .env files to the agent

Some `.env` files are meant for the agent — committed development defaults, say, kept apart from the
`.env.local` that holds real keys. `--allow NAME` exempts an exact file name, for every tool, reading
and writing alike:

```json
"args": ["secrets", "--allow", ".env.development", "--allow", ".env.test"]
```

- **Exact names only.** `--allow .env.development` opens `.env.development` and nothing else: not
  `.env.development.local`, not `.env`, not `.env.local`. Paths and globs are rejected.
- **Every file must be open.** A command passes only if every secret file it names is exempt, so
  `cp .env.development .env.local` and `cat .env.*` are still refused.
- **A bad flag never opens anything.** If any flag is malformed, the hook ignores the whole allow
  list, applies its built-in rules, and names the bad flag in every refusal so that you find out.

The refusal tells the model which files are open to it, so it can use them instead of asking.

### Naming is not reading

`ls`, `stat`, `test`, `[ … ]` and `[[ … ]]` say whether a file exists, not what is in it, and `echo`
and `printf` only print a name, so the names they are given are not checked: `ls -la .env*`,
`[ -f .env.local ]` and `echo '.env*' >> .gitignore` pass. The exemption is narrow:

- **Only the command's own arguments.** A redirect (`echo X=1 > .env.local`), an assignment, or a
  `$(…)` inside an argument is checked as usual, and so is every other command in the line.
- **Not when the names can be opened.** Inside `$(…)`, backticks or `<(…)`, or piped into anything
  but `head`, `tail`, `grep`, `rg`, `wc`, `sort` or `uniq`, these commands are checked like any
  other: `cat $(ls .env*)` and `echo .env.local | xargs cat` are refused.

To give worktrees their `.env` files without the agent naming them, list the files in a
[`.worktreeinclude`](https://code.claude.com/docs/en/worktrees) at the repository root; Claude Code
copies them into every worktree it creates.

### Secrets in the home directory

The credentials that live outside any project are closed as well, for every tool. The rule is
*material closed, configs open*: the agent can still edit `~/.ssh/config` or `~/.aws/config` when
you ask it to, but not read the key or the token next to it.

| closed | open beside it |
|---|---|
| everything in `~/.ssh` (key files are named freely) | `config`, `config.d/`, `*known_hosts*`, `*.pub` |
| everything in `~/.gnupg` | `*.conf`, the public keyring, `trustdb.gpg`, `sshcontrol` |
| `~/.aws/credentials`, `~/.aws/sso/cache`, `~/.aws/cli/cache` | `~/.aws/config` |
| gcloud `credentials.db`, `access_tokens.db`, `application_default_credentials.json`, `legacy_credentials/`, `logs/` | `~/.config/gcloud/configurations` |
| `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.yarnrc.yml`, `~/.pypirc`, `~/.docker/config.json`, cargo, terraform and maven credentials | `~/.docker/daemon.json`, `~/.kube/config`, `~/.config/gh` |
| CLI token stores: `~/.config/{op,1password,sops,github-copilot,glab-cli,context7,sanity,ralphex,mcp-gdrive}`, `~/.config/anthropic/credentials`, `~/.config/gcx/config.yaml`, `~/.codex/auth.json`, `~/.gemini/oauth_creds.json`, Telegram `*.session` files | every other `~/.config` directory |
| `~/Library/Keychains`, `Cookies`, `Messages`, `Mail`, `Safari`; Telegram and 1Password group containers; Chrome, Arc, Firefox, Brave, Edge, Chromium and Vivaldi profiles | the rest of `~/Library` |

The catalogue is `homeRules` in `homesecrets.go`; it is shaped by what one machine actually holds, so
read it against yours. Paths are compared case-insensitively, as APFS does.

A path is judged the way the file system would see it. `~`, `~user`, `$HOME`, `${HOME}`, variables
the command assigns itself (`D=~/.ssh; cat $D/id_rsa`), the directory the command has `cd`d into by
that point, `-C`, `..`, symlinks (a `keys -> ~/.ssh` link in the project) and unquoted globs
(expanded on disk, without dotfiles unless the pattern starts with a dot: `cat ~/.ssh/*.pub` passes,
`cat ~/.ssh/i*` does not) are all resolved first. Quoted text is not globbed, as in the shell, so
`sqlite3 db "select count(*) …"` run from `~` is not a glob over your dotfiles. A name only known at
run time inside a secret directory — `~/.ssh/$KEY`, `~/.ssh/$(…)` — counts as reaching into it.
Scripts handed to `bash -c`, `zsh -lc` and `eval` are parsed and checked like the outer command.

Three more ways to read a secret without naming it are closed:

- **Reading a tree above one.** `Grep` on a path above a secret, `rg`/`ag`, `grep -r`, `find -exec`,
  `tar`, `zip`, `rsync`, `scp`, `ditto` and `cp -r` on `~`, `~/.config`, `~/Library` or any other
  directory that contains a secret. `rg foo ~/.config/zed` is fine; `rg foo ~/.config` is not.
- **Printing a credential.** `security find-*-password -w|-g`, `security dump-keychain -d`,
  `security export`, `gh auth token`, `gh auth status --show-token`, `gcloud auth print-*-token`,
  `gcloud config config-helper`, `aws configure export-credentials`, `aws ecr get-login-password`,
  `op read|inject|run|item get`, `git credential fill`, `docker-credential-* get`, `kubectl config
  view --raw`, `chezmoi cat|execute-template`, `npm config get …authToken`.
- **Printing the environment.** Bare `env`, `printenv`, `set`, `export`, `declare -x`, and any
  variable whose name says it is a secret (`$GITHUB_TOKEN`, `${NPM_TOKEN}`, `printenv API_KEY`)
  that the command does not set itself. Variables that hold a location rather than a secret
  (`SSH_AUTH_SOCK`, `GOOGLE_APPLICATION_CREDENTIALS`, `*_FILE`, `*_PATH`) are not secrets.

For the last two, what matters is where the value goes. It is refused when it would reach the
agent: printed, written to a file, run as a command, handed to `echo`/`printf`/`sed`/an interpreter
that prints it, or piped through filters that pass it on (`base64`, `jq`, `tee`, `pbcopy`). It
passes when another command consumes it: assigned to a variable, passed as an argument
(`NPM_GITHUB_TOKEN="$(gh auth token)" yarn install`, `curl -H "Authorization: Bearer $(gcloud auth
print-access-token)"`, `git push https://x-access-token:$(gh auth token)@github.com/…`), fed through
`<(…)`, or piped into a command that is not a filter (`aws ecr get-login-password | docker login
--password-stdin`). A variable filled from a credential is a secret from then on, so `T=$(gh auth
token); echo $T` is refused. An environment dump passes when the pipeline keeps only the names (`env
| cut -d= -f1`, `env | grep -c X`, `sed 's/=.*//'`); tests only ask whether a secret is set and pass
(`[ -n "$GITHUB_TOKEN" ]`, `${#TOKEN}`, `${TOKEN:+set}`). Where a consumed credential is *sent* is a
question of exfiltration, which this hook does not answer.

```
cat ~/.ssh/id_ed25519                                  blocked
cd ~/.ssh && cat hcloud                                blocked
python3 -c "open('/Users/you/.netrc')"                 blocked
rg token ~/.config                                     blocked
security find-generic-password -s x -w | base64 -d     blocked
T=$(gh auth token); echo $T                            blocked
env | grep AGTERM                                      blocked

cat ~/.ssh/config                                      allowed
ls -la ~/.ssh                                          allowed
rg foo ~/.config/zed                                   allowed
NPM_GITHUB_TOKEN="$(gh auth token)" yarn install       allowed
aws ecr get-login-password | docker login --password-stdin x   allowed
env | cut -d= -f1                                      allowed
[ -n "$GITHUB_TOKEN" ] && echo set                     allowed
```

### Scope

Like `wide-search`, a guardrail rather than a security boundary: it catches the agent naming a secret
or a command that prints one, not a secret read without a plain reading of the command showing it —
`grep -r TOKEN .` inside a project, a path decoded or assembled at run time, a script that opens the
file itself. Closing those takes an OS sandbox around the shell, which no `PreToolUse` hook can be.

## Checking against your own history

[`tools/replay/`](tools/replay) has the two scripts these were built with. `replay.py` runs every
`Bash` call in your transcripts through a hook and prints what it would have blocked — the way to
find false positives before they find you. `firings.py` shows where the hooks actually fired and
what the model did next. Neither needs anything but Python 3.

## License

MIT
