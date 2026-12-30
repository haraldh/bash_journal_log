# bash_journal_log

Loadable Bash builtins for Linux. Send journal records from the current shell
with priority, daemon facility, identifier, source file, line and function.
No helper process is started per message.

## Build and test

```bash
nix develop
make check
# Or build and test the packaged module in result/lib/log.so
nix build
```

With direnv, review `.envrc` and run `direnv allow` once. Without Nix, use
GNU Make, a C compiler, Python 3 for tests and development headers matching
the running Bash. Override `SHELL_HEADERS=/usr/include/bash` as needed.
The historical headers in this repository are unused. Install with
`make install PREFIX=/usr/local` or stage with `DESTDIR`.
Load only trusted modules built for your Bash ABI. Tested on x86_64 Linux
with Bash 5.3.20. The tests use a private socket and require no systemd service.

## Usage

```bash
enable -f ./log.so log_{open,close,msg,emerg,alert,crit,err,warning,notice,info,debug}
BASH_LOG_LEVEL=debug log_open MYAPP journal-or-kmsg
log_msg "Hello World"
log_info && log_info "Details available"
printf '%s\n' one two | log_debug -
log_err -- -
log_close
journalctl -t MYAPP -n 5 -o verbose
```

`log_open [NAME [TARGET]]` configures subsequent writes. The default name is
the script basename or bash. Identifiers accept 1–255 bytes without CR or LF.
An explicit target overrides `BASH_LOG_TARGET`, which defaults to journal.
Opening validates configuration. Delivery is attempted on each write.
Before opening and after closing, output goes to stderr at info threshold.

* `BASH_LOG_LEVEL` accepts emerg, alert, crit, err, warning, notice, info or
  debug (0–7). The default is info. A level builtin without arguments tests
  whether that level is enabled. `log_msg` requires a message and uses info.
* Arguments are joined with spaces. A single dash reads text from stdin
  through EOF, up to 1 MiB per line, without NUL bytes. Use `-- -` for a literal
  dash. CR and LF separate records. Empty lines are skipped.
* Targets are journal, syslog (Unix datagram), kmsg, journal-or-kmsg,
  syslog-or-kmsg, console (stderr), console-prefixed, auto, safe and null.
  Auto and safe use stderr on a terminal. Otherwise auto tries journal then
  kmsg, and safe tries kmsg. Null disables output.
* `BASH_LOG_LOCATION=1` adds file and line to console output.
  `BASH_LOG_COLOR=1` highlights errors and higher priorities on the console.

Writes return 0 for successful output or filtered messages, 1 for an I/O
failure with no successful fallback, and 2 for usage errors. Disabled probes
return 1. **All local socket or device failures fall back to stderr**,
including oversized datagrams and full queues. A successful return does
not guarantee journal persistence. Avoid sensitive data in logs.

## Release checks

```bash
nix flake check                  # build, functional and load tests
nix develop -c make stress       # show sender rates and fallback counts
nix build .#vmTest -L --no-link  # isolated NixOS test, requires KVM
```

The load test sends 20,000 numbered lines to a private socket twice, with
an active reader and a stalled reader. It checks the combined socket and
stderr output for gaps and duplicates. Rates include Bash startup and
input handling. They measure sender throughput, not journal storage speed.

The VM checks native journal and syslog transport metadata and reads the
kernel ring buffer for kmsg. It pauses the guest journal daemon during an
8,192-message burst, resumes it, and compares journal plus stderr with the
input. Journal rate limiting is disabled for this test. Production journal
settings can drop messages after the socket has accepted them. Capture
stderr in deployments where fallback messages matter.

Local coverage includes Bash 5.2.21 and 5.3.20 on x86_64, plus Bash 5.3.20
under QEMU user-mode emulation on aarch64. The VM test ran on x86_64.
The GitHub Actions workflow builds against each runner's own Bash headers.

## Releases

Use Conventional Commits on `master`. Keep the prefix when squash-merging
(e.g. `feat: add structured fields` or `fix: handle interrupted writes`).
Release Please proposes a release PR with the changelog, version.txt and
manifest updates. The initial release is v0.1.0. Merging the release PR
creates the Git tag and GitHub Release. Build the module locally against
the target Bash headers.

The workflow uses the repository GITHUB_TOKEN. Keep default workflow
permissions read-only and enable “Allow GitHub Actions to create and
approve pull requests” in Settings → Actions → General. The release job
requests its own write permissions. Before merging a release PR, verify
its checks, since token-generated events may not trigger CI automatically.
