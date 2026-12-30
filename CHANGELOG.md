# Changelog

## 0.1.0 (2026-12-30)

Write to the systemd journal directly from Bash. Once you load the module, each log call runs inside the shell without starting a helper process.

```bash
enable -f ./log.so log_open log_info log_warning log_close
log_open backup journal
log_info "Starting backup"
printf '%s\n' "Skipping locked file" | log_warning -
log_close
```

### Find the call site

Run `journalctl -t backup -o verbose` to see the priority and the script, line and function that emitted each message. The module records these as `CODE_FILE`, `CODE_LINE` and `CODE_FUNCTION` when Bash supplies them.

### Control what gets logged

- Choose from all eight priorities, from `log_emerg` through `log_debug`. The default threshold is `info`.
- Check a level before doing expensive work. For example, `log_debug && log_debug "$(collect_diagnostics)"` skips the command when debug logging is disabled.
- Pass words directly or use `-` to read one record per nonempty line from stdin.

### Handle delivery failures

Choose the journal, syslog, the kernel log or stderr. With `journal-or-kmsg`, a failed journal write tries the kernel log before falling back to stderr. A successful fallback returns zero, so capture stderr if you need to retain those messages.

### Build and test

Run `nix build` for `result/lib/log.so`, or use `make` with development headers matching your Bash. Tests cover x86_64 and ARM64, plus journal, syslog and kernel logging in an isolated NixOS VM.
