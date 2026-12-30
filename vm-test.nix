{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "bash-journal-log";
  nodes.machine = { ... }: {
    services.journald.settings.Journal.RateLimitIntervalSec = "0";
  };
  testScript = ''
    machine.wait_for_unit("systemd-journald.service")
    for target in ("journal", "syslog", "kmsg"):
        marker = "builtin-test-" + target
        machine.succeed(
            f"""${pkgs.bashInteractive}/bin/bash -ec 'enable -f ${module}/lib/log.so log_open log_warning
            log_open vmtest {target}
            log_warning {marker}' 2>/tmp/errors && test ! -s /tmp/errors"""
        )
        if target == "kmsg":
            machine.wait_until_succeeds(f"dmesg | grep -F {marker}", timeout=15)
        else:
            machine.wait_until_succeeds(
                f"journalctl --no-pager -o cat SYSLOG_IDENTIFIER=vmtest PRIORITY=4 _TRANSPORT={target} | grep -Fx {marker}",
                timeout=15,
            )

    # Pause only the guest daemon. Force the native datagram queue to fill.
    machine.succeed("seq 1 8192 >/tmp/input")
    machine.succeed("systemctl kill -s STOP systemd-journald.service")
    try:
        machine.succeed(
            """timeout 10 ${pkgs.bashInteractive}/bin/bash -ec '
            enable -f ${module}/lib/log.so log_open log_info
            log_open burst journal
            log_info - </tmp/input' 2>/tmp/fallback && test -s /tmp/fallback"""
        )
    finally:
        machine.succeed("systemctl kill -s CONT systemd-journald.service")
    machine.wait_until_succeeds(
        "journalctl -t burst -o cat --no-pager >/tmp/received && test -s /tmp/received "
        "&& cat /tmp/received /tmp/fallback | sort -n | cmp - /tmp/input",
        timeout=30,
    )
    print(machine.succeed("wc -l /tmp/received /tmp/fallback"))
  '';
}
