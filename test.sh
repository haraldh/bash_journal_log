#!/usr/bin/env bash
set -euo pipefail
unset BASH_LOG_TARGET BASH_LOG_LEVEL BASH_LOG_COLOR BASH_LOG_LOCATION
enable -f ./log.so log_{open,close,msg,emerg,alert,crit,err,warning,notice,info,debug}
trap 'echo "Failure on line $LINENO" >&2' ERR

expect_failure() {
    if "$@" 2>/dev/null; then
        echo "Unexpected success: $*" >&2
        exit 1
    fi
}

log_open demo console
[[ $(log_msg hello '100% world' 2>&1) == 'hello 100% world' ]]
[[ $(log_info -- - 2>&1) == - ]]
[[ $(printf 'a\r\nb' | log_info - 2>&1) == $'a\nb' ]]
if printf "a\0b" | log_info - 2>/dev/null; then exit 1; fi
if python3 -c "print('x' * 1048577)" | log_info - 2>/dev/null; then exit 1; fi
expect_failure log_debug
log_info
expect_failure log_msg
expect_failure log_close extra
expect_failure log_open demo invalid
expect_failure log_open $'name\nMESSAGE=bad'
if log_msg fail 2>/dev/full; then exit 1; fi

BASH_LOG_LEVEL=debug log_open demo console-prefixed
[[ $(log_debug test 2>&1) == '<31>test' ]]
BASH_LOG_LEVEL=warning log_open demo console
expect_failure log_info
[[ -z $(log_msg filtered 2>&1) ]]
log_warning
log_open demo null
expect_failure log_err
log_close
log_close
[[ $(log_msg reset 2>&1) == reset ]]
bash -c 'enable -f ./log.so log_open log_close; log_open; log_close'
python3 test_journal.py
