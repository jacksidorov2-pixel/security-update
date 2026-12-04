"""Root-only PTY transport for native Zypper. The Rust caller validates the
first complete XML summary and accepts exactly once. Never auto-accept other
prompts. No shell, no user-controlled executable, no noninteractive defaults.
"""
import errno
import os
import pty
import select
import signal
import struct
import sys
import termios
import time

LIMIT = 16 * 1024 * 1024
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C",
       "HOME": "/root", "TERM": "dumb"}
ARGS = ["/usr/bin/zypper", "--no-refresh", "--xmlout", "update",
        "--no-recommends", "--no-force-resolution", "--no-allow-downgrade",
        "--no-allow-name-change", "--no-allow-arch-change", "--no-allow-vendor-change",
        "--download-in-advance", "--"] + sys.argv[1:]

def fail(message):
    print(message, file=sys.stderr, flush=True)
    return 1

def read_pty(fd):
    try:
        return os.read(fd, 65536)
    except OSError as exc:
        if exc.errno == errno.EIO:
            return b""
        raise

def run():
    if os.geteuid() != 0 or not sys.argv[1:]:
        return fail("Zypper PTY requires a root-approved typed plan")
    pid, fd = pty.fork()
    if pid == 0:
        try:
            settings = termios.tcgetattr(0)
            settings[3] &= ~(termios.ECHO | termios.ECHONL)
            termios.tcsetattr(0, termios.TCSANOW, settings)
            os.chdir("/")
            os.execve(ARGS[0], ARGS, ENV)
        except BaseException:
            os._exit(127)
    reaped = False
    try:
        data = bytearray()
        deadline = time.monotonic() + 120
        while b"</prompt>" not in data:
            if time.monotonic() >= deadline or len(data) > LIMIT:
                return fail("Zypper transaction confirmation timed out or exceeded limits")
            if select.select([fd], [], [], 0.2)[0]:
                chunk = read_pty(fd)
                if not chunk:
                    return fail("Zypper exited before an approved transaction prompt")
                data.extend(chunk)
        end = data.index(b"</prompt>") + len(b"</prompt>")
        # Unexpected data after the prompt cannot be silently ignored.
        if len(data) > LIMIT or data[end:].strip():
            return fail("Unexpected output after Zypper confirmation")
        prefix = bytes(data[:end])
        sys.stdout.buffer.write(struct.pack("!I", len(prefix)) + prefix)
        sys.stdout.buffer.flush()
        # A caller disconnect or timeout is an explicit refusal, not Enter.
        if not select.select([sys.stdin.fileno()], [], [], 30)[0]:
            return fail("Zypper confirmation decision timed out")
        if os.read(sys.stdin.fileno(), 1) != b"y":
            return fail("Zypper transaction was not approved")
        # get_prompt_reply clears the terminal buffer before reading /dev/tty.
        # Wait for the prompt to settle, never retry an affirmative response.
        time.sleep(1)
        if select.select([fd], [], [], 0)[0]:
            extra = read_pty(fd)
            if extra.strip() or not extra:
                return fail("Zypper state changed before confirmation")
        os.write(fd, b"y\n")
        # The first affirmative response is the only one ever sent.
        # An additional prompt is never answered, including checksum failure.
        # Cancel while keeping the terminal open (EOF could select a default).
        # Drain PTY continuously; ordinary commits have no cancellation timer.
        tail = b""
        while True:
            if select.select([fd], [], [], 0.5)[0]:
                chunk = read_pty(fd)
                if not chunk:
                    break
                sys.stderr.buffer.write(chunk)
                sys.stderr.buffer.flush()
                combined = tail + chunk
                if b"<prompt " in combined or b"<prompt>" in combined:
                    return fail("Zypper requested additional confirmation; aborting without accepting it")
                tail = combined[-32:]
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                reaped = True
                # All earlier output has been drained as it arrived; a
                # process that exited cannot consume more answers.
                code = os.waitstatus_to_exitcode(status)
                return code if 0 <= code <= 255 else 1
        _, status = os.waitpid(pid, 0)
        reaped = True
        code = os.waitstatus_to_exitcode(status)
        return code if 0 <= code <= 255 else 1
    finally:
        if not reaped:
            # Keep the PTY open with no input until the child is reaped.
            # Some Zypper prompts wait in readline even after SIGINT;
            # bound cancellation without ever accepting an implicit default.
            for sig, grace in ((signal.SIGINT, 3), (signal.SIGTERM, 2)):
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
                end = time.monotonic() + grace
                while time.monotonic() < end:
                    child, _ = os.waitpid(pid, os.WNOHANG)
                    if child:
                        reaped = True
                        break
                    if select.select([fd], [], [], 0.1)[0]:
                        read_pty(fd)
                if reaped:
                    break
            if not reaped:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
        os.close(fd)

if __name__ == "__main__":
    try:
        sys.exit(run())
    except Exception as exc:
        sys.exit(fail("Zypper PTY failed: " + type(exc).__name__))
