import sys
import math
import time
import subprocess
import threading

from pathlib import Path
from dataclasses import dataclass
from windows_job import WindowsJob


# ==========================================
# 1. CONFIGURATION
# ==========================================

MAX_STDOUT_BYTES = 65536

MAX_STDERR_BYTES = 65536

MAX_TIMEOUT = 30

READ_CHUNK_SIZE = 4096

POLL_INTERVAL = 0.01

CLEANUP_TIMEOUT = 2.0

BOOTSTRAP_PATH = (
    Path(__file__).resolve().parent
    / "worker_bootstrap.py"
)


# ==========================================
# 2. CONTROLLED EXCEPTIONS
# ==========================================

class InvalidTimeoutError(ValueError):
    pass


class OutputLimitExceededError(Exception):
    pass


class InvalidOutputEncodingError(Exception):
    pass


class SubprocessReadError(Exception):
    pass


class SubprocessCleanupError(Exception):
    pass


# ==========================================
# 3. SUBPROCESS RESULT
# ==========================================

@dataclass(frozen=True)
class BoundedProcessResult:

    returncode: int

    stdout: str

    stderr: str


# ==========================================
# 4. VALIDATE TIMEOUT
# ==========================================

def validate_timeout(timeout):

    if type(timeout) not in (int, float):

        raise InvalidTimeoutError(
            "Invalid extraction timeout."
        )

    try:

        timeout = float(timeout)

    except (ValueError, TypeError, OverflowError):

        raise InvalidTimeoutError(
            "Invalid extraction timeout."
        ) from None

    if not math.isfinite(timeout):

        raise InvalidTimeoutError(
            "Invalid extraction timeout."
        )

    if not 0 < timeout <= MAX_TIMEOUT:

        raise InvalidTimeoutError(
            "Invalid extraction timeout."
        )

    return timeout


# ==========================================
# 5. BOUNDED OUTPUT READER
# ==========================================

def read_bounded_stream(
    stream,
    buffer,
    limit,
    stop_event,
    overflow_event,
    read_error_event
):

    try:

        while not stop_event.is_set():

            remaining = limit - len(buffer)

            # Read at most one byte beyond the
            # remaining allowance to detect overflow.

            read_size = min(
                READ_CHUNK_SIZE,
                remaining + 1
            )

            chunk = stream.read(read_size)

            if not chunk:

                break

            if len(chunk) > remaining:

                overflow_event.set()

                stop_event.set()

                return

            buffer.extend(chunk)

    except Exception:

        if not stop_event.is_set():

            read_error_event.set()

            stop_event.set()

    finally:

        try:

            stream.close()

        except Exception:

            read_error_event.set()


# ==========================================
# 6. SUBPROCESS CLEANUP
# ==========================================

def cleanup_process(
    process,
    reader_threads,
    stop_event
):

    stop_event.set()

    deadline = (
        time.monotonic() + CLEANUP_TIMEOUT
    )

    if process.poll() is None:

        try:

            process.kill()

        except OSError:

            if process.poll() is None:

                raise SubprocessCleanupError(
                    "Unable to terminate extraction worker."
                ) from None

    try:

        process.wait(
            timeout=max(
                0,
                deadline - time.monotonic()
            )
        )

    except subprocess.TimeoutExpired:

        raise SubprocessCleanupError(
            "Extraction worker cleanup timed out."
        ) from None

    for reader in reader_threads:

        reader.join(
            timeout=max(
                0,
                deadline - time.monotonic()
            )
        )

    if any(
        reader.is_alive()
        for reader in reader_threads
    ):

        raise SubprocessCleanupError(
            "Subprocess output reader cleanup timed out."
        )


# ==========================================
# 7. BOUNDED SUBPROCESS EXECUTION
# ==========================================

def run_bounded_subprocess(
    command,
    cwd,
    timeout=MAX_TIMEOUT
):

    timeout = validate_timeout(timeout)

    deadline = time.monotonic() + timeout

    stdout_buffer = bytearray()

    stderr_buffer = bytearray()

    stop_event = threading.Event()

    overflow_event = threading.Event()

    read_error_event = threading.Event()

    reader_threads = []

    # Create Windows Job Object before launching
    # the extraction bootstrap.

    job = WindowsJob()

    process = None

    try:

        # --------------------------------------
        # A. LAUNCH WAITING BOOTSTRAP
        # --------------------------------------

        bootstrap_command = [
            sys.executable,
            "-I",
            "-S",
            str(BOOTSTRAP_PATH),
            *command
        ]

        process = subprocess.Popen(
            bootstrap_command,
            cwd=cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            text=False,
            bufsize=0,
            close_fds=True
        )

        # Assign the waiting bootstrap before
        # authorizing actual worker execution.

        job.assign_process(process.pid)

        if time.monotonic() >= deadline:

            raise subprocess.TimeoutExpired(
                cmd=command,
                timeout=timeout
            )

        # --------------------------------------
        # B. RELEASE STARTUP GATE
        # --------------------------------------

        try:

            written = process.stdin.write(
                b"\x01"
            )

            if written != 1:

                raise SubprocessReadError(
                    "Unable to authorize extraction worker."
                )

            process.stdin.flush()

        finally:

            process.stdin.close()

        # --------------------------------------
        # C. STDOUT READER
        # --------------------------------------

        stdout_reader = threading.Thread(
            target=read_bounded_stream,
            args=(
                process.stdout,
                stdout_buffer,
                MAX_STDOUT_BYTES,
                stop_event,
                overflow_event,
                read_error_event
            ),
            daemon=True,
            name="bounded-stdout-reader"
        )

        # --------------------------------------
        # D. STDERR READER
        # --------------------------------------

        stderr_reader = threading.Thread(
            target=read_bounded_stream,
            args=(
                process.stderr,
                stderr_buffer,
                MAX_STDERR_BYTES,
                stop_event,
                overflow_event,
                read_error_event
            ),
            daemon=True,
            name="bounded-stderr-reader"
        )

        stdout_reader.start()

        reader_threads.append(stdout_reader)

        stderr_reader.start()

        reader_threads.append(stderr_reader)

        # --------------------------------------
        # E. MONITOR EXECUTION
        # --------------------------------------

        while True:

            if overflow_event.is_set():

                raise OutputLimitExceededError(
                    "Subprocess output limit exceeded."
                )

            if read_error_event.is_set():

                raise SubprocessReadError(
                    "Unable to read subprocess output."
                )

            remaining = (
                deadline - time.monotonic()
            )

            if remaining <= 0:

                raise subprocess.TimeoutExpired(
                    cmd=command,
                    timeout=timeout
                )

            process_finished = (
                process.poll() is not None
            )

            readers_finished = not any(
                reader.is_alive()
                for reader in reader_threads
            )

            if process_finished and readers_finished:

                break

            stop_event.wait(
                timeout=min(
                    POLL_INTERVAL,
                    remaining
                )
            )

        # Recheck reader status before decoding.

        if overflow_event.is_set():

            raise OutputLimitExceededError(
                "Subprocess output limit exceeded."
            )

        if read_error_event.is_set():

            raise SubprocessReadError(
                "Unable to read subprocess output."
            )

        # --------------------------------------
        # F. STRICT UTF-8 DECODING
        # --------------------------------------

        try:

            stdout = stdout_buffer.decode(
                "utf-8",
                errors="strict"
            )

            stderr = stderr_buffer.decode(
                "utf-8",
                errors="strict"
            )

        except UnicodeDecodeError:

            raise InvalidOutputEncodingError(
                "Invalid subprocess output encoding."
            ) from None

        # --------------------------------------
        # G. RETURN BOUNDED RESULT
        # --------------------------------------

        return BoundedProcessResult(
            returncode=process.returncode,
            stdout=stdout,
            stderr=stderr
        )

    finally:

        # --------------------------------------
        # H. PROCESS TREE CLEANUP
        # --------------------------------------

        stop_event.set()

        try:

            # Terminate processes assigned to
            # the Windows Job Object.

            job.terminate()

        finally:

            try:

                # Closing the Job Object activates
                # kill-on-job-close protection.

                job.close()

            finally:

                if process is not None:

                    try:

                        # Close authorization pipe
                        # if it is still open.

                        if (
                            process.stdin is not None
                            and not process.stdin.closed
                        ):

                            process.stdin.close()

                    finally:

                        try:

                            cleanup_process(
                                process,
                                reader_threads,
                                stop_event
                            )

                        finally:

                            # Close pipes whose readers
                            # were never started.

                            if len(reader_threads) < 1:

                                process.stdout.close()

                            if len(reader_threads) < 2:

                                process.stderr.close()