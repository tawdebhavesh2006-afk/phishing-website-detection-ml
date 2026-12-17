import sys
import ctypes

from ctypes import wintypes


# ==========================================
# 1. PLATFORM VALIDATION
# ==========================================

if sys.platform != "win32":

    raise OSError(
        "Windows Job Objects require Windows."
    )


# ==========================================
# 2. WINDOWS API CONFIGURATION
# ==========================================

kernel32 = ctypes.WinDLL(
    "kernel32",
    use_last_error=True
)

JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9

PROCESS_TERMINATE = 0x0001

PROCESS_SET_QUOTA = 0x0100


# ==========================================
# 3. WINDOWS DATA STRUCTURES
# ==========================================

class IO_COUNTERS(ctypes.Structure):

    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(
    ctypes.Structure
):

    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(
    ctypes.Structure
):

    _fields_ = [
        (
            "BasicLimitInformation",
            JOBOBJECT_BASIC_LIMIT_INFORMATION
        ),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


# ==========================================
# 4. WINDOWS API SIGNATURES
# ==========================================

kernel32.CreateJobObjectW.argtypes = [
    ctypes.c_void_p,
    wintypes.LPCWSTR
]

kernel32.CreateJobObjectW.restype = (
    wintypes.HANDLE
)


kernel32.SetInformationJobObject.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD
]

kernel32.SetInformationJobObject.restype = (
    wintypes.BOOL
)


kernel32.AssignProcessToJobObject.argtypes = [
    wintypes.HANDLE,
    wintypes.HANDLE
]

kernel32.AssignProcessToJobObject.restype = (
    wintypes.BOOL
)


kernel32.TerminateJobObject.argtypes = [
    wintypes.HANDLE,
    wintypes.UINT
]

kernel32.TerminateJobObject.restype = (
    wintypes.BOOL
)


kernel32.OpenProcess.argtypes = [
    wintypes.DWORD,
    wintypes.BOOL,
    wintypes.DWORD
]

kernel32.OpenProcess.restype = wintypes.HANDLE


kernel32.CloseHandle.argtypes = [
    wintypes.HANDLE
]

kernel32.CloseHandle.restype = wintypes.BOOL


# ==========================================
# 5. WINDOWS JOB OBJECT
# ==========================================

class WindowsJob:

    def __init__(self):

        self.handle = kernel32.CreateJobObjectW(
            None,
            None
        )

        if not self.handle:

            raise ctypes.WinError(
                ctypes.get_last_error()
            )

        information = (
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        )

        information.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )

        configured = (
            kernel32.SetInformationJobObject(
                self.handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(information),
                ctypes.sizeof(information)
            )
        )

        if not configured:

            error = ctypes.get_last_error()

            self.close()

            raise ctypes.WinError(error)


    # --------------------------------------
    # ASSIGN PROCESS
    # --------------------------------------

    def assign_process(self, pid):

        if not self.handle:

            raise RuntimeError(
                "Windows Job Object is closed."
            )

        process_handle = kernel32.OpenProcess(
            PROCESS_TERMINATE | PROCESS_SET_QUOTA,
            False,
            pid
        )

        if not process_handle:

            raise ctypes.WinError(
                ctypes.get_last_error()
            )

        try:

            assigned = (
                kernel32.AssignProcessToJobObject(
                    self.handle,
                    process_handle
                )
            )

            if not assigned:

                raise ctypes.WinError(
                    ctypes.get_last_error()
                )

        finally:

            if not kernel32.CloseHandle(
                process_handle
            ):

                raise ctypes.WinError(
                    ctypes.get_last_error()
                )


    # --------------------------------------
    # TERMINATE PROCESS TREE
    # --------------------------------------

    def terminate(self, exit_code=1):

        if not self.handle:

            return

        terminated = kernel32.TerminateJobObject(
            self.handle,
            exit_code
        )

        if not terminated:

            raise ctypes.WinError(
                ctypes.get_last_error()
            )


    # --------------------------------------
    # CLOSE JOB HANDLE
    # --------------------------------------

    def close(self):

        if not self.handle:

            return

        closed = kernel32.CloseHandle(
            self.handle
        )

        if not closed:

            raise ctypes.WinError(
                ctypes.get_last_error()
            )

        self.handle = None


    # --------------------------------------
    # CONTEXT MANAGER SUPPORT
    # --------------------------------------

    def __enter__(self):

        return self


    def __exit__(
        self,
        exc_type,
        exc_value,
        traceback
    ):

        self.close()

        return False