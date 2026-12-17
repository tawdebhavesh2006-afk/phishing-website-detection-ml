import sys


# ==========================================
# 1. WAIT FOR CONTAINMENT AUTHORIZATION
# ==========================================

def main():

    authorization = sys.stdin.buffer.read(1)

    if authorization != b"\x01":

        return 1

    sys.stdin.close()

    # Import process execution support only
    # after containment authorization.

    import subprocess

    # ======================================
    # 2. VALIDATE WORKER COMMAND
    # ======================================

    command = sys.argv[1:]

    if not command:

        return 1

    # ======================================
    # 3. EXECUTE CONTAINED WORKER
    # ======================================

    return subprocess.call(
        command,
        stdin=subprocess.DEVNULL,
        shell=False,
        close_fds=True
    )


# ==========================================
# 4. ENTRY POINT
# ==========================================

if __name__ == "__main__":

    sys.exit(main())