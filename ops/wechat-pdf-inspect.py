import fcntl
import os
import resource
import sys


def inspect(binary):
    memory = 320 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    resource.setrlimit(resource.RLIMIT_CPU, (3, 4))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    maximum = 32 * 1024 * 1024
    fd = os.memfd_create('wechat-pdf', os.MFD_ALLOW_SEALING)
    try:
        size = 0
        with os.fdopen(fd, 'wb', closefd=False) as handle:
            while block := sys.stdin.buffer.read(64 * 1024):
                size += len(block)
                if size > maximum:
                    return
                handle.write(block)
        if size == 0:
            return
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        os.set_inheritable(fd, True)
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))

        library_path = os.path.join(os.path.dirname(os.path.dirname(binary)), 'lib')
        os.execve(binary, [binary, '--json=2', '--json-key=qpdf', '--json-key=encrypt', '--json-key=pages',
                           '--json-stream-data=none', '--decode-level=none', '--suppress-recovery',
                           f'/proc/self/fd/{fd}'], {'LC_ALL': 'C', 'LD_LIBRARY_PATH': library_path})
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        if len(sys.argv) == 2 and os.path.isabs(sys.argv[1]):
            inspect(sys.argv[1])
    except (OSError, ValueError):
        pass
    sys.exit(2)
