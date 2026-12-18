"""Access to package-owned directories under OpenWrt's shared /tmp."""
import os
import stat


def _check_owner(info, path):
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise PermissionError('Unsafe owner or write permissions: ' + os.fspath(path))


def runtime_directory(path, *, prepare=False):
    if prepare:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        _check_owner(info, path)
        if prepare and stat.S_IMODE(info.st_mode) != 0o700:
            os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _check_file(info, path, *, single_link):
    _check_owner(info, path)
    if not stat.S_ISREG(info.st_mode) or (single_link and info.st_nlink != 1):
        raise PermissionError('Expected an owned regular file: ' + os.fspath(path))


def runtime_file(path, *, append=False):
    """Return a checked file descriptor. A pending release can have two names."""
    runtime_directory(os.path.dirname(path), prepare=append)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND if append else os.O_RDONLY
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        _check_file(info, path, single_link=append)
        if append and stat.S_IMODE(info.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_snapshot(path, payload):
    import tempfile
    directory = os.path.dirname(path)
    runtime_directory(directory, prepare=True)
    fd, temporary = tempfile.mkstemp(prefix='.' + os.path.basename(path) + '-', dir=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def database_files(path, *, writable=False, create=False):
    """Check SQLite's named files inside an owned, non-writable-by-others directory.

    Do not open and close existing SQLite files here. POSIX record locks held
    by another connection in this process can be released by such a close.
    """
    path = os.fspath(path)
    runtime_directory(os.path.dirname(path), prepare=writable)
    for suffix in ('-wal', '-shm', '-journal', ''):
        name = path + suffix
        if not suffix and create:
            try:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        try:
            info = os.lstat(name)
            _check_file(info, name, single_link=True)
            if writable and stat.S_IMODE(info.st_mode) != 0o600:
                os.chmod(name, 0o600)
        except FileNotFoundError:
            if not suffix:
                raise
