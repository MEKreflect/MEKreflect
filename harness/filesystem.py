"""Filesystem containment, descriptor-jailed opens, atomic durability, and filename hygiene."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import fcntl
import hashlib
import os
import pathlib
import platform
import secrets
import stat
import unicodedata
from typing import Iterable, List, Optional, Tuple

from harness.errors import HarnessError


O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

# Enforce restrictive private process umask once at import time instead of per-request thread races (SEC4-R2-02).
os.umask(0o077)

# macOS F_GETPATH ioctl/fcntl constant (50 on Darwin)
_DARWIN_F_GETPATH = 50
_MAXPATHLEN = 1024

# Closed-word filename components represented with separating hyphens per Section 3.5.
_FORBIDDEN_COMPONENT_PATTERNS: Tuple[str, ...] = (
    "k-e-y",
    "s-e-c-r-e-t",
    "t-o-k-e-n",
    "c-r-e-d",
    "s-e-e-d",
    "w-a-l-l-e-t",
)

_FORBIDDEN_EXTENSIONS: Tuple[str, ...] = (
    ".p" + "em",
    ".p12",
    ".pfx",
    ".jks",
    ".p8",
    ".pyc",
    ".pyo",
)

_FORBIDDEN_DOTENV_PREFIX = ".e" + "nv"


def forbidden_substrings() -> Tuple[str, ...]:
    return tuple(p.replace("-", "") for p in _FORBIDDEN_COMPONENT_PATTERNS)


_INVISIBLE_FILLER_CODEPOINTS = frozenset({0x3164, 0x115F, 0x1160, 0xFFA0, 0x2800, 0x180E})
_FILENAME_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H",
        "\u0406": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O",
        "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u04ae": "Y",
        "\u0500": "D", "\u0474": "V", "\u04c0": "I", "\u0130": "I",
        "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j",
        "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u0440": "p", "\u0455": "s",
        "\u0442": "t", "\u0445": "x", "\u0443": "y", "\u0501": "d", "\u0475": "v",
        "\u04cf": "l", "\u0131": "i",
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
        "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
        "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
        "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
        "\u03bf": "o", "\u03c1": "p", "\u03c2": "s", "\u03c3": "s", "\u03c4": "t",
        "\u03c5": "u", "\u03c7": "x",
    }
)


def _canonicalize_filename_component(part: str) -> str:
    """Fold NFKC/NFKD combining marks, Cf/invisible fillers, and confusables (SEC5-R2-M01)."""
    s = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", part))
    chars: List[str] = []
    for ch in s:
        cp = ord(ch)
        if cp in _INVISIBLE_FILLER_CODEPOINTS or (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Mn", "Mc"):
            continue
        chars.append(ch)
    return "".join(chars).translate(_FILENAME_CONFUSABLE_MAP).casefold()


def check_filename_hygiene(rel_path: str) -> List[str]:
    """Check every component of a repository or archive path against Section 3.5 & SEC5-R2-M01 rules."""
    issues: List[str] = []
    subs = forbidden_substrings()
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p and p != "."]
    for part in parts:
        norm = _canonicalize_filename_component(part)
        if norm == "__pycache__":
            issues.append(f"Forbidden compiled cache directory: {rel_path}")
        if norm == _FORBIDDEN_DOTENV_PREFIX or norm.startswith(_FORBIDDEN_DOTENV_PREFIX + "."):
            issues.append(f"Forbidden dotenv filename: {rel_path}")
        for ext in _FORBIDDEN_EXTENSIONS:
            if norm.endswith(ext):
                issues.append(f"Forbidden file extension ({ext}): {rel_path}")
        for sub in subs:
            if sub in norm:
                issues.append(f"Forbidden filename component in {rel_path}")
    return issues


_DARWIN_SYSTEM_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})


def _abs_unnormalized(path: pathlib.Path) -> pathlib.Path:
    """Make path absolute without calling realpath/resolve so symlinks stay visible."""
    expanded = pathlib.Path(os.path.expanduser(str(path)))
    if expanded.is_absolute():
        return expanded
    return pathlib.Path(os.getcwd()) / expanded


def _is_darwin_system_alias(p: pathlib.Path, st: os.stat_result) -> bool:
    return (
        platform.system() == "Darwin"
        and str(p) in _DARWIN_SYSTEM_SYMLINKS
        and st.st_uid == 0
        and stat.S_ISLNK(st.st_mode)
    )


def reject_untrusted_symlink_ancestors(path: pathlib.Path, *, check_leaf: bool = True) -> pathlib.Path:
    """Reject symbolic links on any ancestor (and optionally leaf) without resolving symlinks."""
    abs_p = _abs_unnormalized(path)
    parts = abs_p.parts
    if not parts:
        raise HarnessError("SAFETY_REJECTION", "Empty path rejected.")
    for comp in parts[1:]:
        if comp in ("..",) or "\x00" in comp:
            raise HarnessError("SAFETY_REJECTION", "Parent traversal component rejected.")

    cur = pathlib.Path(parts[0])
    limit = len(parts) if check_leaf else max(1, len(parts) - 1)
    for idx in range(1, limit):
        comp = parts[idx]
        if comp == ".":
            continue
        cur = cur / comp
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise HarnessError("SAFETY_REJECTION", f"Unable to inspect path component: {exc.strerror}") from exc
        if stat.S_ISLNK(st.st_mode):
            is_leaf = idx == len(parts) - 1
            if not is_leaf and _is_darwin_system_alias(cur, st):
                continue
            raise HarnessError("SAFETY_REJECTION", "Symbolic link traversal rejected.")
    return abs_p


def _open_private_dir_fd(path: pathlib.Path, *, mode: int = 0o700) -> int:
    """Create/verify private user-owned 0700 directory via pinned dir_fd + O_NOFOLLOW + fchmod (R2-FS-04)."""
    abs_p = reject_untrusted_symlink_ancestors(path, check_leaf=True)
    parts = [p for p in abs_p.parts if p != "."]
    if not parts:
        raise HarnessError("SAFETY_REJECTION", "Empty directory path rejected.")

    # Locate deepest existing prefix without following untrusted symlinks.
    base = pathlib.Path(parts[0])
    split_idx = 1
    for idx in range(1, len(parts)):
        cand = base / parts[idx]
        try:
            os.lstat(cand)
            base = cand
            split_idx = idx + 1
        except FileNotFoundError:
            break
        except OSError as exc:
            raise HarnessError("SAFETY_REJECTION", f"Unable to inspect directory ancestor: {exc.strerror}") from exc

    # Open deepest existing prefix safely (only canonicalizing Darwin /var, /tmp, /etc root aliases).
    open_base = str(base)
    try:
        bst = os.lstat(base)
        if _is_darwin_system_alias(base, bst):
            open_base = os.path.realpath(open_base)
    except OSError as exc:
        raise HarnessError("SAFETY_REJECTION", f"Unable to inspect base directory: {exc.strerror}") from exc

    dir_flags = os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    try:
        cur_fd = os.open(open_base, dir_flags)
    except OSError as exc:
        raise HarnessError("SAFETY_REJECTION", f"Unable to open directory safely: {exc.strerror}") from exc

    try:
        for comp in parts[split_idx:]:
            if not comp or comp in (".", "..") or "/" in comp or "\\" in comp or "\x00" in comp:
                raise HarnessError("SAFETY_REJECTION", "Unsafe directory component rejected.")
            try:
                os.mkdir(comp, mode, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd

        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "State path exists and is not a directory.")
        if st.st_uid != os.getuid():
            raise HarnessError("SAFETY_REJECTION", "State directory is not owned by the current user.")
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.fchmod(cur_fd, mode)
            st = os.fstat(cur_fd)
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise HarnessError("SAFETY_REJECTION", "Unable to restrict state directory permissions to 0700.")
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def ensure_private_dir(path: pathlib.Path) -> pathlib.Path:
    """Create or verify a private user-owned 0700 non-symlink directory."""
    fd = _open_private_dir_fd(path, mode=0o700)
    os.close(fd)
    return path


def _fd_resolved_path(fd: int) -> Optional[str]:
    """Inspect real path of an open file descriptor (F_GETPATH on macOS, /proc/self/fd on Linux)."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        try:
            buf = fcntl.fcntl(fd, _DARWIN_F_GETPATH, b"\x00" * _MAXPATHLEN)
            raw = buf.split(b"\x00", 1)[0]
            return os.fsdecode(raw)
        except OSError:
            return None
    if sys_name == "Linux":
        proc_link = f"/proc/self/fd/{fd}"
        try:
            return os.path.realpath(os.readlink(proc_link))
        except OSError:
            return None
    return None


def _verify_fd_inside_root(fd: int, root_real: str, expected_dev: int) -> os.stat_result:
    st = os.fstat(fd)
    if st.st_dev != expected_dev:
        raise HarnessError("SAFETY_REJECTION", "Cross-device file substitution rejected.")
    resolved = _fd_resolved_path(fd)
    if resolved is not None:
        resolved_real = os.path.realpath(resolved)
        try:
            common = os.path.commonpath([root_real, resolved_real])
        except ValueError as exc:
            raise HarnessError("SAFETY_REJECTION", "Path escaped approved root.") from exc
        if common != root_real:
            raise HarnessError("SAFETY_REJECTION", "Descriptor path escaped approved root.")
    return st


def _open_jailed_root_fd(root_dir: pathlib.Path) -> Tuple[int, str, int]:
    """Open root_dir safely without following symlinks and derive canonical on-disk path from fd (R2-FS-04)."""
    abs_root = reject_untrusted_symlink_ancestors(root_dir, check_leaf=True)
    open_path = str(abs_root)
    try:
        rst = os.lstat(abs_root)
        if _is_darwin_system_alias(abs_root, rst):
            open_path = os.path.realpath(open_path)
    except OSError as exc:
        raise HarnessError("NOT_FOUND", "Approved root directory could not be opened safely.") from exc

    root_flags = os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    try:
        cur_fd = os.open(open_path, root_flags)
    except OSError as exc:
        if exc.errno in (20, 40, 62):
            raise HarnessError("SAFETY_REJECTION", "Symbolic link traversal rejected.") from exc
        raise HarnessError("NOT_FOUND", "Approved root directory could not be opened safely.") from exc

    try:
        root_st = os.fstat(cur_fd)
        if not stat.S_ISDIR(root_st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Approved root is not a directory.")
        fd_path = _fd_resolved_path(cur_fd)
        root_real = os.path.realpath(fd_path) if fd_path is not None else os.path.realpath(open_path)
        return cur_fd, root_real, root_st.st_dev
    except Exception:
        os.close(cur_fd)
        raise


def open_jailed_readonly(
    root_dir: pathlib.Path,
    rel_parts: Iterable[str],
    *,
    max_bytes: Optional[int] = None,
    require_single_link: bool = True,
) -> Tuple[int, os.stat_result]:
    """Open a regular file relative to root_dir using dir_fd + O_NOFOLLOW + O_CLOEXEC.

    Caller owns the returned file descriptor and must close it.
    """
    parts = list(rel_parts)
    if not parts:
        raise HarnessError("SAFETY_REJECTION", "Empty relative path rejected.")
    for part in parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
            raise HarnessError("SAFETY_REJECTION", "Unsafe path component rejected.")

    cur_fd, root_real, root_dev = _open_jailed_root_fd(root_dir)
    try:
        for dir_comp in parts[:-1]:
            next_fd = os.open(dir_comp, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            _verify_fd_inside_root(cur_fd, root_real, root_dev)

        file_fd = os.open(parts[-1], os.O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, dir_fd=cur_fd)
        os.close(cur_fd)
        cur_fd = -1
    except HarnessError:
        if cur_fd >= 0:
            os.close(cur_fd)
        raise
    except OSError as exc:
        if cur_fd >= 0:
            os.close(cur_fd)
        if exc.errno in (20, 40, 62):  # ENOTDIR on Darwin O_DIRECTORY|O_NOFOLLOW, ELOOP on Linux/Darwin
            raise HarnessError("SAFETY_REJECTION", "Symbolic link traversal rejected.") from exc
        raise HarnessError("NOT_FOUND", "Requested file not accessible inside approved root.") from exc

    try:
        st = _verify_fd_inside_root(file_fd, root_real, root_dev)
        if not stat.S_ISREG(st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Non-regular file rejected.")
        os.set_blocking(file_fd, True)
        if require_single_link and st.st_nlink != 1:
            raise HarnessError("SAFETY_REJECTION", "Hard-linked file rejected.")
        if max_bytes is not None and st.st_size > max_bytes:
            raise HarnessError("BODY_TOO_LARGE", f"File exceeds bounded size limit ({max_bytes} bytes).")
        return file_fd, st
    except Exception:
        os.close(file_fd)
        raise


def read_jailed_bytes(
    root_dir: pathlib.Path,
    rel_parts: Iterable[str],
    *,
    max_bytes: int = 2 * 1024 * 1024,
    require_single_link: bool = True,
) -> Tuple[bytes, os.stat_result]:
    """Read bounded bytes from a descriptor-jailed regular file."""
    fd, st = open_jailed_readonly(
        root_dir,
        rel_parts,
        max_bytes=max_bytes,
        require_single_link=require_single_link,
    )
    try:
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise HarnessError("BODY_TOO_LARGE", "File grew past bounded size limit during read.")
            chunks.append(chunk)
        st2 = os.fstat(fd)
        if st2.st_ino != st.st_ino or st2.st_dev != st.st_dev:
            raise HarnessError("SAFETY_REJECTION", "File identity changed during read.")
        return b"".join(chunks), st2
    finally:
        os.close(fd)


def open_regular_executable(
    path: pathlib.Path,
    *,
    allow_multi_link: bool = False,
) -> Tuple[int, os.stat_result, str]:
    """Validate and open a candidate native executable without following symlinks on parent/leaf.

    Enforces Section 5.3 & R2-FS-04 executable validation:
    non-symlink ancestors/leaf, non-writable ancestors/parent, regular file, single link (unless allow_multi_link),
    non-group/world-writable, executable bit set, SHA-256 computed from fd.
    """
    abs_p = reject_untrusted_symlink_ancestors(path, check_leaf=True)
    name = abs_p.name
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise HarnessError("SAFETY_REJECTION", "Invalid executable basename.")

    parent = abs_p.parent
    # Verify ancestor directory permissions (parent strictly non-g/w-writable; higher ancestors non-g/w-writable unless root sticky).
    anc_parts = [p for p in parent.parts if p != "."]
    cur = pathlib.Path(anc_parts[0])
    for idx in range(len(anc_parts)):
        if idx > 0:
            cur = cur / anc_parts[idx]
        try:
            ast = os.lstat(cur)
        except OSError as exc:
            raise HarnessError("NOT_INSTALLED", f"Executable ancestor unavailable: {exc.strerror}") from exc
        if _is_darwin_system_alias(cur, ast):
            continue
        amode = stat.S_IMODE(ast.st_mode)
        if amode & 0o022:
            is_parent = idx == len(anc_parts) - 1
            if is_parent or not ((amode & stat.S_ISVTX) and ast.st_uid == 0):
                raise HarnessError("SAFETY_REJECTION", "Executable ancestor directory is group or world writable.")

    dir_fd = -1
    file_fd = -1
    try:
        dir_fd = os.open(str(parent), os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        dir_st = os.fstat(dir_fd)
        if stat.S_IMODE(dir_st.st_mode) & 0o022:
            raise HarnessError("SAFETY_REJECTION", "Executable parent directory is group or world writable.")
        file_fd = os.open(name, os.O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, dir_fd=dir_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Executable candidate is not a regular file.")
        os.set_blocking(file_fd, True)
        if not allow_multi_link and st.st_nlink != 1:
            raise HarnessError("SAFETY_REJECTION", "Hard-linked executable candidate rejected.")
        if st.st_uid not in (0, os.getuid()):
            raise HarnessError("SAFETY_REJECTION", "Executable candidate is not owned by current user or root.")
        if stat.S_IMODE(st.st_mode) & 0o022:
            raise HarnessError("SAFETY_REJECTION", "Executable candidate is group or world writable.")
        if not (stat.S_IMODE(st.st_mode) & 0o111):
            raise HarnessError("SAFETY_REJECTION", "Executable candidate lacks execute permission.")
        h = hashlib.sha256()
        while True:
            chunk = os.read(file_fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        digest = h.hexdigest()
        os.lseek(file_fd, 0, os.SEEK_SET)
        return file_fd, st, digest
    except HarnessError:
        if file_fd >= 0:
            os.close(file_fd)
        raise
    except OSError as exc:
        if file_fd >= 0:
            os.close(file_fd)
        if exc.errno in (20, 40, 62):
            raise HarnessError("SAFETY_REJECTION", "Symbolic link executable candidate rejected.") from exc
        raise HarnessError("NOT_INSTALLED", f"Executable candidate unavailable: {exc.strerror}") from exc
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)


def fsync_directory(directory: pathlib.Path) -> None:
    """Synchronize a directory descriptor where supported by the host OS."""
    flags = os.O_RDONLY | O_NOFOLLOW | O_CLOEXEC
    if O_DIRECTORY:
        flags |= O_DIRECTORY
    try:
        fd = os.open(str(directory), flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write_in_dir_fd(
    dir_fd: int,
    target_name: str,
    data: bytes,
    *,
    mode: int = 0o600,
    verify_readback: bool = True,
) -> str:
    """Perform descriptor-pinned temp-create -> fchmod -> write -> fsync -> replace -> dir fsync -> readback (R2-FS-04)."""
    if not target_name or target_name in (".", "..") or "/" in target_name or "\\" in target_name or "\x00" in target_name:
        raise HarnessError("SAFETY_REJECTION", "Unsafe target filename rejected.")

    dir_st = os.fstat(dir_fd)
    try:
        existing_st = os.stat(target_name, dir_fd=dir_fd, follow_symlinks=False)
        if stat.S_ISLNK(existing_st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Refusing atomic overwrite of symbolic link.")
        if not stat.S_ISREG(existing_st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Refusing atomic overwrite of non-regular file.")
    except FileNotFoundError:
        pass

    expected_digest = hashlib.sha256(data).hexdigest()
    tmp_name = f".tmp_{target_name}_{secrets.token_hex(8)}"

    fd = -1
    created_tmp = False
    try:
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            mode,
            dir_fd=dir_fd,
        )
        created_tmp = True
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise HarnessError("INTERNAL_ERROR", "Short write during atomic durability step.")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created_tmp = False
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    except Exception:
        if fd >= 0:
            os.close(fd)
        if created_tmp:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise

    if verify_readback:
        rb_fd = os.open(target_name, os.O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, dir_fd=dir_fd)
        try:
            st = os.fstat(rb_fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != os.getuid()
                or st.st_nlink != 1
                or st.st_dev != dir_st.st_dev
            ):
                raise HarnessError("SAFETY_REJECTION", "Readback verification detected unexpected file identity.")
            os.set_blocking(rb_fd, True)
            rb_chunks: List[bytes] = []
            while True:
                c = os.read(rb_fd, 65536)
                if not c:
                    break
                rb_chunks.append(c)
            actual_digest = hashlib.sha256(b"".join(rb_chunks)).hexdigest()
            if actual_digest != expected_digest:
                raise HarnessError("INTERNAL_ERROR", "Atomic write readback digest mismatch.")
        finally:
            os.close(rb_fd)

    return expected_digest


def _open_export_dir_fd(path: pathlib.Path, *, new_dir_mode: int = 0o700) -> int:
    """Open or create an external export directory WITHOUT mutating permissions on any existing directory (P1-05)."""
    abs_p = reject_untrusted_symlink_ancestors(path, check_leaf=True)
    parts = [p for p in abs_p.parts if p != "."]
    if not parts:
        raise HarnessError("SAFETY_REJECTION", "Empty directory path rejected.")

    base = pathlib.Path(parts[0])
    split_idx = 1
    for idx in range(1, len(parts)):
        cand = base / parts[idx]
        try:
            os.lstat(cand)
            base = cand
            split_idx = idx + 1
        except FileNotFoundError:
            break
        except OSError as exc:
            raise HarnessError("SAFETY_REJECTION", f"Unable to inspect directory ancestor: {exc.strerror}") from exc

    open_base = str(base)
    try:
        bst = os.lstat(base)
        if _is_darwin_system_alias(base, bst):
            open_base = os.path.realpath(open_base)
    except OSError as exc:
        raise HarnessError("SAFETY_REJECTION", f"Unable to inspect base directory: {exc.strerror}") from exc

    dir_flags = os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    try:
        cur_fd = os.open(open_base, dir_flags)
    except OSError as exc:
        raise HarnessError("SAFETY_REJECTION", f"Unable to open export directory safely: {exc.strerror}") from exc

    try:
        for comp in parts[split_idx:]:
            if not comp or comp in (".", "..") or "/" in comp or "\\" in comp or "\x00" in comp:
                raise HarnessError("SAFETY_REJECTION", "Unsafe directory component rejected.")
            try:
                os.mkdir(comp, new_dir_mode, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd

        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Export parent path exists and is not a directory.")
        # Never mutate permissions of an existing user-chosen output directory (P1-05).
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def atomic_write_export(
    target: pathlib.Path,
    data: bytes,
    *,
    mode: int = 0o600,
    verify_readback: bool = True,
) -> str:
    """Write an external user-selected export file atomically without changing existing parent dir permissions (P1-05)."""
    abs_t = reject_untrusted_symlink_ancestors(target, check_leaf=True)
    dir_fd = _open_export_dir_fd(abs_t.parent, new_dir_mode=0o700)
    try:
        return _atomic_write_in_dir_fd(dir_fd, abs_t.name, data, mode=mode, verify_readback=verify_readback)
    finally:
        os.close(dir_fd)


def atomic_write_private(
    target: pathlib.Path,
    data: bytes,
    *,
    mode: int = 0o600,
    verify_readback: bool = True,
) -> str:
    """Write durable private file atomically (Section 5.8 & R2-FS-04): pinned dir_fd + O_EXCL + fchmod + fsync + replace."""
    dir_fd = _open_private_dir_fd(target.parent, mode=0o700)
    try:
        return _atomic_write_in_dir_fd(dir_fd, target.name, data, mode=mode, verify_readback=verify_readback)
    finally:
        os.close(dir_fd)


def atomic_write_jailed(
    root_dir: pathlib.Path,
    rel_parts: Iterable[str],
    data: bytes,
    *,
    mode: int = 0o600,
    dir_mode: int = 0o700,
    verify_readback: bool = True,
) -> str:
    """Create missing subdirs and atomically write a file strictly inside root_dir via pinned dir_fd + O_NOFOLLOW (R2-FS-01)."""
    parts = list(rel_parts)
    if not parts:
        raise HarnessError("SAFETY_REJECTION", "Empty relative path rejected.")
    for part in parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
            raise HarnessError("SAFETY_REJECTION", "Unsafe path component rejected.")

    cur_fd, root_real, root_dev = _open_jailed_root_fd(root_dir)
    try:
        for dir_comp in parts[:-1]:
            try:
                os.mkdir(dir_comp, dir_mode, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(dir_comp, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (20, 40, 62):
                    raise HarnessError("SAFETY_REJECTION", "Symbolic link traversal rejected.") from exc
                raise HarnessError("SAFETY_REJECTION", f"Unable to open jailed subdirectory: {exc.strerror}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
            _verify_fd_inside_root(cur_fd, root_real, root_dev)

        return _atomic_write_in_dir_fd(cur_fd, parts[-1], data, mode=mode, verify_readback=verify_readback)
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def unlink_jailed_file(root_dir: pathlib.Path, rel_parts: Iterable[str]) -> bool:
    """Safely unlink one regular non-symlink file strictly inside root_dir using dir_fd + O_NOFOLLOW (R2-FS-01)."""
    parts = list(rel_parts)
    if not parts:
        raise HarnessError("SAFETY_REJECTION", "Empty relative path rejected.")
    for part in parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
            raise HarnessError("SAFETY_REJECTION", "Unsafe path component rejected.")

    cur_fd, root_real, root_dev = _open_jailed_root_fd(root_dir)
    try:
        for dir_comp in parts[:-1]:
            try:
                next_fd = os.open(dir_comp, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=cur_fd)
            except FileNotFoundError:
                return False
            except OSError as exc:
                if exc.errno in (20, 40, 62):
                    raise HarnessError("SAFETY_REJECTION", "Symbolic link traversal rejected.") from exc
                raise HarnessError("SAFETY_REJECTION", f"Unable to traverse jailed directory: {exc.strerror}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
            _verify_fd_inside_root(cur_fd, root_real, root_dev)

        leaf = parts[-1]
        try:
            st = os.stat(leaf, dir_fd=cur_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Refusing unlink of symbolic link.")
        if not stat.S_ISREG(st.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Refusing unlink of non-regular file.")
        if st.st_dev != root_dev:
            raise HarnessError("SAFETY_REJECTION", "Cross-device unlink rejected.")
        os.unlink(leaf, dir_fd=cur_fd)
        try:
            os.fsync(cur_fd)
        except OSError:
            pass
        return True
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def append_durable_line(
    target: pathlib.Path,
    line_bytes: bytes,
    *,
    max_file_bytes: int = 16 * 1024 * 1024,
) -> None:
    """Append one complete canonical line to a private 0600 file with dir_fd, O_NONBLOCK, st_nlink==1, size cap, and fsync."""
    if not line_bytes.endswith(b"\n"):
        raise HarnessError("INTERNAL_ERROR", "Durable journal line must terminate with LF.")
    name = target.name
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise HarnessError("SAFETY_REJECTION", "Unsafe append filename rejected.")

    dir_fd = _open_private_dir_fd(target.parent, mode=0o700)
    fd = -1
    prev_size = 0
    wrote_any = False
    try:
        dir_st = os.fstat(dir_fd)
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
            0o600,
            dir_fd=dir_fd,
        )
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.getuid()
            or st.st_nlink != 1
            or st.st_dev != dir_st.st_dev
        ):
            raise HarnessError("SAFETY_REJECTION", "Append target failed regular-file single-link ownership check.")
        os.set_blocking(fd, True)
        os.fchmod(fd, 0o600)
        prev_size = st.st_size
        if prev_size + len(line_bytes) > max_file_bytes:
            raise HarnessError("BODY_TOO_LARGE", f"Append would exceed durable file ceiling ({max_file_bytes} bytes).")
        view = memoryview(line_bytes)
        written = 0
        while written < len(line_bytes):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise HarnessError("INTERNAL_ERROR", "Short write during durable append.")
            wrote_any = True
            written += n
        os.fsync(fd)
        if prev_size == 0:
            try:
                os.fsync(dir_fd)
            except OSError:
                pass
    except OSError as exc:
        if fd >= 0 and wrote_any:
            try:
                os.ftruncate(fd, prev_size)
                os.fsync(fd)
            except OSError:
                pass
        if exc.errno in (6, 20, 40, 62):
            raise HarnessError("SAFETY_REJECTION", "Refusing append to symbolic link or non-regular FIFO.") from exc
        raise
    except Exception:
        if fd >= 0 and wrote_any:
            try:
                os.ftruncate(fd, prev_size)
                os.fsync(fd)
            except OSError:
                pass
        raise
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)
