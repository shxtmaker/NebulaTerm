"""Disposable loopback SSH/SFTP fixture; never invokes a user shell or SSH config."""

import argparse
import asyncio
import csv
import json
import os
from pathlib import Path
import posixpath
import socket
import stat
import subprocess
import time

import asyncssh


USER = "ssh-fixture"
SEED_BYTES = b"fixture-file\x00\r\n\xff\x80"
SEED_NAMES = (
    ".hidden",
    "two words.txt",
    "文档-é.txt",
    "item[ab].txt",
    "itema.txt",
    "itemb.txt",
    "choice{red,blue}.txt",
    "choicered.txt",
    "choiceblue.txt",
)


def generate_key(root, name):
    key = asyncssh.generate_private_key("ssh-ed25519")
    path = root / name
    # Exclusive creation: only newly generated fixture keys can be chmod/ACL'd.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key.export_private_key("openssh"))
    if os.name == "nt":
        identity = subprocess.run(
            ["whoami.exe", "/user", "/fo", "csv", "/nh"],
            check=True, capture_output=True, text=True, timeout=10,
        )
        sid = next(csv.reader([identity.stdout.strip()]))[1]
        subprocess.run(
            ["icacls.exe", str(path), "/inheritance:r", "/grant:r", f"*{sid}:F"],
            check=True, capture_output=True, timeout=10,
        )
    with path.with_suffix(".pub").open("xb") as stream:
        stream.write(key.export_public_key("openssh"))
    return key


class FixtureSFTP(asyncssh.SFTPServer):
    def __init__(self, chan, chroot=None):
        super().__init__(chan, chroot=chroot)
        self._file_modes = {}
        self._write_modes = {}

    def _chroot_root(self):
        if not self._chroot:
            return None
        text = os.fsdecode(self._chroot)
        if os.name == "nt" and text.startswith("/") and len(text) > 2 and text[2] == ":":
            text = text[1:]
        return Path(text)

    def _local_fs_path(self, sftp_path):
        mapped = self.map_path(sftp_path)
        if os.name == "nt":
            text = os.fsdecode(mapped)
            if text.startswith("/") and len(text) > 2 and text[2] == ":":
                text = text[1:]
            return text.replace("/", "\\")
        return mapped

    def _virtual_symlinks(self):
        chroot_root = self._chroot_root()
        if chroot_root is None:
            return {}
        manifest = chroot_root.parent / "fixture-symlinks.json"
        if not manifest.is_file():
            return {}
        with manifest.open("r", encoding="utf-8") as stream:
            data = json.load(stream)
        return {
            posixpath.normpath(posixpath.join("/", k.replace("\\", "/"))): str(v)
            for k, v in data.items()
        }

    def _norm_sftp_path(self, path):
        text = os.fsdecode(path).replace("\\", "/")
        return posixpath.normpath(posixpath.join("/", text))

    def _attrs_from_stat(self, st):
        attrs = asyncssh.SFTPAttrs.from_local(st)
        # Windows NTFS 符号链接/目录联接点（IO_REPARSE_TAG_MOUNT_POINT / IO_REPARSE_TAG_SYMLINK）
        if getattr(st, "st_reparse_tag", 0) in (0xA0000003, 0xA000000C) and not stat.S_ISLNK(
            st.st_mode
        ):
            attrs.type = asyncssh.FILEXFER_TYPE_SYMLINK
            attrs.permissions = (st.st_mode & 0o777) | stat.S_IFLNK
        return attrs

    def _virtual_symlink_attrs(self, target):
        now = int(time.time())
        return asyncssh.SFTPAttrs(
            type=asyncssh.FILEXFER_TYPE_SYMLINK,
            size=len(target.encode("utf-8")),
            uid=0,
            gid=0,
            permissions=stat.S_IFLNK | 0o777,
            atime=now,
            mtime=now,
            nlink=1,
        )

    def _match_virtual_symlink(self, sftp_path):
        norm = self._norm_sftp_path(sftp_path)
        symlinks = self._virtual_symlinks()
        if norm in symlinks:
            return norm, symlinks[norm], ""
        for link_path, target in symlinks.items():
            prefix = link_path.rstrip("/") + "/"
            if norm.startswith(prefix):
                return link_path, target, norm[len(prefix):]
        return None

    def _resolve_virtual_target(self, link_path, target, remainder):
        if target.startswith("/"):
            resolved_virtual = posixpath.normpath(
                posixpath.join(target, remainder) if remainder else target
            )
            return True, resolved_virtual.encode("utf-8"), None
        chroot_root = self._chroot_root()
        assert chroot_root is not None
        link_parent = posixpath.dirname(link_path).lstrip("/")
        base = chroot_root / link_parent if link_parent else chroot_root
        resolved_fs = Path(os.path.realpath(base / target / remainder if remainder else base / target))
        chroot_real = Path(os.path.realpath(chroot_root))
        try:
            rel = resolved_fs.relative_to(chroot_real)
            virt = "/" + rel.as_posix() if str(rel) != "." else "/"
            return True, virt.encode("utf-8"), None
        except ValueError:
            return False, None, resolved_fs

    def _register_file(self, path, file_obj):
        norm = path.replace(b"\\", b"/")
        parts = [p for p in norm.split(b"/") if p]
        name = posixpath.basename(norm)
        if name.startswith(b"slow-"):
            size = os.fstat(file_obj.fileno()).st_size
            # 按文件大小拆分为约 32 个分片，每片短暂异步让出，确保总耗时 >2 秒且持续产生进度。
            chunk = max(4096, min(65536, (size + 31) // 32))
            self._file_modes[id(file_obj)] = ("slow", chunk, size)
        elif name.startswith(b"stall-"):
            size = os.fstat(file_obj.fileno()).st_size
            chunk = min(4096, max(1, size // 2)) if size > 0 else 0
            self._file_modes[id(file_obj)] = ("stall", chunk, size)
        if b"slow-upload" in parts:
            self._write_modes[id(file_obj)] = ["slow", 0, False]
        elif b"stall-upload" in parts:
            self._write_modes[id(file_obj)] = ["stall", 0, False]

    def open(self, path, pflags, attrs):
        file_obj = super().open(path, pflags, attrs)
        self._register_file(path, file_obj)
        return file_obj

    def open56(self, path, desired_access, flags, attrs):
        file_obj = super().open56(path, desired_access, flags, attrs)
        self._register_file(path, file_obj)
        return file_obj

    async def close(self, file_obj):
        self._file_modes.pop(id(file_obj), None)
        mode = self._write_modes.pop(id(file_obj), None)
        if mode is not None and mode[0] == "stall" and mode[1] > 0 and not mode[2]:
            # 与客户端写分包大小解耦（例如 OpenSSH 10.2 默认 256 KiB 单包写完场景）：
            # 只要首包已写入但尚未进入后续 write 停滞，则在 close 阶段挂起等待通道关闭。
            mode[2] = True
            try:
                await asyncio.wait_for(self.channel.wait_closed(), timeout=60.0)
            except asyncio.TimeoutError:
                pass
            finally:
                super().close(file_obj)
            raise asyncssh.SFTPFailure("Fixture stalled close timed out")
        return super().close(file_obj)

    async def write(self, file_obj, offset, data):
        mode = self._write_modes.get(id(file_obj))
        if mode is not None:
            kind, count, _stalled = mode
            mode[1] = count + 1
            if kind == "slow":
                written = super().write(file_obj, offset, data)
                file_obj.flush()
                await asyncio.sleep(0.06)
                return written
            if kind == "stall":
                if count == 0:
                    written = super().write(file_obj, offset, data)
                    file_obj.flush()
                    return written
                mode[2] = True
                try:
                    await asyncio.wait_for(self.channel.wait_closed(), timeout=60.0)
                except asyncio.TimeoutError:
                    pass
                raise asyncssh.SFTPFailure("Fixture stalled write timed out")
        return super().write(file_obj, offset, data)

    def _should_fail_commit_rename(self, oldpath, newpath):
        old_parts = [p for p in oldpath.replace(b"\\", b"/").split(b"/") if p]
        new_parts = [p for p in newpath.replace(b"\\", b"/").split(b"/") if p]
        if not old_parts:
            return False
        if b"fail-rollback" in old_parts:
            if old_parts[-1].endswith(b".part") or b".nebulaterm-bak-" in old_parts[-1]:
                return True
        if not old_parts[-1].endswith(b".part"):
            return False
        if b"fail-commit" in old_parts:
            return True
        if new_parts and new_parts[-1].startswith(b"fail-commit-"):
            return True
        return False

    def rename(self, oldpath, newpath):
        new_parts = [p for p in newpath.replace(b"\\", b"/").split(b"/") if p]
        if self._should_fail_commit_rename(oldpath, newpath):
            raise asyncssh.SFTPFailure("Fixture simulated commit rename failure")
        if b"v3-only" in new_parts and os.path.lexists(self._local_fs_path(newpath)):
            raise asyncssh.SFTPFailure("Fixture SFTP v3 rename refuses existing target")
        return super().rename(oldpath, newpath)

    def posix_rename(self, oldpath, newpath):
        new_parts = [p for p in newpath.replace(b"\\", b"/").split(b"/") if p]
        if self._should_fail_commit_rename(oldpath, newpath):
            raise asyncssh.SFTPFailure("Fixture simulated commit rename failure")
        if b"v3-only" in new_parts:
            return self.rename(oldpath, newpath)
        return super().posix_rename(oldpath, newpath)

    def lstat(self, path):
        matched = self._match_virtual_symlink(path)
        if matched is not None:
            link_path, target, remainder = matched
            if not remainder:
                return self._virtual_symlink_attrs(target)
            in_chroot, virt, local_fs = self._resolve_virtual_target(link_path, target, remainder)
            if in_chroot:
                return super().lstat(virt)
            return self._attrs_from_stat(os.lstat(local_fs))
        return self._attrs_from_stat(os.lstat(self._local_fs_path(path)))

    def stat(self, path):
        matched = self._match_virtual_symlink(path)
        if matched is not None:
            link_path, target, remainder = matched
            in_chroot, virt, _local_fs = self._resolve_virtual_target(link_path, target, remainder)
            if not in_chroot:
                raise asyncssh.SFTPNoSuchFile("File not found")
            return super().stat(virt)
        return super().stat(path)

    def realpath(self, path):
        matched = self._match_virtual_symlink(path)
        if matched is not None:
            link_path, target, remainder = matched
            in_chroot, virt, _local_fs = self._resolve_virtual_target(link_path, target, remainder)
            if not in_chroot:
                raise asyncssh.SFTPNoSuchFile("File not found")
            return super().realpath(virt)
        return super().realpath(path)

    def readlink(self, path):
        matched = self._match_virtual_symlink(path)
        if matched is not None:
            _link_path, target, remainder = matched
            if not remainder:
                return target.encode("utf-8")
        return super().readlink(path)

    async def read(self, file_obj, offset, size):
        mode = self._file_modes.get(id(file_obj))
        if mode is not None:
            kind, chunk, total_size = mode
            if kind == "slow":
                if offset < total_size:
                    await asyncio.sleep(0.08)
                return super().read(file_obj, offset, min(size, chunk))
            if kind == "stall":
                if offset == 0 and chunk > 0:
                    return super().read(file_obj, offset, min(size, chunk))
                # 返回首个分片后阻塞等待通道关闭，用于复现无进度停滞场景。
                try:
                    await asyncio.wait_for(self.channel.wait_closed(), timeout=60.0)
                except asyncio.TimeoutError:
                    pass
                raise asyncssh.SFTPFailure("Fixture stalled read timed out")
        return super().read(file_obj, offset, size)

    async def scandir(self, path):
        if path.rstrip(b"/").split(b"/")[-1] == b"denied-directory":
            raise asyncssh.SFTPPermissionDenied("Fixture denies directory listing")
        # Optional deterministic stall so UI tests can observe a running job.
        delay = float(os.environ.get("FIXTURE_SLOW_LIST_SECS", "0"))
        if delay and path.rstrip(b"/") in (b"", b".", b"/"):
            await asyncio.sleep(delay)
        matched = self._match_virtual_symlink(path)
        if matched is not None:
            link_path, target, remainder = matched
            in_chroot, virt, _local_fs = self._resolve_virtual_target(link_path, target, remainder)
            if not in_chroot:
                raise asyncssh.SFTPNoSuchFile("File not found")
            scan_virt = virt
        else:
            scan_virt = path
        norm_dir = self._norm_sftp_path(scan_virt)
        symlinks = self._virtual_symlinks()
        virtual_children = {
            posixpath.basename(k): v
            for k, v in symlinks.items()
            if posixpath.dirname(k) == norm_dir
        }
        for name in (b".", b".."):
            yield await self._to_sftpname(scan_virt, name)
        with os.scandir(self._local_fs_path(scan_virt)) as entries:
            for entry in entries:
                entry_name = os.fsdecode(entry.name)
                if entry_name in virtual_children:
                    continue
                filename = os.fsencode(entry_name)
                attrs = self._attrs_from_stat(entry.stat(follow_symlinks=False))
                yield asyncssh.SFTPName(filename, attrs=attrs)
        for name, target in virtual_children.items():
            yield asyncssh.SFTPName(
                name.encode("utf-8"),
                attrs=self._virtual_symlink_attrs(target),
            )


class FixtureServer(asyncssh.SSHServer):
    def __init__(
        self,
        client_key,
        echo_port,
        remote_socket,
        remote_port,
        *,
        allow_pubkey=True,
        allowed_password=None,
        password_log=None,
        extra_forward_ports=(),
    ):
        self.client_key = client_key
        self.echo_port = echo_port
        self.remote_socket = remote_socket
        self.remote_port = remote_port
        self.allow_pubkey = allow_pubkey
        self.allowed_password = allowed_password
        self.password_log = password_log
        self.extra_forward_ports = set(extra_forward_ports)

    def begin_auth(self, username):
        return True

    def public_key_auth_supported(self):
        return self.allow_pubkey

    def validate_public_key(self, username, key):
        return self.allow_pubkey and username == USER and key == self.client_key

    def password_auth_supported(self):
        return self.allowed_password is not None

    def validate_password(self, username, password):
        if self.password_log is not None:
            with self.password_log.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({"username": username, "password": password}) + "\n")
        return self.allowed_password is not None and username == USER and password == self.allowed_password

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        # No DNS resolution and no connections to unrelated loopback services.
        return dest_host == "127.0.0.1" and (
            dest_port == self.echo_port or dest_port in self.extra_forward_ports
        )

    def server_requested(self, listen_host, listen_port):
        if listen_host != "127.0.0.1" or listen_port != self.remote_port:
            return False
        # Reserve the designated ephemeral port until the actual SSH request.
        self.remote_socket.close()
        return True


async def shell(process):
    if process.command is not None:
        process.stderr.write("FIXTURE-EXEC-REJECTED\n")
        process.exit(126)
        return
    process.stdout.write("\x1b[32mFIXTURE-SHELL-READY\x1b[0m\n")
    async for line in process.stdin:
        command = line.strip()
        if command == "ping":
            # This response cannot be mistaken for terminal input echo.
            process.stdout.write("SSH-FIXTURE-PONG-7f3a\n")
        elif command == "exit":
            process.stdout.write("FIXTURE-GOODBYE\n")
            process.exit(0)
            return
        else:
            process.stdout.write("FIXTURE-COMMAND-REJECTED\n")
    process.exit(0)


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


def publish(ready_file, metadata):
    temporary = ready_file.with_suffix(".tmp")
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(metadata, stream, indent=2, ensure_ascii=True)
        stream.write("\n")
    os.replace(temporary, ready_file)


async def serve(
    root,
    ready_file,
    port=0,
    *,
    allow_pubkey=True,
    allowed_password=None,
    password_log=None,
    extra_forward_ports=(),
):
    if not root.is_dir() or ready_file.parent != root or ready_file.exists():
        raise ValueError("Use a fresh temporary root and a new ready-file within it")
    # A newly created tree contains no pre-existing links escaping the chroot.
    files = root / "sftp"
    files.mkdir()
    for name in SEED_NAMES:
        (files / name).write_bytes(SEED_BYTES)
    (files / "folder [ab] {red,blue}").mkdir()
    (root / "outside-sentinel.txt").write_bytes(b"OUTSIDE-SFTP-ROOT")
    server_key = generate_key(root, "server_key")
    client_key = generate_key(root, "client_key").convert_to_public()
    changed_key = generate_key(root, "changed_key")
    remote_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    remote_socket.bind(("127.0.0.1", 0))
    remote_port = remote_socket.getsockname()[1]
    echo_server = await asyncio.start_server(echo, "127.0.0.1", 0)
    echo_port = echo_server.sockets[0].getsockname()[1]
    listener = None

    async def listen(key, port):
        # Explicit config=None avoids reading system or user server config.
        # Other SSHServer forwarding/auth callbacks reject requests by default.
        return await asyncssh.create_server(
            lambda: FixtureServer(
                client_key,
                echo_port,
                remote_socket,
                remote_port,
                allow_pubkey=allow_pubkey,
                allowed_password=allowed_password,
                password_log=password_log,
                extra_forward_ports=extra_forward_ports,
            ),
            "127.0.0.1", port,
            config=None,
            server_host_keys=[key],
            public_key_auth=allow_pubkey,
            password_auth=allowed_password is not None,
            kbdint_auth=False,
            host_based_auth=False,
            gss_auth=False,
            gss_kex=False,
            agent_forwarding=False,
            x11_forwarding=False,
            process_factory=shell,
            sftp_factory=lambda channel: FixtureSFTP(
                channel, chroot=os.fsencode(files)
            ),
            allow_scp=False,
            login_timeout=15,
        )

    try:
        listener = await listen(server_key, port)
        metadata = {
            "port": listener.get_port(),
            "echo_port": echo_port,
            "remote_port": remote_port,
            "private_key_path": str(root / "client_key"),
            "server_public_key": server_key.export_public_key().decode("ascii").strip(),
            "generation": 0,
        }
        publish(ready_file, metadata)
        print(f"Fixture ready on 127.0.0.1:{metadata['port']}", flush=True)
        while True:
            # Only the test parent can request rotation, via its private TEMP.
            request = root / "rotate.request"
            if request.exists() and metadata["generation"] == 0:
                request.unlink()
                listener.close()
                await listener.wait_closed()
                listener = await listen(changed_key, metadata["port"])
                metadata["generation"] = 1
                metadata["server_public_key"] = changed_key.export_public_key().decode("ascii").strip()
                publish(ready_file, metadata)
                print("Fixture host key rotated on the same SSH port", flush=True)
            await asyncio.sleep(0.05)
    finally:
        if listener is not None:
            listener.close()
            await listener.wait_closed()
        echo_server.close()
        await echo_server.wait_closed()
        remote_socket.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--ready-file", required=True, type=Path)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--no-pubkey", action="store_true")
    parser.add_argument("--allow-password", type=str, default=None)
    parser.add_argument("--password-log", type=Path, default=None)
    parser.add_argument("--allow-tcp-forward-port", type=int, action="append", default=[])
    args = parser.parse_args()
    asyncio.run(
        serve(
            args.root.resolve(),
            args.ready_file.resolve(),
            args.port,
            allow_pubkey=not args.no_pubkey,
            allowed_password=args.allow_password,
            password_log=args.password_log.resolve() if args.password_log else None,
            extra_forward_ports=args.allow_tcp_forward_port,
        )
    )


if __name__ == "__main__":
    main()
