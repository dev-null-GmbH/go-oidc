#!/usr/bin/env python3
"""Send bounded CI evidence over a collector-initiated TLS connection."""

import argparse
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import ssl
import shutil
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import zipfile

WAIT_SECONDS = 180
MAX_BYTES = 64 * 1024 * 1024
MAX_FILES = 256
MAX_DIRECTORIES = 256
MAX_PATH = 512
MAX_DAYS = 90
TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
POSITIVE_INT = re.compile(r"[1-9][0-9]{0,18}")
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
RESERVED = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])", re.I)
SENSITIVE_STEMS = {
    "auth", "credential", "credentials", "dockerconfig", "id_dsa", "id_ecdsa",
    "id_ed25519", "id_rsa", "kubeconfig", "netrc", "private-key", "private_key",
    "secret", "secrets", "service-account", "token", "tokens",
}
SENSITIVE_SUFFIXES = {".key", ".kubeconfig", ".p12", ".pfx", ".jks", ".kdbx"}
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
GO_IMAGE = "golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50"
class InvalidInput(ValueError):
    """The evidence, configuration or request violates the handoff contract."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InvalidInput from None


def safe_token(value):
    return TOKEN.fullmatch(value) and not value.endswith(".")


def safe_component(value):
    stem = value.lower().partition(".")[0]
    return (
        safe_token(value)
        and not RESERVED.fullmatch(stem)
        and stem not in SENSITIVE_STEMS
        and not any(value.lower().endswith(suffix) for suffix in SENSITIVE_SUFFIXES)
    )


def regular_file_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink


def read_file(directory, name, info, remaining):
    if info.st_size > remaining or info.st_nlink != 1:
        raise InvalidInput
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or regular_file_identity(opened) != regular_file_identity(info):
            raise InvalidInput
        data = stream.read(info.st_size + 1)
        if len(data) != info.st_size or regular_file_identity(os.fstat(stream.fileno())) != regular_file_identity(info):
            raise InvalidInput
    if PRIVATE_KEY.search(data):
        raise InvalidInput
    return data


def build_archive(path):
    files = []
    directories = 0
    source_bytes = 0
    seen_paths = set()
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root = os.open(path, directory_flags)
    try:
        device = os.fstat(root).st_dev

        def collect(directory, prefix):
            nonlocal directories, source_bytes
            with os.scandir(directory) as entries:
                for entry in entries:
                    name = entry.name
                    path = prefix + name
                    folded = path.lower()
                    if not safe_component(name) or len(path) > MAX_PATH or folded in seen_paths:
                        raise InvalidInput
                    seen_paths.add(folded)
                    info = entry.stat(follow_symlinks=False)
                    if info.st_dev != device:
                        raise InvalidInput
                    if stat.S_ISDIR(info.st_mode):
                        directories += 1
                        if directories > MAX_DIRECTORIES:
                            raise InvalidInput
                        child = os.open(name, directory_flags, dir_fd=directory)
                        try:
                            opened = os.fstat(child)
                            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                                raise InvalidInput
                            collect(child, path + "/")
                        finally:
                            os.close(child)
                        continue
                    if not stat.S_ISREG(info.st_mode) or len(files) == MAX_FILES:
                        raise InvalidInput
                    data = read_file(directory, name, info, MAX_BYTES - source_bytes)
                    source_bytes += len(data)
                    files.append((path, data))

        collect(root, "")
    finally:
        os.close(root)

    if not files:
        raise InvalidInput
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, mode="w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for path, data in sorted(files):
            member = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(member, data)
    if payload.tell() > MAX_BYTES:
        raise InvalidInput
    return payload.getvalue()


def bounded_int(value):
    if not POSITIVE_INT.fullmatch(value):
        raise InvalidInput
    return int(value)


def make_manifest(env, name, days, archive):
    repository = env["GITHUB_REPOSITORY"]
    owner, separator, repo = repository.partition("/")
    sha = env["GITHUB_SHA"]
    job = env["GITHUB_JOB"]
    if (
        not separator or not safe_token(owner) or not safe_token(repo)
        or not SHA.fullmatch(sha) or not safe_token(job) or not safe_token(name)
        or not 1 <= days <= MAX_DAYS
    ):
        raise InvalidInput
    return {
        "schema": 1,
        "repository": repository,
        "run_id": bounded_int(env["GITHUB_RUN_ID"]),
        "run_attempt": bounded_int(env["GITHUB_RUN_ATTEMPT"]),
        "sha": sha,
        "job": job,
        "name": name,
        "days": days,
        "size": len(archive),
        "sha256": hashlib.sha256(archive).hexdigest(),
    }


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InvalidInput
    return result


HERE = Path(__file__).resolve().parent
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
ISSUER_HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+actions\.githubusercontent\.com")


# GitHub's run service puts the plan and job identifiers after idtoken.
# Keep the empty segment intact. Normalizing the path changes the target.
GUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
RUN_TOKEN = re.compile(rf"/[0-9]{{1,20}}//idtoken/{GUID}/{GUID}", re.I | re.ASCII)


def token_target(raw_url, audience):
    if not raw_url.isascii() or any(ord(char) <= 32 or ord(char) >= 127 for char in raw_url):
        raise InvalidInput
    url = urlsplit(raw_url)
    if (
        url.scheme != "https" or not ISSUER_HOST.fullmatch(url.hostname or "")
        or url.netloc != url.hostname or url.fragment
        or not (url.path.lower().endswith("/idtoken") or RUN_TOKEN.fullmatch(url.path))
    ):
        raise InvalidInput
    pairs = parse_qsl(url.query, strict_parsing=True, keep_blank_values=True, max_num_fields=16)
    if any(key.lower() == "audience" for key, _ in pairs):
        raise InvalidInput
    pairs.append(("audience", audience))
    return url.hostname, urlunsplit(("", "", url.path, urlencode(pairs), ""))


def request_token(env, manifest):
    audience = "urn:d0:ci:rescan:v1:" + hashlib.sha256(manifest).hexdigest()
    host, path = token_target(env["ACTIONS_ID_TOKEN_REQUEST_URL"], audience)
    credential = env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,32768}", credential):
        raise InvalidInput
    connection = http.client.HTTPSConnection(host, timeout=10, context=ssl.create_default_context())
    try:
        connection.request("GET", path, headers={"Authorization": "Bearer " + credential})
        reply = connection.getresponse()
        if reply.status != 200:
            raise InvalidInput
        body = reply.read(32769)
        if len(body) > 32768:
            raise InvalidInput
        payload = json.loads(body, object_pairs_hook=unique_keys)
        value = payload["value"]
        if not isinstance(value, str) or not JWT.fullmatch(value) or len(value) > 24576:
            raise InvalidInput
        return value
    finally:
        connection.close()


def build_helper(directory):
    source = HERE / "transfer.go"
    binary = directory / "transfer"
    env = {"PATH": os.defpath + ":/usr/local/bin:/usr/local/go/bin:/opt/homebrew/bin",
           "HOME": str(directory), "GOTOOLCHAIN": "local", "GOENV": "off",
           "GO111MODULE": "off", "CGO_ENABLED": "0", "GOCACHE": str(directory / "cache")}
    go = shutil.which("go")
    if go and subprocess.run([go, "version"], env=env, capture_output=True, timeout=5,
                             check=True).stdout.split()[2:3] == [b"go1.27.5"]:
        subprocess.run([go, "build", "-trimpath", "-buildvcs=false", "-o", str(binary), str(source)],
                       env=env, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=180, check=True)
    else:
        script = """
set -eu
umask 077
cd /work
cat >transfer.go
test "$(go env GOVERSION)" = go1.27.5
go build -trimpath -buildvcs=false -o transfer transfer.go
test "$(wc -c < transfer)" -le 33554432
cat transfer
"""
        cmd = ["docker", "run", "--rm", "--pull=never", "--platform=linux/amd64", "--network=none",
               "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none",
               "--user=65534:65534", "--pids-limit=128", "--memory=1536m", "--cpus=2",
               "--tmpfs=/work:rw,exec,nosuid,nodev,size=768m,uid=65534,gid=65534,mode=0700",
               "-e", "HOME=/work", "-e", "TMPDIR=/work", "-e", "CGO_ENABLED=0",
               "-e", "GOCACHE=/work/cache", "-e", "GOTOOLCHAIN=local", "-e", "GO111MODULE=off",
               "-i", "--entrypoint=/bin/sh", GO_IMAGE, "-c", script]
        with source.open("rb") as src, binary.open("xb") as out:
            if os.fstat(src.fileno()).st_size > 64 * 1024:
                raise InvalidInput
            docker_keys = ("PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST", "DOCKER_CONTEXT",
                           "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY")
            docker_env = {key: os.environ[key] for key in docker_keys if key in os.environ}
            subprocess.run(cmd, env=docker_env, stdin=src, stdout=out,
                           stderr=subprocess.DEVNULL, timeout=180, check=True)
        binary.chmod(0o700)
    return binary


def main():
    parser = Parser()
    parser.add_argument("directory")
    parser.add_argument("name")
    parser.add_argument("--days", required=True, type=bounded_int)
    stage = "archive"
    try:
        args = parser.parse_args()
        archive = build_archive(args.directory.rstrip("/") or "/")
        manifest = make_manifest(os.environ, args.name, args.days, archive)
        wire = json.dumps(manifest, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        with tempfile.TemporaryDirectory() as work:
            stage = "compiler"
            binary = build_helper(Path(work))
            stage = "oidc"
            token = request_token(os.environ, wire)
            frame = token.encode("ascii") + b"\n" + wire + b"\n"
            stage = "transfer"
            result = subprocess.run([str(binary), str(HERE / "evidence-root.pem"), str(HERE / "receipt-public.pem")],
                                    input=frame + archive, env={}, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=WAIT_SECONDS + 5, check=True)
        stage = "receipt"
        receipt_digest = result.stdout.decode("ascii").rstrip("\n")
        if not DIGEST.fullmatch(receipt_digest):
            raise InvalidInput
        print(json.dumps({"sha256": manifest["sha256"], "receipt_sha256": receipt_digest}, separators=(",", ":")))
        return 0
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, http.client.HTTPException,
            zipfile.LargeZipFile, subprocess.SubprocessError):
        print("Evidence handoff failed at", stage, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
