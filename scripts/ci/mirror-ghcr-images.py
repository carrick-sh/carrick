#!/usr/bin/env python3
"""Idempotent, exact-digest OCI image mirror from upstream registries to GHCR (#4176).

Reads `docs/ci/mirror-images.toml`, mirrors every declared single-arch OCI
manifest or multi-arch OCI image index into `ghcr.io/carrick-sh/ci-mirror/*`
without re-encoding manifest bytes, and verifies after every push that the
mirror serves the exact upstream digest.

Usage:
  GHCR_USERNAME=<user> GHCR_TOKEN=<pat-with-write-packages> \\
    scripts/ci/mirror-ghcr-images.py [--dry-run | --verify-only] [--filter NAME]

Environment:
  GHCR_TOKEN / GITHUB_TOKEN  Token with `write:packages` for pushing to GHCR.
  GHCR_USERNAME              GitHub username for Basic auth to GHCR token endpoint
                             (defaults to `carrick-sh`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ACCEPT_MANIFESTS = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
ALLOWED_MIRROR_HOST = "ghcr.io"
ALLOWED_MIRROR_BASE_URL = f"https://{ALLOWED_MIRROR_HOST}"
ALLOWED_MIRROR_NAMESPACE = "carrick-sh/ci-mirror"
ALLOWED_MIRROR_PREFIX = f"{ALLOWED_MIRROR_NAMESPACE}/"
ALLOWED_MIRROR_REPO_PREFIX = f"{ALLOWED_MIRROR_HOST}/{ALLOWED_MIRROR_PREFIX}"
ALLOWED_UPSTREAM_REGISTRIES = frozenset({"registry-1.docker.io"})
ALLOWED_REGISTRY_HOSTS = frozenset({ALLOWED_MIRROR_HOST}) | ALLOWED_UPSTREAM_REGISTRIES
OCI_REPO_PATH_RE = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$"
)
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
OCI_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
BEARER_PARAM_RE = re.compile(r'([a-zA-Z0-9_]+)="([^"]*)"')
CHUNK_SIZE = 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(NoRedirect)
_DEFAULT_OPENER = urllib.request.build_opener()


def sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def validate_mirror_repo(mirror_repo: str) -> tuple[str, str]:
    """Validate and split `mirror_repo`, refusing anything outside `ghcr.io/carrick-sh/ci-mirror/*`."""
    if not isinstance(mirror_repo, str) or not mirror_repo.startswith(ALLOWED_MIRROR_REPO_PREFIX):
        raise ValueError(
            f"disallowed mirror_repo {mirror_repo!r}: destination must be under {ALLOWED_MIRROR_REPO_PREFIX}*"
        )
    leaf = mirror_repo[len(ALLOWED_MIRROR_REPO_PREFIX) :]
    if not leaf or not OCI_REPO_PATH_RE.fullmatch(leaf):
        raise ValueError(
            f"disallowed mirror_repo {mirror_repo!r}: destination must be under {ALLOWED_MIRROR_REPO_PREFIX}<repo>"
        )
    return ALLOWED_MIRROR_BASE_URL, f"{ALLOWED_MIRROR_PREFIX}{leaf}"


def validate_upstream_registry(upstream_registry: str) -> str:
    """Validate `upstream_registry` against the manifest's allowed upstream registry."""
    if not isinstance(upstream_registry, str) or upstream_registry not in ALLOWED_UPSTREAM_REGISTRIES:
        allowed = ", ".join(sorted(ALLOWED_UPSTREAM_REGISTRIES))
        raise ValueError(
            f"disallowed upstream_registry {upstream_registry!r}: must be one of [{allowed}]"
        )
    return f"https://{upstream_registry}"


def validate_upstream_repo(upstream_repo: str) -> str:
    if not isinstance(upstream_repo, str) or not OCI_REPO_PATH_RE.fullmatch(upstream_repo):
        raise ValueError(f"invalid upstream_repo: {upstream_repo!r}")
    return upstream_repo


def validate_digest(digest: str) -> str:
    if not isinstance(digest, str) or not SHA256_DIGEST_RE.fullmatch(digest):
        raise ValueError(f"invalid sha256 digest: {digest!r}")
    return digest


def validate_tag(tag: str | None) -> str | None:
    if tag is None:
        return None
    if not isinstance(tag, str) or not OCI_TAG_RE.fullmatch(tag):
        raise ValueError(f"invalid mirror_tag: {tag!r}")
    return tag


def validate_registry_base_url(base_url: str, *, allow_credentials: bool = False) -> str:
    """Ensure a registry client only ever speaks HTTPS to an allowed production registry origin."""
    if not isinstance(base_url, str):
        raise ValueError(f"invalid registry base_url: {base_url!r}")
    normalized = base_url.rstrip("/")
    parsed = urllib.parse.urlparse(normalized)
    if (
        parsed.scheme != "https"
        or "@" in parsed.netloc
        or parsed.netloc not in ALLOWED_REGISTRY_HOSTS
        or parsed.path
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            f"disallowed registry base_url {base_url!r}: must be https://<allowed-registry>"
        )
    if allow_credentials and parsed.netloc != ALLOWED_MIRROR_HOST:
        raise ValueError(
            f"refusing to attach mirror credentials to non-mirror registry {base_url!r}"
        )
    return normalized


def validate_mirror_target(mirror: RegistryClient, mirror_repo_path: str) -> None:
    if mirror.base_url != ALLOWED_MIRROR_BASE_URL:
        raise ValueError(
            f"disallowed mirror client {mirror.base_url!r}: destination must be {ALLOWED_MIRROR_REPO_PREFIX}*"
        )
    if not isinstance(mirror_repo_path, str) or not mirror_repo_path.startswith(ALLOWED_MIRROR_PREFIX):
        raise ValueError(
            f"disallowed mirror repo path {mirror_repo_path!r}: destination must be under {ALLOWED_MIRROR_REPO_PREFIX}*"
        )
    leaf = mirror_repo_path[len(ALLOWED_MIRROR_PREFIX) :]
    if not leaf or not OCI_REPO_PATH_RE.fullmatch(leaf):
        raise ValueError(
            f"disallowed mirror repo path {mirror_repo_path!r}: destination must be under {ALLOWED_MIRROR_REPO_PREFIX}<repo>"
        )


def validate_upstream_target(upstream: RegistryClient, upstream_repo: str) -> None:
    allowed_urls = {f"https://{host}" for host in ALLOWED_UPSTREAM_REGISTRIES}
    if upstream.base_url not in allowed_urls:
        allowed = ", ".join(sorted(ALLOWED_UPSTREAM_REGISTRIES))
        raise ValueError(
            f"disallowed upstream client {upstream.base_url!r}: must be one of [{allowed}]"
        )
    validate_upstream_repo(upstream_repo)


def parse_bearer_challenge(header: str) -> dict[str, str]:
    if not header.lower().startswith("bearer "):
        return {}
    return dict(BEARER_PARAM_RE.findall(header[len("bearer ") :]))


class RegistryClient:
    """Minimal OCI Distribution Spec v2 client preserving exact manifest bytes."""

    def __init__(
        self,
        base_url: str,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        self.base_url = validate_registry_base_url(base_url, allow_credentials=bool(password))
        self.username = username
        self.password = password
        self._tokens: dict[tuple[str, str], str] = {}

    def _fetch_bearer_token(self, challenge: dict[str, str]) -> str:
        realm = challenge.get("realm")
        if not realm:
            raise RuntimeError(f"WWW-Authenticate challenge missing realm: {challenge!r}")
        realm_parsed = urllib.parse.urlparse(realm)
        if realm_parsed.scheme != "https" or not realm_parsed.netloc:
            raise RuntimeError(f"refusing non-HTTPS token realm: {realm!r}")
        if self.password and realm_parsed.netloc != ALLOWED_MIRROR_HOST:
            raise RuntimeError(
                f"refusing to send mirror credentials to non-mirror token realm: {realm!r}"
            )
        params = {}
        if "service" in challenge:
            params["service"] = challenge["service"]
        if "scope" in challenge:
            params["scope"] = challenge["scope"]
        url = realm
        if params:
            sep = "&" if "?" in realm else "?"
            url = f"{realm}{sep}{urllib.parse.urlencode(params)}"
        headers = {}
        if self.password:
            user = self.username or "carrick-sh"
            creds = base64.b64encode(f"{user}:{self.password}".encode()).decode("ascii")
            headers["Authorization"] = f"Basic {creds}"
        req = urllib.request.Request(url, headers=headers)
        with _DEFAULT_OPENER.open(req, timeout=60) as resp:
            payload = json.loads(resp.read())
        token = payload.get("token") or payload.get("access_token")
        if not token:
            raise RuntimeError(f"token endpoint {realm} returned no token")
        return token

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        scope_key: tuple[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        url = (
            path_or_url
            if path_or_url.startswith(("http://", "https://"))
            else f"{self.base_url}{path_or_url}"
        )
        req_headers = dict(headers or {})
        if scope_key and scope_key in self._tokens:
            req_headers["Authorization"] = f"Bearer {self._tokens[scope_key]}"

        for attempt in range(2):
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            try:
                with _NO_REDIRECT_OPENER.open(req, timeout=120) as resp:
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return resp.status, resp_headers, resp.read()
            except urllib.error.HTTPError as err:
                resp_headers = {k.lower(): v for k, v in err.headers.items()}
                if err.code in (301, 302, 303, 307, 308) and follow_redirects:
                    loc = resp_headers.get("location")
                    if not loc:
                        raise
                    target = urllib.parse.urljoin(url, loc)
                    # Strip registry Authorization header on cross-origin CDN redirects.
                    redirect_headers = dict(req_headers)
                    if urllib.parse.urlparse(target).netloc != urllib.parse.urlparse(url).netloc:
                        redirect_headers.pop("Authorization", None)
                    return self.request(
                        method,
                        target,
                        headers=redirect_headers,
                        data=data,
                        scope_key=None,
                        follow_redirects=True,
                    )
                if err.code == 401 and attempt == 0:
                    challenge = parse_bearer_challenge(resp_headers.get("www-authenticate", ""))
                    if challenge:
                        token = self._fetch_bearer_token(challenge)
                        if scope_key:
                            self._tokens[scope_key] = token
                        req_headers["Authorization"] = f"Bearer {token}"
                        continue
                body = err.read()
                return err.code, resp_headers, body
        raise RuntimeError(f"request {method} {url} exhausted auth retries")

    def head_manifest(self, repo: str, ref: str) -> tuple[int, dict[str, str]]:
        status, headers, _ = self.request(
            "HEAD",
            f"/v2/{repo}/manifests/{ref}",
            headers={"Accept": ACCEPT_MANIFESTS},
            scope_key=(repo, "pull"),
        )
        return status, headers

    def get_manifest(self, repo: str, ref: str) -> tuple[str, str, bytes]:
        status, headers, body = self.request(
            "GET",
            f"/v2/{repo}/manifests/{ref}",
            headers={"Accept": ACCEPT_MANIFESTS},
            scope_key=(repo, "pull"),
        )
        if status != 200:
            raise RuntimeError(
                f"GET {self.base_url}/v2/{repo}/manifests/{ref} failed ({status}): {body[:400]!r}"
            )
        content_type = headers.get("content-type", "application/vnd.oci.image.manifest.v1+json")
        header_digest = headers.get("docker-content-digest", "")
        return content_type, header_digest, body

    def put_manifest(self, repo: str, ref: str, content_type: str, body: bytes) -> str:
        status, headers, resp_body = self.request(
            "PUT",
            f"/v2/{repo}/manifests/{ref}",
            headers={
                "Content-Type": content_type,
                "Content-Length": str(len(body)),
            },
            data=body,
            scope_key=(repo, "pull,push"),
        )
        if status not in (200, 201):
            raise RuntimeError(
                f"PUT {self.base_url}/v2/{repo}/manifests/{ref} failed ({status}): {resp_body[:400]!r}"
            )
        return headers.get("docker-content-digest", "")

    def head_blob(self, repo: str, digest: str) -> bool:
        status, _, _ = self.request(
            "HEAD",
            f"/v2/{repo}/blobs/{digest}",
            scope_key=(repo, "pull"),
        )
        return status == 200

    def download_blob_to_file(self, repo: str, digest: str, dest: Path) -> int:
        """Stream blob to a temp file while verifying its exact sha256 digest."""
        url = f"{self.base_url}/v2/{repo}/blobs/{digest}"
        req_headers: dict[str, str] = {}
        scope_key = (repo, "pull")
        if scope_key in self._tokens:
            req_headers["Authorization"] = f"Bearer {self._tokens[scope_key]}"

        for attempt in range(2):
            req = urllib.request.Request(url, headers=req_headers, method="GET")
            try:
                resp = _NO_REDIRECT_OPENER.open(req, timeout=300)
            except urllib.error.HTTPError as err:
                resp_headers = {k.lower(): v for k, v in err.headers.items()}
                if err.code in (301, 302, 303, 307, 308):
                    loc = resp_headers.get("location")
                    if not loc:
                        raise
                    target = urllib.parse.urljoin(url, loc)
                    redirect_headers = dict(req_headers)
                    if urllib.parse.urlparse(target).netloc != urllib.parse.urlparse(url).netloc:
                        redirect_headers.pop("Authorization", None)
                    resp = _DEFAULT_OPENER.open(
                        urllib.request.Request(target, headers=redirect_headers, method="GET"),
                        timeout=300,
                    )
                elif err.code == 401 and attempt == 0:
                    challenge = parse_bearer_challenge(resp_headers.get("www-authenticate", ""))
                    if challenge:
                        token = self._fetch_bearer_token(challenge)
                        self._tokens[scope_key] = token
                        req_headers["Authorization"] = f"Bearer {token}"
                        continue
                    raise
                else:
                    raise
            with resp:
                hasher = hashlib.sha256()
                total = 0
                with dest.open("wb") as fh:
                    while True:
                        chunk = resp.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        hasher.update(chunk)
                        fh.write(chunk)
                        total += len(chunk)
                actual = "sha256:" + hasher.hexdigest()
                if actual != digest:
                    raise RuntimeError(
                        f"blob digest mismatch for {repo}@{digest}: got {actual}"
                    )
                return total
        raise RuntimeError(f"download_blob_to_file failed for {repo}@{digest}")

    def upload_blob_from_file(self, repo: str, digest: str, src: Path, size: int) -> None:
        status, headers, body = self.request(
            "POST",
            f"/v2/{repo}/blobs/uploads/",
            headers={"Content-Length": "0"},
            data=b"",
            scope_key=(repo, "pull,push"),
        )
        if status != 202:
            raise RuntimeError(
                f"POST blob upload initiation for {repo} failed ({status}): {body[:400]!r}"
            )
        loc = headers.get("location")
        if not loc:
            raise RuntimeError(f"blob upload initiation for {repo} returned no Location header")
        upload_url = urllib.parse.urljoin(f"{self.base_url}/v2/{repo}/blobs/uploads/", loc)
        sep = "&" if "?" in upload_url else "?"
        final_url = f"{upload_url}{sep}digest={urllib.parse.quote(digest, safe=':')}"
        final_parsed = urllib.parse.urlparse(final_url)
        if final_parsed.scheme != "https":
            raise RuntimeError(f"refusing non-HTTPS blob upload target: {final_url!r}")

        # Stream the file via urllib/http.client so large layers do not buffer in RAM.
        with src.open("rb") as fh:
            req_headers = {
                "Content-Type": "application/octet-stream",
                "Content-Length": str(size),
            }
            scope_key = (repo, "pull,push")
            if (
                scope_key in self._tokens
                and final_parsed.netloc == urllib.parse.urlparse(self.base_url).netloc
            ):
                req_headers["Authorization"] = f"Bearer {self._tokens[scope_key]}"
            req = urllib.request.Request(
                final_url, data=fh, headers=req_headers, method="PUT"
            )
            try:
                with _DEFAULT_OPENER.open(req, timeout=600) as resp:
                    if resp.status not in (200, 201):
                        raise RuntimeError(f"PUT blob {digest} returned {resp.status}")
            except urllib.error.HTTPError as err:
                err_body = err.read()
                raise RuntimeError(
                    f"PUT blob {repo}@{digest} failed ({err.code}): {err_body[:400]!r}"
                ) from err


def verify_mirror_manifest(
    mirror: RegistryClient, mirror_repo_path: str, expected_digest: str
) -> bool:
    """Return True iff the mirror serves `expected_digest` with matching header and body sha256."""
    validate_mirror_target(mirror, mirror_repo_path)
    validate_digest(expected_digest)
    status, headers = mirror.head_manifest(mirror_repo_path, expected_digest)
    if status != 200:
        return False
    head_dig = headers.get("docker-content-digest", "")
    if head_dig and head_dig != expected_digest:
        raise RuntimeError(
            f"mirror HEAD digest mismatch for {mirror_repo_path}@{expected_digest}: got {head_dig}"
        )
    _, get_dig, body = mirror.get_manifest(mirror_repo_path, expected_digest)
    actual_dig = sha256_digest(body)
    if actual_dig != expected_digest:
        raise RuntimeError(
            f"mirror GET body digest mismatch for {mirror_repo_path}@{expected_digest}: got {actual_dig}"
        )
    if get_dig and get_dig != expected_digest:
        raise RuntimeError(
            f"mirror GET header digest mismatch for {mirror_repo_path}@{expected_digest}: got {get_dig}"
        )
    return True


def mirror_manifest_recursive(
    upstream: RegistryClient,
    upstream_repo: str,
    mirror: RegistryClient,
    mirror_repo_path: str,
    expected_digest: str,
    mirror_tag: str | None,
    *,
    dry_run: bool,
) -> bool:
    """Mirror a manifest (or index + all child manifests + blobs) preserving exact bytes.

    Returns True if anything was uploaded, False if already present (idempotent skip).
    """
    validate_upstream_target(upstream, upstream_repo)
    validate_mirror_target(mirror, mirror_repo_path)
    validate_digest(expected_digest)
    validate_tag(mirror_tag)
    if not dry_run and verify_mirror_manifest(mirror, mirror_repo_path, expected_digest):
        if mirror_tag is None:
            return False
        tag_status, tag_headers = mirror.head_manifest(mirror_repo_path, mirror_tag)
        if tag_status == 200 and tag_headers.get("docker-content-digest") == expected_digest:
            return False

    content_type, up_header_digest, raw = upstream.get_manifest(upstream_repo, expected_digest)
    actual_digest = sha256_digest(raw)
    if actual_digest != expected_digest:
        raise RuntimeError(
            f"upstream manifest bytes for {upstream_repo}@{expected_digest} hashed to {actual_digest}"
        )
    if up_header_digest and up_header_digest != expected_digest:
        raise RuntimeError(
            f"upstream Docker-Content-Digest mismatch for {upstream_repo}@{expected_digest}: got {up_header_digest}"
        )
    if dry_run:
        return False

    doc = json.loads(raw)
    doc_media_type = doc.get("mediaType") or content_type.split(";", 1)[0].strip()

    if doc_media_type in INDEX_MEDIA_TYPES or "manifests" in doc:
        for child in doc.get("manifests", []):
            child_digest = child["digest"]
            mirror_manifest_recursive(
                upstream,
                upstream_repo,
                mirror,
                mirror_repo_path,
                child_digest,
                None,
                dry_run=dry_run,
            )
    else:
        descriptors = []
        if "config" in doc:
            descriptors.append(doc["config"])
        descriptors.extend(doc.get("layers", []))
        for desc in descriptors:
            blob_digest = desc["digest"]
            if mirror.head_blob(mirror_repo_path, blob_digest):
                continue
            with tempfile.NamedTemporaryFile(prefix="carrick-mirror-blob-", delete=True) as tmp:
                tmp_path = Path(tmp.name)
                size = upstream.download_blob_to_file(upstream_repo, blob_digest, tmp_path)
                mirror.upload_blob_from_file(mirror_repo_path, blob_digest, tmp_path, size)

    # Push by exact digest first, then apply the human-readable tag if requested.
    put_dig = mirror.put_manifest(mirror_repo_path, expected_digest, doc_media_type, raw)
    if put_dig and put_dig != expected_digest:
        raise RuntimeError(
            f"mirror PUT digest mismatch for {mirror_repo_path}@{expected_digest}: got {put_dig}"
        )
    if mirror_tag:
        tag_dig = mirror.put_manifest(mirror_repo_path, mirror_tag, doc_media_type, raw)
        if tag_dig and tag_dig != expected_digest:
            raise RuntimeError(
                f"mirror tag PUT digest mismatch for {mirror_repo_path}:{mirror_tag}: got {tag_dig}"
            )

    if not verify_mirror_manifest(mirror, mirror_repo_path, expected_digest):
        raise RuntimeError(
            f"post-push verification failed: {mirror_repo_path}@{expected_digest} not readable"
        )
    return True


def load_manifest_entries(manifest_path: Path) -> list[dict[str, str | None]]:
    """Parse and validate every `[[images]]` entry before any network request is made."""
    manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    images = manifest.get("images", [])
    if not isinstance(images, list) or not images:
        raise ValueError(f"no [[images]] entries in {manifest_path}")

    validated: list[dict[str, str | None]] = []
    for idx, entry in enumerate(images):
        if not isinstance(entry, dict):
            raise ValueError(f"manifest entry #{idx} is not a table")
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError(f"manifest entry #{idx} missing non-empty name")
        upstream_url = validate_upstream_registry(entry.get("upstream_registry", ""))
        upstream_repo = validate_upstream_repo(entry.get("upstream_repo", ""))
        mirror_repo = entry.get("mirror_repo", "")
        mirror_url, mirror_path = validate_mirror_repo(mirror_repo)
        digest = validate_digest(entry.get("digest", ""))
        mirror_tag = validate_tag(entry.get("mirror_tag"))
        validated.append(
            {
                "name": name,
                "upstream_url": upstream_url,
                "upstream_repo": upstream_repo,
                "mirror_repo": mirror_repo,
                "mirror_url": mirror_url,
                "mirror_path": mirror_path,
                "digest": digest,
                "mirror_tag": mirror_tag,
            }
        )
    return validated


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "docs/ci/mirror-images.toml",
        help="Path to mirror-images.toml manifest",
    )
    parser.add_argument("--filter", action="append", default=[], help="Only mirror named entry")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify upstream digests match manifest without writing to mirror",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify every entry is already present in mirror with exact digest",
    )
    args = parser.parse_args(argv)

    try:
        entries = load_manifest_entries(args.manifest)
    except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    ghcr_user = os.environ.get("GHCR_USERNAME") or os.environ.get("GITHUB_ACTOR") or "carrick-sh"
    ghcr_token = os.environ.get("GHCR_TOKEN") or os.environ.get("GITHUB_TOKEN")

    try:
        for entry in entries:
            name = entry["name"]
            assert name is not None
            if args.filter and name not in args.filter:
                continue
            upstream_url = entry["upstream_url"]
            upstream_repo = entry["upstream_repo"]
            mirror_repo = entry["mirror_repo"]
            mirror_url = entry["mirror_url"]
            mirror_path = entry["mirror_path"]
            digest = entry["digest"]
            mirror_tag = entry["mirror_tag"]
            assert (
                upstream_url is not None
                and upstream_repo is not None
                and mirror_repo is not None
                and mirror_url is not None
                and mirror_path is not None
                and digest is not None
            )
            upstream = RegistryClient(upstream_url)
            mirror = RegistryClient(mirror_url, username=ghcr_user, password=ghcr_token)

            if args.verify_only:
                ok = verify_mirror_manifest(mirror, mirror_path, digest)
                if not ok:
                    print(f"MISSING {name}: {mirror_repo}@{digest}", file=sys.stderr)
                    return 1
                print(f"VERIFIED {name}: {mirror_repo}@{digest}")
                continue

            uploaded = mirror_manifest_recursive(
                upstream,
                upstream_repo,
                mirror,
                mirror_path,
                digest,
                mirror_tag,
                dry_run=args.dry_run,
            )
            if args.dry_run:
                print(f"DRY-RUN-OK {name}: upstream {upstream_repo}@{digest} verified")
            elif uploaded:
                print(
                    f"MIRRORED {name}: {mirror_repo}@{digest} (tag :{mirror_tag or ''})"
                )
            else:
                print(f"UP-TO-DATE {name}: {mirror_repo}@{digest}")
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
