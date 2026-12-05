#!/usr/bin/env python3
"""Verify the locally exported image, not a registry tag or a live console."""
import hashlib
import json
import sys
import tarfile
from pathlib import Path

archive, arch, revision = sys.argv[1:]
expected = Path("add-ons/common/run.sh").read_bytes()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


with tarfile.open(archive, "r:*") as outer:
    def blob(descriptor):
        algo, digest = descriptor["digest"].split(":", 1)
        require(algo == "sha256", "Unexpected digest algorithm")
        data = outer.extractfile("blobs/sha256/" + digest).read()
        require(hashlib.sha256(data).hexdigest() == digest, "Blob digest mismatch")
        return json.loads(data)

    index = json.load(outer.extractfile("index.json"))
    def flatten(items):
        for item in items:
            if item.get("mediaType") in (
                "application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.list.v2+json",
            ):
                yield from flatten(blob(item)["manifests"])
            else:
                yield item

    descriptors = list(flatten(index["manifests"]))
    images = [
        item for item in descriptors
        if item.get("platform", {}).get("os") == "linux"
        and item.get("platform", {}).get("architecture") == arch
    ]
    require(len(images) == 1, "Expected exactly one platform image")
    image = images[0]
    manifest = blob(image)
    config = blob(manifest["config"])
    labels = config.get("config", {}).get("Labels", {})
    require(labels.get("org.opencontainers.image.revision") == revision, "Revision label mismatch")
    require(labels.get("org.opencontainers.image.source") == "https://github.com/oberthuer/ps5-mqtt", "Source label mismatch")
    require(config.get("config", {}).get("Entrypoint") == ["/app/ps5-mqtt/run.sh"], "Unexpected entrypoint")

    # Search the newest layers first; the image must contain the patched entrypoint.
    found = False
    for layer in reversed(manifest["layers"]):
        algo, digest = layer["digest"].split(":", 1)
        require(algo == "sha256", "Unexpected layer digest algorithm")
        with tarfile.open(fileobj=outer.extractfile("blobs/sha256/" + digest), mode="r|*") as inner:
            for member in inner:
                name = member.name.removeprefix("./").lstrip("/")
                if name == "app/ps5-mqtt/run.sh":
                    require(member.isfile(), "Entrypoint is not a regular file")
                    require(inner.extractfile(member).read() == expected, "Entrypoint content mismatch")
                    require(member.mode & 0o111 != 0, "Entrypoint is not executable")
                    found = True
                    break
        if found:
            break
    require(found, "Patched entrypoint not found in image")

    attestations = [
        item for item in descriptors
        if item.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest"
        and item.get("annotations", {}).get("vnd.docker.reference.digest") == image["digest"]
    ]
    predicates = set()
    for attestation in attestations:
        for layer in blob(attestation)["layers"]:
            if layer.get("mediaType") != "application/vnd.in-toto+json":
                continue
            statement = blob(layer)
            require(
                any(subject.get("digest", {}).get("sha256") == image["digest"].split(":")[1]
                    for subject in statement.get("subject", [])),
                "Attestation subject does not match image",
            )
            predicates.add(statement.get("predicateType", ""))
    require(any(p.startswith("https://slsa.dev/provenance/") for p in predicates), "Missing BuildKit provenance")
    require("https://spdx.dev/Document" in predicates, "Missing SPDX SBOM")
    print("Image digest:", image["digest"])
    print("Attestation types:", sorted(predicates))
    print("Patched entrypoint and local attestation linkage: PASS")
