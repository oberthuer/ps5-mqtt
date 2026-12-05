#!/usr/bin/env python3
"""Verify the locally exported image, not a registry tag or a live console."""
import hashlib
import json
import sys
import re
import tarfile
from pathlib import Path

archive, arch, revision, report_path, layout_path = sys.argv[1:]
report = Path(report_path)
layout = Path(layout_path)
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
    statements = {}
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
            predicate_type = statement.get("predicateType", "")
            require(predicate_type not in statements, "Duplicate attestation type")
            statements[predicate_type] = statement
            predicates.add(predicate_type)
    require(any(p.startswith("https://slsa.dev/provenance/") for p in predicates), "Missing BuildKit provenance")
    require("https://spdx.dev/Document" in predicates, "Missing SPDX SBOM")
    print("Image digest:", image["digest"])
    print("Attestation types:", sorted(predicates))
    print("Patched entrypoint and local attestation linkage: PASS")

    # Export only the verified platform image to a private, local OCI layout.
    # Never extract arbitrary tar paths or upload this layout.
    (layout / "blobs" / "sha256").mkdir(parents=True, exist_ok=False)
    for descriptor in [image, manifest["config"], *manifest["layers"]]:
        algorithm, digest = descriptor["digest"].split(":", 1)
        require(algorithm == "sha256" and re.fullmatch(r"[a-f0-9]{64}", digest),
                "Invalid OCI digest")
        target = layout / "blobs" / "sha256" / digest
        h = hashlib.sha256()
        size = 0
        with outer.extractfile("blobs/sha256/" + digest) as source, target.open("wb") as dest:
            while chunk := source.read(1024 * 1024):
                h.update(chunk)
                size += len(chunk)
                dest.write(chunk)
        require(h.hexdigest() == digest and size == descriptor["size"], "OCI blob mismatch")
    selected = dict(image)
    selected["annotations"] = {"org.opencontainers.image.ref.name": "runtime"}
    (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [selected]}))
    (layout / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}))

    # Only export public, unsigned build evidence after all checks succeed.
    provenance = [v for k, v in statements.items() if k.startswith("https://slsa.dev/provenance/")]
    require(len(provenance) == 1, "Expected exactly one provenance statement")
    sbom = statements["https://spdx.dev/Document"]
    require(isinstance(sbom.get("predicate"), dict) and sbom["predicate"].get("spdxVersion"),
            "Missing SPDX document")
    report.mkdir(parents=True, exist_ok=True)
    for name, value in {
        "sbom.spdx.json": sbom["predicate"],
        "sbom.intoto.json": sbom,
        "provenance.intoto.json": provenance[0],
        "image-identity.json": {"architecture": arch, "revision": revision,
                                "manifest_digest": image["digest"],
                                "config_digest": manifest["config"]["digest"],
                                "attestations_signed": False},
    }.items():
        (report / name).write_text(json.dumps(value, indent=2) + "\n")
    print("Verified OCI blobs and exported evidence: PASS")
