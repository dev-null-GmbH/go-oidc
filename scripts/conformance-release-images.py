#!/usr/bin/env python3
"""Describe the exact image layout in the release source without executing it."""
import json
from pathlib import Path
import re

compose = Path("docker-compose.yml").read_text()
makefile = Path("Makefile").read_text()
prepare = Path("scripts/prepare-conformance-suite.sh").read_text()
version, = re.findall(r"^CS_VERSION = (release-v[\d.]+)$", makefile, re.M)
images = re.findall(r"^    image: (\S+)$", compose, re.M)
mongo, = [image for image in images if image.startswith("mongo:")]
maven = re.findall(r"^CS_MAVEN_IMAGE = (\S+)$", makefile, re.M)
nginx = re.findall(r'^readonly nginx_image="([^"]+)"$', prepare, re.M)
temurin = re.findall(r'^readonly temurin_image="([^"]+)"$', prepare, re.M)
builds = re.findall(r"^    build:", compose, re.M)
if builds or maven or nginx or temurin:
    if len(builds) != 2 or images != [mongo] or not (len(maven) == len(nginx) == len(temurin) == 1):
        raise SystemExit("Mixed or incomplete legacy conformance image layout")
    result = {"maven": maven[0], "mongodb": mongo, "nginx": nginx[0], "temurin": temurin[0]}
    repos = {"maven": "maven", "mongodb": "mongo", "nginx": "nginx", "temurin": "eclipse-temurin"}
else:
    registry = "registry.gitlab.com/openid/conformance-suite"
    server, = [image for image in images if image.startswith(registry + ":" + version + "@")]
    proxy, = [image for image in images if image.startswith(registry + "/nginx:" + version + "@")]
    if len(images) != 3:
        raise SystemExit("Unexpected official conformance image layout")
    result = {"mongodb": mongo, "nginx": proxy, "server": server}
    repos = {"mongodb": "mongo", "nginx": registry + "/nginx", "server": registry}
for key, image in result.items():
    if not re.fullmatch(re.escape(repos[key]) + r":[\w.-]+@sha256:[0-9a-f]{64}", image):
        raise SystemExit("Invalid conformance image pin for " + key)
print(json.dumps(result, indent=2))
