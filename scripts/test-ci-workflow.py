#!/usr/bin/env python3
"""Pins .github/workflows/ci.yml: the GitHub workflow that runs `mvn verify` on every pull
request with the generator contract check ARMED.

CasdoorRegistrationContractTest compares this repo with the generator's casdoor init Job and
does NOTHING when HUGMESH_GENERATOR_DIR is unset. Checkstyle, PMD and SpotBugs are bound to
`verify`, after the tests, so a workflow that runs `test` (or skips an analyser) is green
while checking less than it says. Before this workflow existed, main failed `verify` for
three weeks unnoticed. Each check below names one way to quietly disarm the workflow.

Whole-line comments are dropped first, so prose cannot satisfy or defeat a check. Standard
library only (no PyYAML), no network.

Run: python3 scripts/test-ci-workflow.py [path/to/ci.yml]
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, ".github", "workflows", "ci.yml")
INIT_JOB = "specs/cluster/manifests/casdoor/init-job.yaml"
FAILURES = 0


def check(desc, ok, detail=""):
    global FAILURES
    print(("ok   " if ok else "FAIL ") + desc + ("" if ok or not detail else "\n     " + detail))
    if not ok:
        FAILURES += 1


with open(PATH, encoding="utf-8") as fh:
    code = "\n".join(l for l in fh.read().split("\n") if not l.lstrip().startswith("#"))

check("runs on pull_request", re.search(r"(?m)^\s+pull_request:", code) is not None)
check("runs on a schedule (the generator changes on its own main)",
      re.search(r"(?m)^\s+schedule:", code) is not None)
check("no self-hosted runner (pull requests must never reach it)",
      "self-hosted" not in code and "RUNS_ON_PUBLISH" not in code)
check("every job runs on ubuntu-latest, written literally",
      re.findall(r"runs-on:\s*(\S+)", code) and all(r == "ubuntu-latest" for r in re.findall(r"runs-on:\s*(\S+)", code)),
      str(re.findall(r"runs-on:\s*(\S+)", code)))

# Join shell line continuations so the whole Maven command is one line.
mvn = re.findall(r"\./mvnw[^\n]*", re.sub(r"\\\n\s*", " ", code))
check("exactly one Maven invocation", len(mvn) == 1, str(mvn))
line = mvn[0] if mvn else ""
check("Maven runs `verify` (Checkstyle, PMD and SpotBugs are bound after the tests)",
      re.search(r"\bverify\b", line) is not None, line)
for flag in ("-DskipTests", "-Dmaven.test.skip", "-Dcheckstyle.skip", "-Dpmd.skip",
             "-Dcpd.skip", "-Dspotbugs.skip", "-Dsurefire.skip", "-Dtest="):
    check(f"Maven is not run with {flag}", flag not in line, line)
check("Maven uses .github/maven-ci-settings.xml (the GitHub Packages credentials)",
      "-s .github/maven-ci-settings.xml" in line, line)
check("Maven is handed the generator checkout (-Dhugmesh.generator.dir)",
      "-Dhugmesh.generator.dir=" in line, line)

check("HUGMESH_GENERATOR_DIR is set for the job",
      re.search(r"HUGMESH_GENERATOR_DIR:\s*\S+", code) is not None)
check("the generator is checked out at main",
      re.search(r"repository:\s*hugmesh/hugmesh-generator\s*\n\s*ref:\s*main\b", code) is not None)
check("the generator checkout includes the casdoor init Job's directory",
      re.search(r"sparse-checkout:\s*specs/cluster/manifests/casdoor\b", code) is not None)
check("a preflight asserts the init Job file exists before Maven",
      INIT_JOB in code and code.find(INIT_JOB) < code.find("./mvnw"))
check("the package read token is required by name", "PACKAGES_READ_TOKEN" in code
      and re.search(r'if \[ -z "\$\{UPSTREAM_PACKAGES_TOKEN\}" \]', code) is not None)
check("a clean tree is asserted after the build",
      "git diff --exit-code" in code and code.find("git diff --exit-code") > code.find("./mvnw"))
check("the workflow only reads (permissions: contents: read)",
      re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", code) is not None)

print(f"\n{FAILURES} failure(s)")
sys.exit(1 if FAILURES else 0)
