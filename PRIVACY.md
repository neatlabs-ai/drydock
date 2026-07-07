# Privacy

DRYDOCK is built Zero-Custody. Concretely:

**Your files never leave your machine.** Manifests, workflows, SBOMs, and
repo zips are parsed in memory per request, are never written to disk, never
logged, and never transmitted anywhere.

**The UI makes zero external requests.** No CDNs, no fonts, no analytics,
no telemetry, no update checks. You can verify this from the source: the
only network code in the project is the optional OSV client.

**Offline by default capability.** The bundled malicious-package corpus
(228,000+ packages) and all pipeline checks run with no network access.
With the online toggle off, DRYDOCK makes no network calls at all and is
suitable for air-gapped environments.

**Online mode (optional, dependency engine only).** When enabled, DRYDOCK
sends package `(name, ecosystem, version)` tuples to the OSV.dev public
advisory API over HTTPS to retrieve CVE and malicious-package advisories.
File names, file contents, project names, and paths are never sent. OSV.dev
is operated by Google as public infrastructure for the OpenSSF; its own
policies govern its logs.

**Reports are local artifacts.** JSON and HTML evidence reports are
generated on your machine and downloaded directly; they are self-contained
and make no external requests when opened.
