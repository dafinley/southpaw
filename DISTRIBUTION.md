# Distribution and adoption

Southpaw v0.4.0 targets [GitHub Releases](https://github.com/dafinley/southpaw/releases),
not package or container registries. [Verify downloaded assets](#verify-a-signed-release)
before use, or build locally from source. For an application demo, see
[the Docker quick start](README.md#try-it).

## Linux CLI

With Docker Buildx, Make and Python 3.11+ (no host Rust toolchain):

```sh
make dist-cli
cd dist/cli
sha256sum -c SHA256SUMS
# On an x86-64 Linux machine; use arm64 on AArch64.
mkdir -p ../unpacked-cli
tar -xzf southpaw-*-linux-amd64.tar.gz -C ../unpacked-cli
../unpacked-cli/southpaw --version
```

Each archive contains a static Linux executable, all five
policy templates, README and MIT license. On macOS use Docker to run Linux
binaries; the archives are not macOS builds. `shasum -a 256 -c SHA256SUMS`
is an alternative to `sha256sum`.

For a single local image, use `docker build -t southpaw:local .`.
[Copy the CLI into the application](examples/docker/README.md) rather than
checking a sidecar. The image is a CLI, not a service. There is no shell,
application or implicit permissive policy inside.

## Package rehearsal

Start with a clean checkout. In addition to the CLI prerequisites, use Rust
stable (1.88+), Node 22 with npm, uv and a Docker engine that can run Linux
amd64 and arm64 containers (native or emulated). Builds need network access
for toolchains, dependencies and images. Consumer installs use no network.
Use `PYTHON=python3.12` with Make if the default interpreter is older.
For a **local preview only**, use `DIST_ALLOW_DIRTY=1 make test-dist` to
include uncommitted crate files. Never publish a preview. CI rejects the flag.

```sh
make check-dist
make test-dist
# An OCI-capable multi-platform builder is required only for this step.
docker buildx create --name southpaw-release --driver docker-container
BUILDX_BUILDER=southpaw-release make dist-oci
docker buildx rm southpaw-release
(cd dist/release && sha256sum -c SHA256SUMS)
```

- `make dist` writes `dist/packages/`. `make test-dist` also checks the
  exact file list and hashes, and runs the CLI, image, Python wheel and
  installed npm package against passing and blocking policies on both CPUs.
- `make dist-oci` consumes those packages, verifies both OCI executables
  against the tarballs, and writes `dist/release/` with the image archive
  and new checksums. It does not push an image. Use the same `DIST_DIR` for
  both commands. Choose a fresh directory when changing versions.
- `southpaw-cli.spdx.json` is Syft's dependency inventory of the packaged
  CLI's Cargo files. It does not describe the host, Rust toolchain, libc,
  wrapper dependencies or application image.
- The source and CI tests for [Bun](bindings/node/README.md) and
  [Deno](bindings/deno/README.md) remain separate from the artifact smoke tests.

| Consumer | Artifact and usage |
| --- | --- |
| Rust | `southpaw-runtime` exposes the `southpaw` library. See the [path dependency](examples/languages/rust/Cargo.toml). Cargo verifies it and the `southpaw-core` and `southpaw-cli` crates together. |
| Python | [Install the wheel](bindings/python/README.md) in a fresh environment. Distribution `southpaw-runtime`, import `southpaw`. Supply the same version of the CLI. |
| Node/Bun | [Install the staged tarball](bindings/node/README.md). `@southpaw/southpaw` includes glibc Linux x64/arm64 addons. No CLI required. |
| Go | [Use the existing module](bindings/go/README.md) with a matching CLI. Go module version tags are separate from repository tags. |
| Deno | [Build WASM locally](bindings/deno/README.md) or use the static CLI entrypoint. No hosted WASM package yet. |

Do not install the bare [PyPI southpaw](https://pypi.org/project/southpaw/)
or [crates.io southpaw](https://crates.io/crates/southpaw). They are not
this project. Candidate names are not reservations.

## Maintainer checklist

1. Align the workspace version, exact core dependency, Rust demo and npm
   version. Python uses `X.Y.Z.devN` for `X.Y.Z-dev.N`. Refresh both Cargo
   lockfiles. Run `make check test check-dist` and the package rehearsal.
2. Push a `codex/v*` branch to run both CI and the [Distribution rehearsal](.github/workflows/release.yml).
   Check both results: the rehearsal runs a disposable Kubernetes cluster and
   uploads the `southpaw-distribution` Actions artifact for 14 days. Branch
   pushes cannot sign or create releases. A manual run with **draft unchecked**
   also performs a rehearsal.
3. Confirm the GitHub `release` environment requires approval and allows only
   version tags. Check the release tag rules and release immutability settings.
   Remove prerelease suffixes, review the changelog and merge through a PR
   with passing CI. Verify CI on main before tagging that commit `vX.Y.Z`.
4. To request a draft, dispatch on that **tag** with `draft=true`. The job
   requires matching stable versions, a commit reachable from main, successful
   CI and a verified build. It signs GitHub artifact provenance and creates a
   draft only. Attestations are recorded independently of draft visibility.
   Review the files and notes before publishing. Published assets are
   immutable; use a new version for corrections.
5. Registry publication is separate and not automated here. Confirm namespace
   ownership and configure trusted publishers before publishing to crates.io
   (core first, then CLI and runtime), PyPI or npm. Publish only the staged
   npm tarball, never the source directory. Check the Go submodule tag
   `bindings/go/vX.Y.Z` and GHCR ownership separately.

## Verify a signed release

Use a recent GitHub CLI and an empty directory. Set `TAG` to the trusted
stable tag you intend to install. Download all assets, verify the checksum
manifest's provenance, then check every listed file before extracting or
executing anything:

```sh
set -e
TAG=v0.4.0
gh release download "$TAG" --repo dafinley/southpaw
gh attestation verify SHA256SUMS --repo dafinley/southpaw \
  --signer-workflow dafinley/southpaw/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG"
sha256sum -c SHA256SUMS
```

Stop if either command fails. A checksum by itself detects corruption, not
who produced the file. Local and rehearsal builds have no GitHub attestation.
See [GitHub's verification guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
