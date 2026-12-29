# Tetrate releases

This repository publishes the release files of Tetrate binaries and an index of every release. It holds no source code.

## Install tetrate

```sh
curl -fsSL https://get.tetrate.io | sh
```

The installer picks the right file for darwin-arm64, linux-amd64 or linux-arm64 and checks it. Run it with `sh -s -- --help` for the options.

On Debian, Ubuntu, Fedora and RHEL, add the signed apt or dnf repository at `get.tetrate.io` and install `tetrate` with the system package manager. `docs/releasing.md` of `tetrateio/cli` has the commands. The repositories list the releases whose manifest lists `packages`.

## What is here

| Path | Content |
| --- | --- |
| `products.json` | The products this repository publishes, the repository each one is built in, the identity that signs it and its Linux packages. |
| `<product>/index.json` | Every published version of the product, newest first, and the newest stable release and prerelease. |
| `<product>/<version>.json` | The manifest of one release: the source repository, tag and commit, the signer, and each file with its platform, size, sha256, download URL and signature bundle. Binaries are under `assets` and Linux packages under `packages`, each with its format. A manifest is written once and never changed. |
| `apt/` | The apt repository: the suite `stable` with the component `main`. `InRelease` and `Release.gpg` sign `Release`, which lists the digests of the `Packages` indexes. Each index file is also kept under `by-hash`. |
| `rpm/<arch>/repodata/` | The dnf repository of `x86_64` and of `aarch64`. `repomd.xml.asc` signs `repomd.xml`, which names the other files by digest. |
| Releases tagged `<product>/<version>` | The files of that release: the binaries, the Linux packages, `checksums.txt` and one sigstore bundle (`.sigstore.json`) for each file. |
| `keys/tetrate-packages.asc` | The public OpenPGP key `Tetrate packages`, kept for signing apt and dnf repository metadata. Nothing is signed with it here. |

Read the indexes from `https://raw.githubusercontent.com/tetrateio/releases/main/<product>/index.json`. They do not need the GitHub API.

## Verify a download

Every file is signed with sigstore by the release workflow of the repository it was built in. The files here are the same bytes as that release, so the signatures still verify. The manifest of each release names the exact signer. For `tetrate` v0.1.0-alpha.3:

```sh
cosign verify-blob \
  --bundle tetrate-v0.1.0-alpha.3-darwin-arm64.sigstore.json \
  --certificate-identity https://github.com/tetrateio/cli/.github/workflows/release.yml@refs/tags/v0.1.0-alpha.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository tetrateio/cli \
  --certificate-github-workflow-ref refs/tags/v0.1.0-alpha.3 \
  --certificate-github-workflow-trigger push \
  tetrate-v0.1.0-alpha.3-darwin-arm64
```

Then check the file against `checksums.txt`.

## How releases arrive

A release is built and signed in the product's own repository first. A maintainer then promotes it here with `tools/promote`, which downloads the release, verifies every file against the signer in `products.json` and refuses on any failure. It creates the release, writes the manifest and the index, and commits them.

## Promote a release

A maintainer promotes a release on purpose, after trying it from the private source. For `tetrate`, the whole sequence of release, promotion, npm approval and Homebrew update is in `docs/releasing.md` of `tetrateio/cli`. In a clean checkout of `main`, with `gh` logged in, `cosign` on `PATH` and a signing key for git:

```sh
go run ./tools/promote -product tetrate -tag v0.1.0-alpha.3 -dry-run
go run ./tools/promote -product tetrate -tag v0.1.0-alpha.3
```

The tool downloads the release from the source repository and verifies every file. It creates the release here as a draft with the same files and `LICENSE`, commits the manifest and the index, and publishes the release on that commit. Then it downloads each binary and package anonymously and checks its sha256. It refuses to rewrite a manifest that exists.

### Promote Router

Starting at `v0.2.0-alpha.15`, include the matching `router-sdk-{version}.tar.gz` and its signature bundle. The kit is an optional download for Program authors. Verify the source inventory and test all five project templates without private repository access before promotion. Earlier releases keep their original inventory.

Use `go run ./tools/promote -product router -tag v0.2.0-alpha.4 -dry-run` to verify a release before promotion. Remove `-dry-run` only when ready to publish. The release includes the Router binaries, catalog, pins, program archives, conformance vectors and runners, Helm charts, CRD file, `kubernetes.json`, checksums and their original signature bundles. The signer remains the Router release workflow. Router releases from v0.2.0-alpha.6 support darwin-arm64, linux-amd64 and linux-arm64. Earlier releases have the first two.

After promotion, installers and clients can fetch a file at `https://github.com/tetrateio/releases/releases/download/router/<version>/<file>`. For example, the binary is `router-v0.2.0-alpha.4-linux-amd64` under `router/v0.2.0-alpha.4/`. Router's installer and tetrate must be updated separately to use these public URLs.

### Verify a Router BoE release

Once the producer has signed the source release, run this read-only check with access to the source repository and cosign on your path.

```sh
go run ./tools/promote -product router-boe -tag envoy-1.40.2-boe.3 -dry-run
```

Expect seven `Verified` lines, a proposed manifest and index, then `Dry run: nothing changed.` The check refuses an existing destination tag, release or manifest. For this release the index should list 19 targets.

| Package | Platforms | Index entries |
| --- | --- | --- |
| IP restriction and Switchyard | darwin-arm64 and linux-amd64 | Two per platform |
| Composer | darwin-arm64 | 15 enabled Go plugins sharing one archive digest |

The Composer archive contains `composer/libcomposer.so`, a loader, and 16 individual directories under `composer/plugins/`. Each directory contains `plugin.so`, `manifest.yaml` and `config.schema.json`. The loader has no built-in filters. Token Exchange has an inventoried file and a disabled catalog record. It has no factory or index entry.

The distributor signs each archive, the catalog and the checksums. Promotion verifies the annotated source tag, commit, repository ID, workflow identity, exact asset set and archive inventories. It preserves the original bundles. Each archive carries its own license. The public release adds this repository's unsigned `LICENSE`.

#### Find an extension

Read `router-boe/index.json` from the public index location above. Each `versions[].extensions[]` entry names an extension, version, platform, exact Envoy version and commit, archive and SHA-256. The newest matching distribution comes first. An exact request such as `ip-restriction@0.2.0-g3a394651506a-p2` uses the extension version. A Composer child uses its host version. Promotion rejects different bytes for the same name, version, platform and Envoy build.

Treat the index as a discovery aid. Read the entry's version manifest and verify the producer signatures and checksums before using the signed `extensions.json` catalog. The manifest stores IP restriction under `assets` and the catalog and remaining archives under `extraFiles`. A release tag such as `envoy-1.40.2-boe.1` identifies the whole distribution.

#### Review a new package set

Match the exact archive names and platforms in `products.json` to the reviewed producer release. List a platform-specific archive explicitly when the host ships on a subset of platforms. Catalog format 4 records native entries and a Composer host with a complete ordered list of children. The publisher checks every file against `composer/host.json`, checks the source and patch records and compares each enabled name with its two factory names. A candidate host cannot be published.

Run `go test ./tools/promote -run BOE` and repeat the dry run for the signed source tag. Before publishing, qualify the compatible installer with the new catalog format. Exercise every enabled plugin on its own and in a shared gateway in both loading orders. A successful packaging check alone cannot establish runtime behavior.

### Promote Agent Router

`agentrouter` is the `tetrate-agentrouter` extension, built in `tetrateio/fraser`. Its candidates are tagged like `v0.17.0-pre6e631b8` and its releases like `v0.17.0`. Promote either with `go run ./tools/promote -product agentrouter -tag <tag>`, with `-dry-run` first.

Fraser signs from its `main` branch, not from the tag: the signer is `https://github.com/tetrateio/fraser/.github/workflows/release-cli-extension.yaml@refs/heads/main`, run by `workflow_dispatch`. `signature.ref` in `products.json` names that ref, and verification passes `--certificate-github-workflow-ref refs/heads/main`. A product without `signature.ref` is verified against `refs/tags/<version>`.

The hex in a candidate tag does not sort by age, so the index of `agentrouter` uses `"order": "published"`. Versions are still ordered by semantic version, and a release is newer than any candidate of the same version. Only two candidates of the same version, such as `v0.17.0-pre9af73df` and `v0.17.0-pre6e631b8`, are ordered by the time they were promoted here, newest first. Promote the candidates of a version in the order they were built. The other products keep the plain semantic version order.

## Update the Homebrew formula

After a promotion, write the formula of the newest release into a checkout of `tetrateio/homebrew-tap` and push it with a signed commit:

```sh
go run ./tools/formula -product tetrate -tap ../homebrew-tap -commit
```

The formula comes from the manifest, so it names the same URLs and sha256 digests. Users install with `brew install tetrateio/tap/tetrate`.

## Publish to npm

The `npm` workflow stages `@tetrate/cli`, its three platform packages and the unscoped `tetrate` when a `tetrate/v*` release is published, or by hand with a version. A staged version is not public until a maintainer approves it on npmjs.com, or with `npm stage list <package>` and `npm stage approve <stage-id>`, with 2FA. The run summary lists the staged packages. The trusted publisher of each package may only stage. `tools/npm` builds the packages from the public release files and checks each binary against the manifest and its sigstore bundle. npm trusted publishing needs no stored secret. Only the first publish of a new package uses a short-lived `NPM_TOKEN` secret in the `npm` environment, because npm accepts a trusted publisher only on a package that exists. Delete the secret after that publish. To build the packages locally:

```sh
go run ./tools/npm -product tetrate -out out/npm -cosign
```

`out/npm/publish.txt` lists the package directories in publish order with their dist-tag.

## Publish to PyPI

The `pypi` workflow publishes the `tetrate` wheels when a `tetrate/v*` release is published, or by hand with a version. `tools/wheel` builds one wheel per platform from the public release files, after it checks each binary against the manifest and its sigstore bundle. Each wheel holds only the binary, in its scripts directory, so `uvx tetrate`, `uv tool install tetrate`, `pipx install tetrate` and `pip install tetrate` install it into `bin` as it is. The version follows PEP 440: `v0.1.0-alpha.3` is `0.1.0a3`. The upload uses PyPI trusted publishing with attestations and runs in the `pypi` environment, which waits for a reviewer. To build the wheels locally:

```sh
go run ./tools/wheel -product tetrate -out out/pypi -cosign
```

## Update the package repositories

After a promotion, write the apt and dnf indexes from the manifests, sign them and push them:

```sh
export GPG_TTY=$(tty)
go run ./tools/repo -commit
```

The repositories list every stable release of a product that has packages, or every prerelease while the product has no stable release. The packages stay in the releases. A package in the apt pool, `pool/<product>/<version>/<file>`, is the download of the release `<product>/<version>`, and dnf reads each package from its release through `xml:base`. `get.tetrate.io` serves `apt/` and `rpm/` from `main` and redirects the pool. The tool signs with gpg and the key in `products.json`, and needs only the signing subkey. It signs only the indexes that changed and then checks every signature with `keys/tetrate-packages.asc`. It never removes a file, so a client that read an older index still finds the files it names. The `repositories` workflow rebuilds the indexes with `go run ./tools/repo -check`, verifies the signatures and installs `tetrate` through `get.tetrate.io` on Debian, Ubuntu, Fedora and Rocky Linux. `docs/linux-packages.md` of `tetrateio/cli` is the maintainer guide: the key, its subkeys, and how to debug a failure.

## Package signing key

`keys/tetrate-packages.asc` is the public key `Tetrate packages <support@tetrate.io>`, fingerprint `4B08B03E4B1664D681ABAB2C05DD5B6BCB7C4791`. Its primary key only certifies. The subkey `619A8C6E870F7BA1BE3F174FBECC436D664A70F6` signs the apt and dnf indexes. A maintainer who runs `tools/repo` holds only this subkey. The subkey `4EB5CA9119369B172332E6929E66726093CB1029` signs the `.rpm` files in the `release` workflow of `tetrateio/cli`, from its `rpm-signing` environment. The keys expire on 2028-11-06. The primary secret key, its passphrase and its revocation certificate are in a shared Tetrate 1Password vault.

## License

The binaries are licensed under the Tetrate binary license. See [LICENSE](LICENSE).

### Known limits

Router promotion does not resume an interrupted run automatically. It refuses an existing release, draft, or tag. Inspect the release, tag, local commit, and origin/main before recovering manually. A failure after publication can leave a public release without an index entry. A failed or ambiguous push leaves the local commit in place. The tool checks origin/main after a push error and reports whether the commit is present. It does not persist a recovery record or perform a verified resume.
