# Dependency security record

Status checked: 27 December 2026.

## Pillow / CVE-2026-137940

CVE-2026-137940 affects Pillow's `ImageMath` integer division and modulo operators for crafted mode-I image values. The vulnerable path is not part of the toolkit's implementation: the repository does not import `PIL.ImageMath` or call `ImageMath.eval`; it uses ordinary Pillow decoding/conversion APIs and NumPy for its pixel statistics.

As of 27 December 2026, the upstream Pillow release notes list 13.1.0 as unreleased and PyPI lists 13.0.0 as the current stable release. Security advisories report no fixed Pillow release yet. The project therefore does not claim that a dependency version pin fixes this CVE, and does not pin to an unreleased version. The mitigation is to keep untrusted image inputs away from the ImageMath evaluation API (the project currently does not call it), keep Pillow updated through the first upstream fixed release, and rerun the full image test suite after that update.

References:

- [GitLab Advisory Database — CVE-2026-137940](https://advisories.gitlab.com/pypi/pillow/CVE-2026-137940/)
- [Pillow release notes](https://pillow.readthedocs.io/en/latest/releasenotes/)
- [Pillow on PyPI](https://pypi.org/project/pillow/)

## pypdf stream limits

The project requires `pypdf>=7.4.2` because the scoped configuration API is used to raise the PDF declared-stream, embedded-file and decompression-work limits only during toolkit PDF operations. The toolkit keeps its own document payload, carrier-size and decompression caps; this is not a global unbounded override. The configuration API regression is skipped only in a developer environment that has an older pypdf installed, and is expected to run in CI where the declared dependency is installed.

## Git history

The current-tree cleanup script removes a known local environment from the Git index and working tree only. Older commits still require a separate history rewrite. That operation can invalidate existing clones and requires a backup, coordination, and explicit permission before any force-push. It is deliberately not performed as part of ordinary source-code remediation.
