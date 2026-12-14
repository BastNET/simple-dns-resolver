# Base operating system

The image is built on **Debian 13 "trixie"** (`debian:trixie-slim`).  The original brief asked for a rolling release; that
requirement was relaxed during the project.  Findings dated 2026-12-14.

## openSUSE MicroOS: not usable

MicroOS is a host operating system.  It updates itself with
`transactional-update`, which writes a new btrfs snapshot and needs a reboot to
activate it.  A container has neither, and the openSUSE registry publishes no
MicroOS base image (`registry.opensuse.org/opensuse/microos` does not exist).

Flatcar, Fedora CoreOS, Google Container-Optimized OS, Bottlerocket and Talos
are likewise hosts for containers, not bases for them.  Any of them is a
reasonable host for this container.

## Debian Testing: the brief's fallback, not used

Testing works, and the resolver was first built on it.  For an unattended public
resolver it lost on security and predictability:

* **Security fixes arrive later.**  On this date Debian shipped Unbound 1.26.3
  through `trixie-security` while Testing still had 1.26.2.
* **It keeps moving.**  Unattended upgrades cross library transitions, and a
  container left stopped for years may not upgrade in one jump.

## Debian 13 trixie: chosen

* **Neither a rebuild nor an update changes the Debian release.**  `stable-slim`
  was considered: it would move to the next release by itself, bringing a new
  major set of packages, including an Unbound whose behaviour or configuration
  format has not been tried here.
* Security fixes come from `trixie-security`, promptly.
* Unbound's version is **not** frozen within trixie: security and point releases
  can bring a newer one.  The updater validates the configuration with the new
  version and keeps the old process if that fails, and rebuilds are published
  only after the tests pass.
* Security support runs until about August 2028 and LTS until June 2030.
  **Move to a newer Debian before then** by editing the `FROM` lines in
  `Dockerfile` and `tests/Dockerfile.client` and running the tests.

## Others considered

| Image | Outcome |
|---|---|
| Debian oldstable (bookworm) | Unbound 1.17.1 has no `fast_reload`, so blocklist refreshes would stall queries; support ends two years sooner |
| openSUSE Tumbleweed | Works (Unbound 1.26.2), with a heavier package update: 320 MiB peak against 191 MiB on Debian, including reclaimable cache |
| Alpine Edge | Small, a development branch; not tested |
| Wolfi | No Unbound package in its public repository |
| Distroless | No package manager, so no in-container updates |
