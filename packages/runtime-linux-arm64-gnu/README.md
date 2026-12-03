# `@palladin/runtime-linux-arm64-gnu`

Native glibc arm64 runtime for `@palladin/cli`. The client selects the separately installed system broker for an authorized dedicated Agent UID and requires it whenever a Hardened installation is present; on a host without one, it uses the Linux Convenience worker, whose owner-only key files any process of the same user can read. It has no npm lifecycle scripts and never installs privileged components.
