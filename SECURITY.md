# Security policy

**For learning only, never for production.** The lab's build of Mbed TLS records keys and secrets on purpose, and many of its lessons
show an unsafe connection. Neither is a vulnerability.

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's private vulnerability reporting: on the repository's **Security** tab,
choose **Report a vulnerability**. Don't open a public issue for one.

What the lab must keep is in its [requirements](docs/requirements.md), SEC-1 to SEC-4. For example, these are vulnerabilities: another
computer or website that can start a run or read one, a setup file that runs code, and a container that reaches the network outside or
your files.

Say which version or commit is affected, how to reproduce it, and what an attacker gains. You'll get an answer within 14 days. Once a
fix is in, the advisory is published with credit to you, unless you'd rather not be named.

A fault in Mbed TLS itself, without the lab's [patches](patches/), belongs to
[its own project](https://github.com/Mbed-TLS/mbedtls/security). If you aren't sure which of the two it is, report it here.

## What is supported

Only the latest release ([CHANGELOG.md](CHANGELOG.md)). Fixes go to `main` and come out in the next one.
