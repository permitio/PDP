# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| The [newest stable release](https://github.com/permitio/PDP/releases/latest) | Yes |
| Older releases | No |
| Release candidates (`-rc` tags) | No |

Security fixes ship in a new release of the `permitio/pdp-v2` image. To get a fix, upgrade to the
newest stable release.

## Reporting a vulnerability

Report vulnerabilities privately, through GitHub's private vulnerability reporting:
[report a vulnerability](https://github.com/permitio/PDP/security/advisories/new), or open the
repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue,
discussion or pull request for a vulnerability.

Include what you can of:

- the PDP version (the image tag) and how it runs: Docker, the Helm chart in `charts/pdp`, or
  another setup;
- the affected endpoint or component;
- the steps to reproduce, and what an attacker gains.

Leave real API keys, tokens and user data out of the report.

## Disclosure timeline

- We acknowledge a report within 5 business days.
- We confirm or rule out the issue and keep you updated while we work on a fix.
- Within 90 days of the report we release a fix or publish a GitHub security advisory, on a
  disclosure date agreed with you.
- We credit you in the advisory, unless you prefer not to be named.
