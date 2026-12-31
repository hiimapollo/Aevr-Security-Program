# Contributing to Aevr Security

Thank you for helping shape Aevr. We are currently planning the product, so thoughtful, concrete feedback is especially valuable.

## Before opening an issue

Read [the README](README.md), [product scope](docs/PRODUCT.md), [architecture](docs/ARCHITECTURE.md) and [roadmap](docs/ROADMAP.md). Search existing issues. Potential vulnerabilities should follow [SECURITY.md](SECURITY.md), not the public bug tracker.

## Good proposals

Describe who benefits, the problem, the proposed behavior, expected security and privacy impact, resource costs and how the result could be tested. Clearly separate existing behavior and proposed behavior. Avoid treating unimplemented functionality as a bug in a released product.

## Pull requests

1. Discuss substantive architectural or security changes before large patches.
2. Keep changes focused and understandable.
3. Include tests appropriate to the change and state what was not verified.
4. Document privilege changes, new dependencies, data collection, configuration and failure behavior.
5. Never commit credentials, private findings, real user data, binary releases or unauthorized third-party code.
6. Use authorized isolated fixtures and benign synthetic tests. Do not perform attacks or run actual malware.

## Review standards

Security and availability come before convenience. Privileged changes require careful independent review and rollback evidence. Prefer maintained dependencies and clear contracts. Do not introduce fabricated benchmarks, fake status screens or unverified platform claims. Respect contributors; discuss ideas and evidence rather than people.

The final project license and contribution licensing terms are pending. Do not assume this documentation or future code is licensed for redistribution until the maintainer publishes the applicable terms.
