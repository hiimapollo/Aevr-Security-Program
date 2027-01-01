# Frequently asked questions

### What is Aevr?
A self-hosted gateway and server protection project from Orvyn Corporation. The [offline prototype](GATEWAY.md) needs no Cloudflare account. Public TLS, DNS and distributed infrastructure are [future work](EDGE-PLAN.md).

### Can I download it now?
Experimental source is available for local fixture testing. There is no installable or production-ready release.

### Is it a hosting service?
No. Aevr is intended to be installed alongside infrastructure that you administer.

### Which platforms will it support?
Initially Linux servers, with Debian/Ubuntu-family systems proposed for the first validation phase. No supported platform has been announced yet.

### Does it need a cloud account?
A required cloud account is not part of the design. Local operation comes first.

### Will Aevr prevent every DDoS attack?
No. Host-level safeguards can reduce certain abusive application requests, but they cannot restore connectivity when an upstream connection is saturated. Provider-side mitigation remains necessary.

### Will it block IP addresses automatically?
No firewall rules are changed. In the isolated gateway lab, an explicit short lease can return HTTP 429 on one route. The Rust core remains monitor-only.

### Does it replace existing firewalls or platform security?
No. The intended integration preserves existing rules and works alongside established defensive controls.

### What information will it collect?
Only explicitly configured, security-relevant events with redaction and bounded retention. No default export of raw traffic, credentials or private application data.

### Will it have a dashboard?
An optional authenticated local dashboard is planned. The CLI supports check, serve, status, rules, scan, scan-status, baseline, alerts, audit and offline ack.

### Can it scan for viruses or manage other devices?
The optional [ClamAV adapter](SCANNER.md) checks one selected plain-text file per manual scan. Binary files and archives are outside coverage. Device management is unavailable. The [offline pairing lab](PAIRING.md) permits three scoped read-only projections between simulated endpoints.

### How much RAM will it use?
See the [short diagnostic sample](M4-1-EVIDENCE.md). Lightweight operation is a design requirement, and resource usage will be reported using actual repeatable tests.

### Is it open-source?
An open-source implementation release is intended; the final license is pending. Public source visibility grants no general license.

### When will it release?
There is no announced date. Release decisions depend on milestone evidence and security review.

### Where can I suggest features?
Use the [issue tracker](https://github.com/hiimapollo/Aevr-Security-Program/issues) for non-sensitive questions and proposals.

### Where do I report a vulnerability?
Read the [security policy](../SECURITY.md) and do not publish sensitive details in a public issue.
