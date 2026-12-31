# Frequently asked questions

### What is Aevr?
A proposed self-hosted, local-first server protection platform from Orvyn Corporation.

### Can I download it now?
No. The public repository currently documents the design. There is no installable or production-ready release.

### Is it a hosting service?
No. Aevr is intended to be installed alongside infrastructure that you administer.

### Which platforms will it support?
Initially Linux servers, with Debian/Ubuntu-family systems proposed for the first validation phase. No supported platform has been announced yet.

### Does it need a cloud account?
A required cloud account is not part of the design. Local operation comes first.

### Will Aevr prevent every DDoS attack?
No. Host-level safeguards can reduce certain abusive application requests, but they cannot restore connectivity when an upstream connection is saturated. Provider-side mitigation remains necessary.

### Will it block IP addresses automatically?
The design defaults to monitoring and explaining. A separately enabled enforcement policy may take scoped, temporary defensive actions with allowlists, expiry and rollback.

### Does it replace existing firewalls or platform security?
No. The intended integration preserves existing rules and works alongside established defensive controls.

### What information will it collect?
Only explicitly configured, security-relevant events with redaction and bounded retention. No default export of raw traffic, credentials or private application data.

### Will it have a dashboard?
An optional authenticated local dashboard is planned. A CLI is part of the initial core plan.

### How much RAM will it use?
No measurements are available. Lightweight operation is a design requirement, and resource usage will be reported using actual repeatable tests.

### Is it open-source?
An open-source implementation release is intended; the final license is pending. No implementation is currently published here.

### When will it release?
There is no announced date. Release decisions depend on milestone evidence and security review.

### Where can I suggest features?
Use the [issue tracker](https://github.com/hiimapollo/Aevr-Security-Program/issues) for non-sensitive questions and proposals.

### Where do I report a vulnerability?
Read the [security policy](../SECURITY.md) and do not publish sensitive details in a public issue.
