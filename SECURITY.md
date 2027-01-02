# Security

## Reporting a vulnerability

Please don't describe it in a public issue, discussion or pull request.

Use GitHub's private reporting: open the **Security** tab of this repository and choose
**Report a vulnerability**. If you don't see that option, open a public issue that only
asks for a private contact.

**Never attach case data, personal data or real evidence**, not even to a private report. Use a
public test image, or describe the structure of the file. Case folders, audit logs and exports
contain data from the evidence as well.

Please say:

- which version or commit you used, and your operating system
- what could happen, and the steps to reproduce it

No response time is promised.

## Supported versions

Chronoscope is alpha software. Fixes are made on `main`, and reach a release only when the next
one is published. Older releases receive none. See [CHANGELOG.md](CHANGELOG.md).

## What counts

Evidence comes from someone else and is not trusted. Of particular interest:

- a file that runs code, or writes outside the case folder, the chosen export and temporary folders
- any change to the evidence, or an export written over it or into its folder
- a change to a case that `verify` should report but doesn't. The README names one known limit:
  entries cut off at the end of the audit log
- a formula that stays active in a CSV export made with `--excel-safe`
- any network connection made by Chronoscope

Parser plugins are ordinary Python packages. An installed one can do whatever you can do, so
install only those that you trust. That is not a vulnerability in Chronoscope.

A wrong or missing result is serious too. Please report it as a normal issue, with a public
test image, unless it also exposes a vulnerability.
