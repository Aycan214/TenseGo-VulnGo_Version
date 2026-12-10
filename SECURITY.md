# Security Policy

## Reporting a vulnerability in vulngo

Please report security problems in vulngo itself privately through GitHub:
open the repository's **Security** tab and choose **Report a vulnerability**.
Don't open a public issue for them.

Include the vulngo version (`vulngo --version`), what you ran and what
happened. You will get an answer within a week; fixes are released as a new
version and credited in the changelog unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes.

## Scope

vulngo is built to be safe to run against your own sites and repositories:
it sends ordinary GET requests, never submits forms or attack payloads, and
never executes code from a scanned repository. A way to make vulngo do any of
those things, leak a scanned secret, or run code from a repository or a
website is a vulnerability we want to hear about.
