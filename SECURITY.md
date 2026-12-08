# Security policy

## Reporting a vulnerability in preflight

Please do not open a public issue. Use GitHub's private vulnerability reporting on this repository (Security tab > Report a vulnerability). You will get an acknowledgement within 72 hours.

Examples of what counts: a way to make preflight print or write a raw secret, code execution through a crafted project being scanned, the guard hook being bypassed in a way that writes secrets, or `probe` sending anything other than read-only requests.

## Scope and design

- The scanner reads files and runs `git` read commands. It never executes code from the scanned project.
- `--deps` runs your package manager's audit command in your project directory. Only use it on projects you trust, as you would `npm install`.
- `probe --owner` must only be used on sites you own or are authorized to test.

## False negatives

preflight missing a vulnerability in your app is not a vulnerability in preflight, but we want to know. Open an issue with a minimal, secret-free reproduction.
