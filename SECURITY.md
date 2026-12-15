# Security

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository ("Security", then "Report a vulnerability"). Please do not open a public issue. Include the version, operating system and steps to reproduce.

Only the latest version receives fixes.

## Boundaries

SENTINEL observes networks you own or are allowed to administer. It does not and will not include exploitation, credential collection, TLS interception or packet injection.

- Scans start only on request and only cover private, directly attached IPv4 networks of up to 1,022 addresses. This is enforced in `SweepTarget`, below the user interface.
- A connection check covers one host and one port per request and sends no data over the connection.
- The application runs without administrator rights and never raises its own.
- The window may only call the commands listed in `apps/desktop/src/main.rs`. Its content security policy blocks every outside connection.
- Commands do not accept file paths. Files are chosen in system dialogs opened by Rust.
- Imported vendor lists are limited to 64 MB and validated before they replace the previous one.
- Capture files are read one packet at a time and never written to. Packets above 1 MiB are refused, conversation and interface tables have fixed limits, and the dissectors are tested with damaged input.
- HTTP query strings, cookies and other request headers are not listed as decoded fields. The byte view does show everything the file contains.
- `unsafe` code is limited to `sentinel-platform`, and clippy rejects blocks without a safety comment.

## Your data

The database holds an inventory of your network, including MAC addresses and your notes. It is not encrypted, so protect it and its backups like any private file. Nothing from an opened capture file is stored in the database or the logs. Logs contain counts and errors, not device details.
