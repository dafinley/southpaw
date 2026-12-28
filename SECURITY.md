# Security policy

## Reporting a vulnerability

Please do not post vulnerability details, credentials or sensitive posture
reports in a public issue, pull request or discussion.

Use **Report a vulnerability** in the
[repository security tab](https://github.com/dafinley/southpaw/security)
when available. If that option is absent, open a
[contact request](https://github.com/dafinley/southpaw/issues/new)
titled `Request for a private security contact` and tag `@dafinley`.
Include no technical details. Wait for a maintainer to arrange a private
channel before sharing your report.

Privately include the Southpaw version or commit, runtime and platform, a
minimal sanitized policy, the expected and actual startup decision, and the
impact. Use a local test environment you control. Remove tokens, internal
hostnames and sensitive paths from evidence.

## Scope

Please report cases where a required control silently passes, a configuration
error allows startup, or a binding misrepresents a failed check. Include the
enforcement mode, `on_unknown` setting and process exit code when relevant.

Southpaw evaluates a point-in-time snapshot from trusted inputs. It does not
install firewall rules, attest a host or guarantee that a child process
retains its posture. See the [documented limits](README.md#scope).
