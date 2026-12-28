# southpaw-cli

The `southpaw` executable checks a Linux process before application startup.
Use `init` to create a policy without overwriting an existing one:

```sh
southpaw init --template minimal
southpaw check --policy southpaw.yaml --mode warn --json
# Review the policy, probes and writable mount list before enforcement.
southpaw check --policy southpaw.yaml --mode fail --exec /app/server
```

The minimal template attempts a TCP metadata probe. Disable it before use
where such a probe is inappropriate. With no child process, exit codes are
0 (pass), 1 (warn/degraded) and 2 (fail or error). See
[Southpaw](https://github.com/dafinley/southpaw) for policies, Linux images,
language bindings and limitations.
