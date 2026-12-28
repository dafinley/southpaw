# Kubernetes startup gate

This Job checks the **application container** before running `/bin/echo`.
An init container or sidecar would inspect a different process and mounts.
No Service, cloud credentials, metadata probes or external endpoints are needed.

The [distribution rehearsal](../../.github/workflows/release.yml) runs the
Job twice on a disposable kind cluster. It checks the report, process exit
code and application marker for both the allowed UID and a denied UID.

From the repository root, with Docker and kubectl:

```sh
docker build --target demo -t southpaw-demo:local .
kubectl kustomize examples/kubernetes
```

For a disposable local **kind** cluster, load the image on its nodes. The
Job uses `imagePullPolicy: Never`. Check your current context and namespace
before applying anything. Adapt the image loading step for other local clusters.

```sh
kind load docker-image southpaw-demo:local
kubectl config current-context
kubectl apply -k examples/kubernetes
kubectl wait --for=condition=complete job/southpaw-demo --timeout=120s
kubectl logs job/southpaw-demo
kubectl delete -k examples/kubernetes
```

Expect a JSON report followed by `APPLICATION_STARTED`. To see a block,
delete the demo first, change `allowed_uids` in [southpaw.yaml](southpaw.yaml)
to `[10002]`, then apply again. Expect the Job to fail, a failed
`identity.allowed_uids` check in the logs and **no** application marker.
Clean up with the same policy before restoring it: Kustomize names the
ConfigMap using a content hash. Run `make test-docker` to exercise the
same image and a writable-root failure without Kubernetes.

The Job uses a non-root UID, read-only root filesystem, dropped capabilities,
no privilege escalation and the runtime's default seccomp profile. Compare
the [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/).
The demo explicitly allows all non-root writable mounts to accommodate
different runtimes. For production, inspect the actual mount report, replace
`["/"]` with specific paths, mount the policy read-only, use a pinned app
image and replace `/bin/echo` with the real application and arguments.
