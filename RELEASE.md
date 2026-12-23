# Release Process

`kube-network-policies` is released on an as-needed basis using semantic versioning (`vX.Y.Z`).

## 1. Verify Staging Images on `main`

Every merge to `main` triggers the Prow postsubmit job `post-kube-network-policies-image` (defined in `kubernetes/test-infra` at `config/jobs/image-pushing/k8s-staging-kube-network-policies.yaml`). That job runs `cloudbuild.yaml` -> `make release` and pushes multi-architecture images (`linux/amd64`, `linux/arm64`, `linux/s390x`) to `gcr.io/k8s-staging-networking`.

> **Important:** Wait for `post-kube-network-policies-image` to finish on the target commit on `main` **before** creating the Git tag. `Makefile` computes the staging tag with `$(date +v%Y%m%d)-$(git describe --always --dirty)`, which produces `vYYYYMMDD-<git-describe>` (for example `v20261223-v1.1.3-58-g02bde0f` or `v20261223-02bde0f`, UTC build date) when the commit is not yet tagged.

Check the `images-push` target in `Makefile` as the source of truth for all published image variants. Today it builds 5 images:

| Staging image (`gcr.io/k8s-staging-networking/...`) | Promoted image (`registry.k8s.io/networking/...`) |
| --- | --- |
| `kube-network-policies:<STAGING_TAG>` | `kube-network-policies:vX.Y.Z` |
| `kube-network-policies:<STAGING_TAG>-npa-v1beta1` | `kube-network-policies:vX.Y.Z-npa-v1beta1` |
| `kube-network-policies:<STAGING_TAG>-npa-v1alpha2` | `kube-network-policies:vX.Y.Z-npa-v1alpha2` |
| `kube-network-policies:<STAGING_TAG>-iptracker` | `kube-network-policies:vX.Y.Z-iptracker` |
| `kube-ip-tracker:<STAGING_TAG>` | `kube-ip-tracker:vX.Y.Z` |

Resolve the staging tag and fetch the manifest list digest for each variant (keep the `crane digest` output for the promotion PR description):

```sh
SHORT_SHA="$(git rev-parse --short=7 <COMMIT>)"
STAGING_TAG="$(crane ls gcr.io/k8s-staging-networking/kube-network-policies | grep -E "^v[0-9]{8}-.*${SHORT_SHA}$" | tail -n 1)"
for img in \
  "gcr.io/k8s-staging-networking/kube-network-policies:${STAGING_TAG}" \
  "gcr.io/k8s-staging-networking/kube-network-policies:${STAGING_TAG}-npa-v1beta1" \
  "gcr.io/k8s-staging-networking/kube-network-policies:${STAGING_TAG}-npa-v1alpha2" \
  "gcr.io/k8s-staging-networking/kube-network-policies:${STAGING_TAG}-iptracker" \
  "gcr.io/k8s-staging-networking/kube-ip-tracker:${STAGING_TAG}"; do
  echo "\$ crane digest ${img} $(crane digest "${img}")"
done
```

## 2. Tag and Create the GitHub Release

Once all staging digests are verified:

1. Create and push an annotated tag on the verified `main` commit:
   ```sh
   git tag -s vX.Y.Z <COMMIT> -m "Release vX.Y.Z"
   git push upstream vX.Y.Z
   ```
2. Publish a GitHub Release for `vX.Y.Z` with release notes summarizing:
   - User-visible bug fixes and new features since the previous tag (`git log --oneline <PREV_TAG>..vX.Y.Z`).
   - Any behavioral or flag changes requiring user action.
   - Major dependency updates (Go version, Kubernetes libraries, `network-policy-api`, `nri`, `etcd`).
   - The full PR changelog and compare link.

## 3. Promote Images in `kubernetes/k8s.io`

1. In a fork of `kubernetes/k8s.io`, edit `registry.k8s.io/images/k8s-staging-networking/images.yaml` and add the new digest-to-tag mappings under:
   - `- name: kube-network-policies` (`vX.Y.Z`, `vX.Y.Z-npa-v1beta1`, `vX.Y.Z-npa-v1alpha2`, `vX.Y.Z-iptracker`)
   - `- name: kube-ip-tracker` (`vX.Y.Z`)
2. Open a PR against `kubernetes/k8s.io` titled `promote vX.Y.Z by <github-user>`. Include the `crane digest` lines from Step 1 and `git show --quiet <COMMIT>` in the PR description.
3. Wait for the promotion PR to merge and confirm all promoted tags resolve on `registry.k8s.io/networking/...`:
   ```sh
   for img in \
     "registry.k8s.io/networking/kube-network-policies:vX.Y.Z" \
     "registry.k8s.io/networking/kube-network-policies:vX.Y.Z-npa-v1beta1" \
     "registry.k8s.io/networking/kube-network-policies:vX.Y.Z-npa-v1alpha2" \
     "registry.k8s.io/networking/kube-network-policies:vX.Y.Z-iptracker" \
     "registry.k8s.io/networking/kube-ip-tracker:vX.Y.Z"; do
     crane digest "${img}"
   done
   ```

## 4. Update Repository Manifests and Helm Chart

Open a PR on `kubernetes-sigs/kube-network-policies` updating all image tags and chart versions to `vX.Y.Z`:

- `install.yaml`: `registry.k8s.io/networking/kube-network-policies:vX.Y.Z`
- `install-cnp.yaml`: `registry.k8s.io/networking/kube-network-policies:vX.Y.Z-npa-v1beta1`
- `install-iptracker.yaml`:
  - `registry.k8s.io/networking/kube-ip-tracker:vX.Y.Z`
  - `registry.k8s.io/networking/kube-network-policies:vX.Y.Z-iptracker`
- `charts/kube-network-policies/values.yaml`: `image.tag: "vX.Y.Z"`
- `charts/kube-network-policies/Chart.yaml`: `version: X.Y.Z` and `appVersion: "vX.Y.Z"`

If opened before Step 3 completes, add `/hold` to the PR description. The `Validate Manifest Images` workflow (`.github/workflows/validate-images.yaml`) checks every image in `install*.yaml` and `charts/*/values.yaml` against `registry.k8s.io` and passes once the promoted tags are live.

## 5. Update Downstream Consumers

Update downstream projects that embed `kube-network-policies` as a Go library or pin its container image:

- `kubernetes-sigs/kindnet`: bump `sigs.k8s.io/kube-network-policies` in `go.mod` and wire any new opt-in library behavior in `cmd/kindnetd/main.go`.
- `kubernetes-sigs/kind`: bump `sigs.k8s.io/kube-network-policies` in `images/kindnetd/go.mod`, update `images/kindnetd/cmd/kindnetd/main.go` if needed, and build/bump the `kindnetd` image.
- `kubernetes/kubernetes`: update `cluster/addons/kube-network-policies/kube-network-policies.yaml` when updating the GCE test addon image.
- `kubernetes-sigs/agent-sandbox` (optional): `examples/network-policy-api-sandbox/scripts/02-install-network-policies.sh`.

## 6. Announce

For minor or major releases, post a short release summary to `#sig-network` on Kubernetes Slack and the [SIG Network mailing list](https://groups.google.com/g/kubernetes-sig-network).
