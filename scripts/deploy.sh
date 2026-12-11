#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

valid_tag() {
  [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]
}

: "${IMAGE_TAG:?IMAGE_TAG is required}"
: "${GHCR_USER:?GHCR_USER is required}"
if ! valid_tag "$IMAGE_TAG"; then
  echo 'Invalid IMAGE_TAG.' >&2
  exit 1
fi
if [[ $IMAGE_TAG == latest ]]; then
  echo 'IMAGE_TAG=latest is not allowed for production deployments.' >&2
  exit 1
fi
export IMAGE_TAG

if [[ ${1:-} == --token-stdin ]]; then
  IFS= read -r GHCR_TOKEN
elif (( $# != 0 )); then
  echo 'Usage: deploy.sh [--token-stdin]' >&2
  exit 1
fi
: "${GHCR_TOKEN:?GHCR_TOKEN is required}"
export -n GHCR_TOKEN

export GHCR_IMAGE_REPOSITORY="${GHCR_IMAGE_REPOSITORY:-arigatosimarmata/folksart-be}"
if [[ ! $GHCR_IMAGE_REPOSITORY =~ ^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$ ]]; then
  echo 'Invalid GHCR_IMAGE_REPOSITORY.' >&2
  exit 1
fi

registry_image="ghcr.io/$GHCR_IMAGE_REPOSITORY"
rollback_image="$registry_image:local-deploy-rollback"
target_image="$registry_image:$IMAGE_TAG"
compose=(docker compose -f docker-compose.prod.yml)
start=(up -d --remove-orphans --pull never --wait --wait-timeout 30 backend)

if [[ $target_image == "$rollback_image" ]]; then
  echo 'IMAGE_TAG is reserved for the local rollback image.' >&2
  exit 1
fi
if [[ -n ${EXPECTED_IMAGE_DIGEST:-} && ! $EXPECTED_IMAGE_DIGEST =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo 'Invalid EXPECTED_IMAGE_DIGEST.' >&2
  exit 1
fi

exec 9>.deploy.lock
flock -w 30 9

# Keep the pull credential out of the server's persistent Docker settings.
registry_config=$(mktemp -d)
trap 'rm -rf -- "$registry_config"' EXIT
export DOCKER_CONFIG="$registry_config"
printf '%s\n' '{"auths":{"ghcr.io":{}}}' > "$DOCKER_CONFIG/config.json"
echo "$GHCR_TOKEN" | docker login ghcr.io -u "$GHCR_USER" --password-stdin
unset GHCR_TOKEN

current_container=$("${compose[@]}" ps --status running --quiet backend)
if [[ -n $current_container ]]; then
  read -r current_image current_id <<< "$(docker inspect --format '{{.Config.Image}} {{.Image}}' "$current_container")"
  previous_tag=${current_image#"$registry_image:"}
  if [[ $current_image != "$registry_image:$previous_tag" ]] || ! valid_tag "$previous_tag"; then
    echo 'The running backend has no compatible image tag for rollback.' >&2
    exit 1
  fi

  # Pin the running image by ID before a pull can move its tag.
  docker image tag "$current_id" "$rollback_image"
  printf '%s\n' "$previous_tag" > .previous_tag.tmp
  mv -f -- .previous_tag.tmp .previous_tag
fi

"${compose[@]}" pull backend
if [[ -n ${EXPECTED_IMAGE_DIGEST:-} ]]; then
  image_digests=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$target_image")
  if ! grep -Fxq -- "$registry_image@$EXPECTED_IMAGE_DIGEST" <<< "$image_digests"; then
    echo 'Pulled image digest does not match the CI build. The running container was not replaced.' >&2
    exit 1
  fi
fi

if "${compose[@]}" "${start[@]}"; then
  docker image prune -f
  printf 'Healthy backend deployed with tag %s.\n' "$IMAGE_TAG"
  exit 0
fi

printf 'Deployment of %s failed readiness.\n' "$IMAGE_TAG" >&2
if [[ -s .previous_tag ]]; then
  IFS= read -r previous_tag < .previous_tag
  if valid_tag "$previous_tag" && docker image tag "$rollback_image" "$registry_image:$previous_tag" &&
     IMAGE_TAG="$previous_tag" "${compose[@]}" "${start[@]}"; then
    printf 'Rollback to %s is healthy.\n' "$previous_tag" >&2
    exit 1
  fi
  echo 'Rollback could not restore a healthy backend.' >&2
else
  echo 'No previous deployment to restore.' >&2
fi
"${compose[@]}" stop backend || true
exit 1
