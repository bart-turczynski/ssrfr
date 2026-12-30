#!/usr/bin/env bash
# Runs tests/testthat/test-closed-network.R, the default address rules on a
# closed network (r-binding.md §7), in a container of the fleet image:
#
#   scripts/closed-network.sh
#
# It needs Docker and a login to the image's registry, and no special right for
# the container. The container installs ssrfr and its dependencies over the
# network. Then it moves to a Docker network of its own that is --internal, so
# nothing leads out of it, and gets 93.184.216.34 there as its own address. The
# test proves both before it does anything else, and stops if either is false.
#
# It tests the files as they are in this worktree. The container and the
# network go when the script ends; the image stays. No pipeline runs this.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
image=$(sed -n 's/^FLEET_IMAGE_R_RELEASE=//p' "$root/.fleet-ci/images")
box=""
net=""

# By the IDs of what this run made, never by a name somebody else may use.
cleanup() {
  [ -z "$box" ] || docker rm -f "$box" > /dev/null || left=1
  [ -z "$net" ] || docker network rm "$net" > /dev/null || left=1
  [ -z "${left:-}" ] || echo "left behind: container $box, network $net" >&2
}
trap cleanup EXIT
trap 'exit 130' INT TERM

box=$(docker create --init --cpus 2 --memory 3g \
  -v "$root:/src:ro" "$image" sleep infinity)
docker start "$box" > /dev/null

# Only what the package and this test need, not all of Suggests.
docker exec "$box" bash -euc '
  mkdir -p /pkg /lib-run
  cd /src
  cp -R DESCRIPTION NAMESPACE LICENSE R inst man tests scripts /pkg/
  cd /pkg
  export PKG_SYSREQS=false
  # Not the dated CRAN copy the image names, which lacks later releases.
  codename=$(. /etc/os-release; echo "$VERSION_CODENAME")
  fleet-tools Rscript -e "
    options(repos = c(CRAN = \"https://p3m.dev/cran/__linux__/$codename/latest\"))
    pak::pkg_install(
      c(\"local::.\", \"testthat\", \"webfakes\", \"callr\", \"withr\"),
      lib = \"/lib-run\", dependencies = NA, upgrade = FALSE)"
'

# A subnet of eight addresses, so that Docker claims no more than it must.
net=$(docker network create --internal --subnet 93.184.216.32/29 \
  "ssrfr-closed-network-$$")
docker network disconnect bridge "$box"
docker network connect --ip 93.184.216.34 "$net" "$box"

docker exec -w /pkg -e R_LIBS=/lib-run -e SSRFR_CLOSED_NETWORK=true "$box" \
  Rscript scripts/closed-network.R
