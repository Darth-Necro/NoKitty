# ClusterFuzzLite build image for the libFuzzer targets in fuzz/ (see fuzz/README.md).
# The OSS-Fuzz Rust base image is pinned by digest; build.sh installs the repository's pinned nightly,
# because the image's own nightly is older than the workspace's rust-version.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:7fc5f87fad79a719bbc25b759cfb0db7a36b0c0425918cd084c8c854c528e07f
COPY . $SRC/nokitty
WORKDIR $SRC/nokitty
COPY .clusterfuzzlite/build.sh $SRC/
