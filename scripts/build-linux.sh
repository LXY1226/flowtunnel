#!/bin/sh
set -eu
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dependency_root="$project_root/third_party"
mkdir -p "$dependency_root"

dependency() {
    name=$1
    folder=$2
    url=$3
    checksum=$4
    archive="$dependency_root/$name.zip"
    if [ ! -f "$archive" ]; then
        curl --fail --location --output "$archive" "$url"
    fi
    printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --status
    if [ ! -d "$dependency_root/$folder" ]; then
        unzip -q "$archive" -d "$dependency_root"
    fi
}

dependency asio-1.36.0 asio-asio-1-36-0 https://codeload.github.com/chriskohlhoff/asio/zip/refs/tags/asio-1-36-0 bcc4e7143352e4556d22cbfd0f072f352bfa87bd6f454fe8d7b1d55cdc8f8695
dependency tomlplusplus-3.4.0 tomlplusplus-3.4.0 https://codeload.github.com/marzer/tomlplusplus/zip/refs/tags/v3.4.0 ad2a4cd786e25305d802e7490ea65a2531195e5834bf6b4fa5a323421fd81f9b
cmake -S "$project_root" -B "$project_root/build/linux" -DCMAKE_BUILD_TYPE=Release
cmake --build "$project_root/build/linux" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}"
ctest --test-dir "$project_root/build/linux" --output-on-failure
