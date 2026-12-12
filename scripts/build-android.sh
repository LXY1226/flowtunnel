#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
abi=${1:-arm64-v8a}
api=${ANDROID_API:-28}
case "$abi" in
    arm64-v8a) triple=aarch64-linux-android; openssl_target=android-arm64 ;;
    x86_64) triple=x86_64-linux-android; openssl_target=android-x86_64 ;;
    *) printf '%s\n' 'Supported Android ABIs: arm64-v8a, x86_64' >&2; exit 2 ;;
esac
case "$api" in ''|*[!0-9]*) printf '%s\n' 'ANDROID_API must be an integer' >&2; exit 2 ;; esac
[ "$api" -ge 28 ] || { printf '%s\n' 'Android API 28 or newer is required' >&2; exit 2; }
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || {
    printf '%s\n' 'Run this script on Linux x86_64, including WSL.' >&2; exit 2;
}

archive_root="$project_root/third_party/android"
build_root=${ANDROID_BUILD_DIR:-$project_root/build/android-$abi-api$api}
prefix="$build_root/deps"
jobs=${CMAKE_BUILD_PARALLEL_LEVEL:-4}
mkdir -p "$archive_root" "$build_root/logs" "$prefix"
step_log=
trap 'build_status=$?; if [ "$build_status" -ne 0 ] && [ -n "$step_log" ]; then tail -n 40 "$step_log" >&2; fi' 0

fetch() {
    archive=$1
    url=$2
    digest=$3
    if [ ! -f "$archive" ]; then
        curl --fail --location --silent --show-error --retry 3 --output "$archive.part" "$url"
        printf '%s  %s\n' "$digest" "$archive.part" | sha256sum --check --status
        mv "$archive.part" "$archive"
    fi
    printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --status
}

ndk_root=${ANDROID_NDK_HOME:-$archive_root/android-ndk-r30}
if [ ! -d "$ndk_root" ]; then
    [ "$ndk_root" = "$archive_root/android-ndk-r30" ] || {
        printf '%s\n' 'ANDROID_NDK_HOME does not identify an installed NDK.' >&2; exit 2;
    }
    fetch "$archive_root/android-ndk-r30-linux.zip" \
        https://dl.google.com/android/repository/android-ndk-r30-linux.zip \
        753611f410d002cfcd3f3dc2ef49aad532089d3180b436c060a90bf0fcb64df2
    unzip -q "$archive_root/android-ndk-r30-linux.zip" -d "$archive_root"
fi
ndk_revision=$(sed -n 's/^Pkg.Revision = //p' "$ndk_root/source.properties")
if [ "$ndk_revision" != 30.0.16248370 ]; then
    printf '%s\n' 'Use the pinned stable Android NDK r30 (30.0.16248370).' >&2
    exit 2
fi
llvm="$ndk_root/toolchains/llvm/prebuilt/linux-x86_64/bin"
export ANDROID_NDK_HOME="$ndk_root"
export ANDROID_NDK_ROOT="$ndk_root"
export PATH="$llvm:$PATH"
export CC="$llvm/$triple$api-clang"
export CXX="$llvm/$triple$api-clang++"
export AR="$llvm/llvm-ar" RANLIB="$llvm/llvm-ranlib" STRIP="$llvm/llvm-strip"
export CFLAGS='-O2 -fPIC' CXXFLAGS='-O2 -fPIC'
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig" PKG_CONFIG_PATH=
unset PKG_CONFIG_SYSROOT_DIR

fetch "$archive_root/openssl-3.5.9.tar.gz" \
    https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz \
    603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
fetch "$archive_root/libmnl-1.0.5.tar.bz2" \
    https://www.netfilter.org/projects/libmnl/files/libmnl-1.0.5.tar.bz2 \
    274b9b919ef3152bfb3da3a13c950dd60d6e2bcd54230ffeca298d03b40d0525
fetch "$archive_root/libnfnetlink-1.0.2.tar.bz2" \
    https://www.netfilter.org/projects/libnfnetlink/files/libnfnetlink-1.0.2.tar.bz2 \
    b064c7c3d426efb4786e60a8e6859b82ee2f2c5e49ffeea640cfe4fe33cbc376
fetch "$archive_root/libnetfilter_queue-1.0.5.tar.bz2" \
    https://www.netfilter.org/projects/libnetfilter_queue/files/libnetfilter_queue-1.0.5.tar.bz2 \
    f9ff3c11305d6e03d81405957bdc11aea18e0d315c3e3f48da53a24ba251b9f5
fetch "$project_root/third_party/asio-1.36.0.zip" \
    https://codeload.github.com/chriskohlhoff/asio/zip/refs/tags/asio-1-36-0 \
    bcc4e7143352e4556d22cbfd0f072f352bfa87bd6f454fe8d7b1d55cdc8f8695
fetch "$project_root/third_party/tomlplusplus-3.4.0.zip" \
    https://codeload.github.com/marzer/tomlplusplus/zip/refs/tags/v3.4.0 \
    ad2a4cd786e25305d802e7490ea65a2531195e5834bf6b4fa5a323421fd81f9b
for folder in asio-asio-1-36-0 tomlplusplus-3.4.0; do
    if [ ! -d "$project_root/third_party/$folder" ]; then
        case "$folder" in asio-*) archive=asio-1.36.0.zip ;; *) archive=tomlplusplus-3.4.0.zip ;; esac
        unzip -q "$project_root/third_party/$archive" -d "$project_root/third_party"
    fi
done

if [ ! -f "$prefix/.complete" ]; then
    mkdir -p "$build_root/sources" "$prefix/share/licenses"
    for dependency in openssl-3.5.9 libmnl-1.0.5 libnfnetlink-1.0.2 libnetfilter_queue-1.0.5; do
        if [ ! -d "$build_root/sources/$dependency" ]; then
            case "$dependency" in openssl-*) extension=tar.gz ;; *) extension=tar.bz2 ;; esac
            tar -xf "$archive_root/$dependency.$extension" -C "$build_root/sources"
        fi
    done
    if [ ! -f "$build_root/sources/.android-patched" ]; then
        patch --batch -d "$build_root/sources" -p1 < "$project_root/scripts/android-netfilter-uapi.patch"
        touch "$build_root/sources/.android-patched"
    fi
    printf '%s\n' "Building OpenSSL 3.5.9 for $abi / API $api"
    step_log="$build_root/logs/openssl.log"
    (
        cd "$build_root/sources/openssl-3.5.9"
        ./Configure "$openssl_target" no-shared no-tests no-module \
            --prefix="$prefix" --libdir=lib --openssldir=/data/local/tmp/flowtunnel/openssl \
            "-D__ANDROID_API__=$api"
        make -j "$jobs" build_libs
        make install_dev
        cp LICENSE.txt "$prefix/share/licenses/OpenSSL.txt"
    ) >"$build_root/logs/openssl.log" 2>&1
    for dependency in libmnl-1.0.5 libnfnetlink-1.0.2 libnetfilter_queue-1.0.5; do
        printf '%s\n' "Building $dependency for $abi / API $api"
        step_log="$build_root/logs/$dependency.log"
        (
            cd "$build_root/sources/$dependency"
            ./configure --host="$triple" --prefix="$prefix" --libdir="$prefix/lib" \
                --disable-shared --enable-static
            make -j "$jobs"
            make install
            cp COPYING "$prefix/share/licenses/$dependency.txt"
        ) >"$build_root/logs/$dependency.log" 2>&1
    done
    touch "$prefix/.complete"
fi
step_log=

cmake -S "$project_root" -B "$build_root/flowtunnel" \
    -DCMAKE_TOOLCHAIN_FILE="$ndk_root/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM="android-$api" -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$prefix" -DCMAKE_FIND_ROOT_PATH="$prefix" \
    -DOPENSSL_USE_STATIC_LIBS=ON
cmake --build "$build_root/flowtunnel" --parallel "$jobs"
printf '%s\n' "Android build directory: $build_root"
