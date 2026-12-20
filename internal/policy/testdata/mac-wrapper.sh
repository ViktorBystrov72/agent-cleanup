#!/bin/bash
# Copy beside the verified compiler, toolchain/ and shim/ in a fresh directory.
set -euo pipefail
kit=$(cd -P -- "$(/usr/bin/dirname "$0")" && pwd)
work=$(pwd -P)
[[ "$work" == "$kit"/work/* && "$1" == "$work/main.rt" ]] || exit 2
clt=/Library/Developer/CommandLineTools
profile='(version 1)
(deny default)
(deny network*)
(allow process-exec (literal (param "EXE")))
(allow file-read* file-map-executable
    (literal (param "EXE"))
    (subpath (param "LIBS")) (subpath (param "SHIM")) (subpath (param "WORK"))
    (subpath "/usr/lib") (subpath "/System/Library/Frameworks") (subpath "/System/Library/PrivateFrameworks")
    (subpath "/Library/Developer/CommandLineTools")
    (literal "/dev/null") (literal "/dev/urandom"))
(allow file-read* (literal "/"))
(allow file-write* (subpath (param "WORK")))
(allow sysctl-read (sysctl-name-prefix "hw."))'

isolated() {
    /usr/bin/env -i HOME="$work" TMPDIR="$work" /usr/bin/sandbox-exec \
        -D EXE="$1" -D WORK="$work" -D LIBS="$kit/toolchain" -D SHIM="$kit/shim" \
        -p "$profile" "$@" </dev/null
}

common=(--library-crates core,os,access,heap,global,alloc,std --crate-name vectors --target aarch64-macos)
interfaces=()
codegen=()
objects=()
for lib in core os access heap global alloc std; do
    stem="$kit/toolchain/$lib/$lib"
    interfaces+=(--interface "$stem.interface")
    codegen+=(--codegen-interface "$stem.codegen-interface")
    objects+=("$stem.object")
done
{
    isolated "$kit/rattle" interface "${common[@]}" --output vectors.rti --codegen-output vectors.rtc \
        "${interfaces[@]}" "${codegen[@]}" "$1"
    isolated "$kit/rattle" object "${common[@]}" --baseline --output vectors.object \
        "${interfaces[@]}" "${codegen[@]}" "$1"
    isolated "$kit/rattle" link "${common[@]}" --unproved --output vectors.o "${objects[@]}" vectors.object
    isolated "$clt/usr/bin/ld" -arch arm64 -platform_version macos 26.0 26.0 \
        -syslibroot "$clt/SDKs/MacOSX.sdk" -o vectors vectors.o "$kit/shim/shim.o" "$kit/shim/threads.o" -lSystem
} >&2
isolated "$work/vectors"
