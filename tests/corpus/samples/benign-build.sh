#!/bin/sh
# benign: builds and runs a tiny program, like a source install
dir=$(mktemp -d)
printf '#include <stdio.h>\nint main(void){puts("hello");return 0;}\n' > "$dir/hello.c"
if command -v cc >/dev/null 2>&1; then cc -O2 -o "$dir/hello" "$dir/hello.c" && "$dir/hello"; else python3 -c 'print("hello")'; fi
rm -rf "$dir"
