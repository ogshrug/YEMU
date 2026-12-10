#!/usr/bin/env bash
# Install the YEMU bundle from this tarball.
#   ./install.sh            -> ~/.local/opt/yemu   (current user, no root)
#   sudo ./install.sh --system -> /opt/yemu        (all users)
#   ./install.sh --uninstall  (add --system for the all-users install): removes the program, its commands and menu
#   entry; your analyses, VMs and settings stay in ~/.local/share/yemu and ~/.config/yemu
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

SYSTEM=0; UNINSTALL=0
for arg in "$@"; do
    case "$arg" in
        --system) SYSTEM=1 ;;
        --uninstall) UNINSTALL=1 ;;
        *) echo "usage: $0 [--system] [--uninstall]" >&2; exit 2 ;;
    esac
done

if [[ $SYSTEM == 1 ]]; then
    PREFIX=/opt/yemu; BIN=/usr/local/bin; SHARE=/usr/local/share
else
    PREFIX="$HOME/.local/opt/yemu"; BIN="$HOME/.local/bin"; SHARE="${XDG_DATA_HOME:-$HOME/.local/share}"
fi

if [[ $UNINSTALL == 1 ]]; then
    for link in "$BIN/yemu" "$BIN/yemu-gui"; do
        # only our own links: never a different yemu someone put there
        [[ -L "$link" && "$(readlink "$link")" == "$PREFIX/"* ]] && rm -f "$link"
    done
    rm -f "$SHARE/applications/io.github.ogshrug.YEMU.desktop"           "$SHARE/icons/hicolor/256x256/apps/io.github.ogshrug.YEMU.png"
    [[ -x "$PREFIX/yemu" ]] && rm -rf "$PREFIX"
    command -v update-desktop-database >/dev/null && update-desktop-database "$SHARE/applications" || true
    echo "Removed YEMU from $PREFIX. Your data and settings are kept (see 'Where data goes' in the README)."
    exit 0
fi

rm -rf "$PREFIX"
mkdir -p "$PREFIX" "$BIN" "$SHARE/applications" "$SHARE/icons/hicolor/256x256/apps"
cp -a "$HERE/YEMU/." "$PREFIX/"
ln -sf "$PREFIX/yemu" "$BIN/yemu"
ln -sf "$PREFIX/yemu-gui" "$BIN/yemu-gui"
cp "$HERE/io.github.ogshrug.YEMU.desktop" "$SHARE/applications/"
cp "$PREFIX/_internal/yemu/gui/assets/yemu.png" "$SHARE/icons/hicolor/256x256/apps/io.github.ogshrug.YEMU.png"
command -v update-desktop-database >/dev/null && update-desktop-database "$SHARE/applications" || true

echo "Installed YEMU to $PREFIX"
echo "  yemu doctor            # check QEMU/KVM/libvirt"
echo "  yemu vm create ubuntu-clean"
echo "  yemu-gui               # or find YEMU in your applications menu"
echo "YEMU checks GitHub for updates and downloads rules and abuse.ch lists; nothing about you is sent."
echo "  Turn any of it off in Settings, see https://github.com/ogshrug/YEMU#privacy"
echo "  To remove YEMU: $0 --uninstall$([[ $SYSTEM == 1 ]] && echo ' --system')"
[[ ":$PATH:" == *":$BIN:"* ]] || echo "Note: add $BIN to your PATH."
