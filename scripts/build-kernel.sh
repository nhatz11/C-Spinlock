#!/bin/bash
# Build the C-Spinlock guest kernel: upstream Linux v6.17 + kernel/0001 + kernel/0002,
# configured with kernel/ivh.config.
#
# usage: scripts/build-kernel.sh [BUILD_DIR] [--install]
#   BUILD_DIR    where the source tree is created (default: ./c-spinlock-build)
#   --install    also run "make modules_install install" (needs root)
# environment:
#   LINUX_SRC    path to a clean v6.17 source tree to copy instead of cloning
#   BASE_CONFIG  config to start from (default: make defconfig), e.g. /boot/config-$(uname -r)
#   JOBS         parallel jobs (default: nproc)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
DIR=${1:-$PWD/c-spinlock-build}
INSTALL=0
for a in "$@"; do [ "$a" = --install ] && INSTALL=1; done
[ "$DIR" = --install ] && DIR=$PWD/c-spinlock-build
SRC=$DIR/linux
JOBS=${JOBS:-$(nproc)}

command -v pahole > /dev/null || echo "warning: pahole not found; CONFIG_DEBUG_INFO_BTF (needed by the BPF selector) will fail" >&2
mkdir -p "$DIR"

if [ ! -e "$SRC/.c-spinlock-patched" ]; then
	if [ -n "${LINUX_SRC:-}" ]; then
		echo "== copying $LINUX_SRC"
		cp -a "$LINUX_SRC" "$SRC"
	else
		echo "== cloning Linux v6.17"
		git clone --depth 1 --branch v6.17 \
			https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git "$SRC"
	fi
	echo "== applying patches"
	(cd "$SRC" && git apply "$REPO/kernel/0001-ivh-guest-kernel.patch" \
		   && git apply "$REPO/kernel/0002-libbpf-sched-section.patch")
	# commit the patches in a git clone, so the kernel version is not marked "-dirty"
	[ -d "$SRC/.git" ] && (cd "$SRC" && git add -A && git -c user.name=c-spinlock -c user.email=c-spinlock@localhost \
		commit -q -m "C-Spinlock patches")
	touch "$SRC/.c-spinlock-patched"
fi

cd "$SRC"
echo "== configuring"
if [ -n "${BASE_CONFIG:-}" ]; then
	cp "$BASE_CONFIG" .config
else
	make -s defconfig
fi
scripts/kconfig/merge_config.sh -m .config "$REPO/kernel/ivh.config" > /dev/null
scripts/config --set-str LOCALVERSION "-cspinlock" --disable LOCALVERSION_AUTO
make -s olddefconfig
for opt in $(grep -oE '^CONFIG_[A-Z0-9_]+=[ym]' "$REPO/kernel/ivh.config"); do
	grep -qx "$opt" .config || echo "warning: $opt did not stick in .config" >&2
done

echo "== building with $JOBS jobs"
make -j"$JOBS"
echo "== built $(make -s kernelrelease)"

if [ "$INSTALL" = 1 ]; then
	sudo make modules_install install
	echo "== installed; reboot into $(make -s kernelrelease)"
fi
echo "== source tree for the BPF selector: $SRC (pass it to scripts/arm.sh as KSRC)"
