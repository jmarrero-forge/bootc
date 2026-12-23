# number: 74
# extra:
#   selinux_disabled: true
#   fixme_skip_if_uki: true
# tmt:
#   summary: Test the labels of a to-filesystem install onto a separate /boot
#   duration: 30m
#   require:
#     - parted
#     - dosfstools
#     - e2fsprogs
#
#!/bin/bash
# Image builders install onto a separate /boot partition, often with SELinux
# disabled (as this plan's VM is). The kernel then labels nothing, so bootc
# must label what it and bootupd write itself; bootupd_t can't read e.g. an
# unlabeled /boot/bootupd-state.json.

set -xeuo pipefail

bootc image copy-to-storage
IMAGE=localhost/bootc
TARGET=/var/mnt/target
DISK_IMG=/var/tmp/disk-boot-labels.img

truncate -s 15G "$DISK_IMG"
LOOP_DEV=$(losetup -f --show "$DISK_IMG")
cleanup() {
    set +e
    umount -R -l "$TARGET"
    losetup -d "$LOOP_DEV"
    rm -f "$DISK_IMG"
}
trap cleanup EXIT

is_composefs=$(bootc status --json | jq '.status.booted.composefs != null')
install_args=()
root_mkfs_args=()
if [[ $is_composefs == true ]]; then
    bootloader=$(bootc status --json | jq -r '.status.booted.composefs.bootloader' | tr '[:upper:]' '[:lower:]')
    install_args+=(--bootloader "$bootloader")
    root_mkfs_args+=(-O verity)
fi

parted -s "$LOOP_DEV" mklabel gpt \
    mkpart bios 1MiB 2MiB set 1 bios_grub on \
    mkpart esp fat32 2MiB 1026MiB set 2 esp on \
    mkpart boot ext4 1026MiB 2050MiB \
    mkpart root ext4 2050MiB 100%
partprobe "$LOOP_DEV"
udevadm settle
mkfs.vfat -F32 "${LOOP_DEV}p2"
mkfs.ext4 -q -F "${LOOP_DEV}p3"
mkfs.ext4 -q -F "${root_mkfs_args[@]}" "${LOOP_DEV}p4"
ROOT_UUID=$(blkid -s UUID -o value "${LOOP_DEV}p4")
BOOT_UUID=$(blkid -s UUID -o value "${LOOP_DEV}p3")

mkdir -p "$TARGET"
mount "${LOOP_DEV}p4" "$TARGET"
mkdir "$TARGET/boot"
mount "${LOOP_DEV}p3" "$TARGET/boot"
mkdir "$TARGET/boot/efi"
mount "${LOOP_DEV}p2" "$TARGET/boot/efi"

podman run --rm --privileged --pid=host \
    -v "$TARGET:/target" -v /dev:/dev \
    --security-opt label=type:unconfined_t \
    "$IMAGE" \
    bootc install to-filesystem --bound-images skip "${install_args[@]}" \
        --karg="root=UUID=$ROOT_UUID" \
        --root-mount-spec="UUID=$ROOT_UUID" --boot-mount-spec="UUID=$BOOT_UUID" \
        /target

# Compare a label on the target with the policy's label for its path on the
# installed system. getfattr reads the label stored on disk; a missing one
# shows up as "<none>".
mislabeled=0
check_label() {
    local target_path=$TARGET$1 mode expected actual
    if [[ ! -e $target_path && ! -L $target_path ]]; then
        echo "$1: missing"
        mislabeled=1
        return
    fi
    case $(stat -c %F "$target_path") in
        directory) mode=dir ;;
        "symbolic link") mode=lnk_file ;;
        *) mode=file ;;
    esac
    expected=$(matchpathcon -n -m "$mode" "$1")
    actual=$(getfattr -h --only-values -n security.selinux "$target_path" 2>/dev/null | tr -d '\0' || true)
    echo "$1: ${actual:-<none>} (expected $expected)"
    if [[ $actual != "$expected" ]]; then
        mislabeled=1
    fi
}

# Everything on the boot partition, whatever the bootloader put there, but not
# the ESP mounted below it. ostree labels the kernels it copies to /boot/ostree
# as they are in /usr.
boot_dev=$(stat -c %d "$TARGET/boot")
set +x
while read -r dev path; do
    if [[ $dev == "$boot_dev" ]]; then
        check_label "${path#"$TARGET"}"
    fi
done < <(find "$TARGET/boot" -xdev -path "$TARGET/boot/ostree" -prune -o -printf '%D %p\n')
set -x
check_label /.bootc-aleph.json
# On ostree, bootc's container storage only exists once something needs it
if [[ -L $TARGET/ostree/bootc || -e $TARGET/ostree/bootc ]]; then
    check_label /ostree/bootc
fi
test "$mislabeled" = 0
