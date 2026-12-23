# number: 32
# tmt:
#   summary: Test bootc install to-filesystem with separate /var mount
#   duration: 45m
#   require:
#     - parted
#     - lvm2
#     - dosfstools
#     - e2fsprogs
#
#!/bin/bash
# Test bootc install to-filesystem with a pre-existing /var mount point.
# This verifies that bootc correctly handles scenarios where /var is on a
# separate filesystem, which is a common production setup for managing
# persistent data separately from the OS.

set -xeuo pipefail

# Build a derived image with LBIs removed for installation
TARGET_IMAGE="localhost/bootc-install"

echo "Testing bootc install to-filesystem with separate /var mount"

# Copy the currently booted image to container storage for podman to use
bootc image copy-to-storage

# Build a derived image that removes LBIs
cat > /tmp/Containerfile.drop-lbis <<'EOF'
FROM localhost/bootc as base
RUN rm -rf /usr/lib/bootc/bound-images.d/*
# The policy has no label for /var/tmp/.* (<<none>>)
RUN mkdir -p /var/tmp/bootc-var-test && echo tmp > /var/tmp/bootc-var-test/file
RUN mkdir -p /var/lib/bootc-var-test/child && \
    printf 'parent seed\n' > /var/lib/bootc-var-test/parent && \
    printf 'child seed\n' > /var/lib/bootc-var-test/child/seed && \
    chmod 0640 /var/lib/bootc-var-test/child/seed && \
    chown 1001:1002 /var/lib/bootc-var-test/child/seed && \
    ln /var/lib/bootc-var-test/child/seed /var/lib/bootc-var-test/crosslink && \
    ln /var/lib/bootc-var-test/child/seed /var/lib/bootc-var-test/child/hardlink && \
    ln -s seed /var/lib/bootc-var-test/child/symlink && \
    chmod 0750 /var/lib/bootc-var-test/child && \
    chown 1001:1002 /var/lib/bootc-var-test/child
# Set it to have setup-root leave /var to the fstab on composefs. setup-root
# reads its configuration in the initramfs, so regenerate that too. Only a
# BLS image has its initramfs here; a UKI image's is inside the UKI, and the
# kernel stage below regenerates it before the UKI is built.
ARG var_mount_none=
RUN if [ -n "$var_mount_none" ]; then \
        printf '[var]\nmount = "none"\n' >> /usr/lib/composefs/setup-root-conf.toml && \
        kver=$(bootc container inspect --rootfs / --json | jq -r '.kernel.version') && \
        if [ -e /usr/lib/modules/$kver/initramfs.img ]; then \
            dracut -f /usr/lib/modules/$kver/initramfs.img $kver; \
        fi; \
    fi
EOF

is_composefs=$(bootc status --json | jq '.status.booted.composefs')
boot_type=$(bootc status --json | jq -r '.status.booted.composefs.bootType' | tr '[:upper:]' '[:lower:]')

if [[ $is_composefs != "null" && $boot_type == "uki" ]]; then
    allow_missing_verity=()

    if [[ "$(bootc status --json | jq -r '.status.booted.composefs.missingVerityAllowed')" == "true" ]]; then
        allow_missing_verity=("--allow-missing-verity")
    fi

    seal_state="unsealed"

    cat >> /tmp/Containerfile.drop-lbis <<-EOF
FROM base as kernel
ARG var_mount_none=
RUN <<-RUNEOF
    kver=\$(bootc container inspect --rootfs / --json | jq -r '.kernel.version')
    bootc internals uki extract /boot/EFI/Linux/\$kver.efi /boot
    # Put base's [var] mount = "none" into the initramfs that gets sealed
    if [ -n "\$var_mount_none" ]; then
        dracut -f /boot/\$kver/initramfs.img \$kver
    fi
RUNEOF

FROM base as base-final
RUN rm -rf /boot/EFI/Linux/*.efi

FROM base as sealed-uki
RUN --network=none --mount=type=tmpfs,target=/run --mount=type=tmpfs,target=/tmp \
    --mount=type=bind,from=kernel,src=/,target=/run/kernel \
    --mount=type=bind,from=base-final,src=/,target=/run/target <<RUNEOF

    kver=\$(bootc container inspect --rootfs /run/kernel --json | jq -r '.kernel.version')

    /usr/bin/seal-uki \
      --target /run/target \
      --output /out \
      --secrets /run/secrets \
      --kernel-dir /run/kernel/boot/\$kver \
      --seal-state $seal_state \
      --erofs-version "${BOOTC_erofs_version:-v1}" \
      "${allow_missing_verity[@]}"

RUNEOF

FROM base-final

RUN --network=none --mount=type=tmpfs,target=/run --mount=type=tmpfs,target=/tmp \
    --mount=type=bind,from=sealed-uki,src=/,target=/run/sealed-uki \
    --mount=type=bind,from=kernel,src=/,target=/run/kernel \
    /usr/bin/finalize-uki /run/sealed-uki/out \$(bootc container inspect --rootfs /run/kernel --json | jq -r '.kernel.version')
EOF
fi

podman build -t "$TARGET_IMAGE" -f /tmp/Containerfile.drop-lbis

# Create a 15GB sparse disk image in /var/tmp (not /tmp which may be tmpfs)
# Increased this as we want a larger ESP for composefs
DISK_IMG=/var/tmp/disk-var-mount-test.img
truncate -s 15G "$DISK_IMG"

# Setup loop device
LOOP_DEV=$(losetup -f --show "$DISK_IMG")
echo "Using loop device: $LOOP_DEV"

# Cleanup function
cleanup() {
    set +e
    echo "Cleaning up..."
    umount -R -l /var/mnt/target 2>/dev/null
    vgchange -an BL 2>/dev/null
    vgremove -f BL 2>/dev/null
    losetup -d "$LOOP_DEV" 2>/dev/null
    rm -f "$DISK_IMG" 2>/dev/null
}
trap cleanup EXIT

# Create partition table
parted -s "$LOOP_DEV" mklabel gpt
# BIOS boot partition (for GRUB on GPT)
parted -s "$LOOP_DEV" mkpart primary 1MiB 2MiB
parted -s "$LOOP_DEV" set 1 bios_grub on
# EFI partition (1 GiB)
parted -s "$LOOP_DEV" mkpart primary fat32 2MiB 1026MiB
parted -s "$LOOP_DEV" set 2 esp on
# Boot partition (1 GiB)
parted -s "$LOOP_DEV" mkpart primary ext4 1026MiB 2052MiB
# LVM partition (rest of disk)
parted -s "$LOOP_DEV" mkpart primary 2052MiB 100%

# Reload partition table
partprobe "$LOOP_DEV"
sleep 2

# Partition device names
EFI_PART="${LOOP_DEV}p2"
BOOT_PART="${LOOP_DEV}p3"
LVM_PART="${LOOP_DEV}p4"

# Create filesystems on boot partitions
mkfs.vfat -F32 "$EFI_PART"
mkfs.ext4 -F "$BOOT_PART"

# Setup LVM
pvcreate "$LVM_PART"
vgcreate BL "$LVM_PART"

# Create logical volumes
lvcreate -L 4G -n var02 BL
lvcreate -L 256M -n child02 BL
lvcreate -l 100%FREE -n root02 BL

# Create filesystems on logical volumes
mkfs.ext4 -F /dev/BL/var02
mkfs.ext4 -F /dev/BL/child02
mkfs.ext4 -F /dev/BL/root02

# Get UUIDs for bootc install
ROOT_UUID=$(blkid -s UUID -o value /dev/BL/root02)
BOOT_UUID=$(blkid -s UUID -o value "$BOOT_PART")

# Mount the partitions, with /var as a separate partition (unless "novar"
# is passed) and a nested filesystem below it
mount_target() {
    mkdir -p /var/mnt/target
    mount /dev/BL/root02 /var/mnt/target
    mkdir -p /var/mnt/target/boot
    mount "$BOOT_PART" /var/mnt/target/boot
    mkdir -p /var/mnt/target/boot/efi
    mount "$EFI_PART" /var/mnt/target/boot/efi

    # Create EFI directory structure with some files (simulating existing EFI content)
    mkdir -p /var/mnt/target/boot/efi/EFI/fedora
    touch /var/mnt/target/boot/efi/EFI/fedora/shimx64.efi
    touch /var/mnt/target/boot/efi/EFI/fedora/grubx64.efi

    mkdir -p /var/mnt/target/var
    if [[ ${1:-} != novar ]]; then
        mount /dev/BL/var02 /var/mnt/target/var
    fi
    mkdir -p /var/mnt/target/var/lib/bootc-var-test/child
    mount /dev/BL/child02 /var/mnt/target/var/lib/bootc-var-test/child
}

mount_target

echo "Filesystem layout:"
mount | grep /var/mnt/target || true
df -h /var/mnt/target /var/mnt/target/boot /var/mnt/target/boot/efi /var/mnt/target/var

bootloader=$(bootc status --json | jq -r '.status.booted.composefs.bootloader' | tr '[:upper:]' '[:lower:]')

COMPOSEFS_BACKEND_PARAMS=()
KARGS=("--karg=root=UUID=$ROOT_UUID")

if [[ $is_composefs != "null" ]]; then
    COMPOSEFS_BACKEND_PARAMS+=("--bootloader" "${bootloader}")

    tune2fs -O verity /dev/BL/var02
    tune2fs -O verity /dev/BL/root02

    if [[ $boot_type == "uki" ]]; then
        KARGS=()
    fi
fi

run_install() {
    # Run bootc install to-filesystem from within the container image under
    # test, or INSTALL_IMAGE
    podman run \
        --rm --privileged \
        -v /var/mnt/target:/target \
        -v /dev:/dev \
        --pid=host \
        --security-opt label=type:unconfined_t \
        "${INSTALL_IMAGE:-$TARGET_IMAGE}" \
        bootc install to-filesystem \
            "${COMPOSEFS_BACKEND_PARAMS[@]}" \
            "${KARGS[@]}" \
            --root-mount-spec=UUID="$ROOT_UUID" \
            --boot-mount-spec=UUID="$BOOT_UUID" \
            "$@" \
            /target
}

run_install --initialize-var-mounts

# Verify the installation succeeded
echo "Verifying installation..."

if [[ $is_composefs == "null" ]]; then
    test -d /var/mnt/target/ostree
    test -d /var/mnt/target/ostree/repo

    # Verify bootloader was installed (grub2 or loader for different configurations)
    test -d /var/mnt/target/boot/grub2 || test -d /var/mnt/target/boot/loader
else
    test -d /var/mnt/target/composefs

    # TODO(Johan-Liebert1): This is getting bootloader from the VM, which is not quite correct
    # It works for now as the CI runs separately for each bootloader, but we need to get the 
    # bootloader from the installed systemd if we wish to run the tests locally without rebuilding the images
    # This probably also happens in other tests, one instance is install-outside-container
    if [[ $bootloader == "grub" ]]; then
        test -d /var/mnt/target/boot/grub2 || test -d /var/mnt/target/boot/loader
    else
        test -d /var/mnt/target/boot/efi/EFI
        test -d /var/mnt/target/boot/efi/loader/entries
    fi
fi

# Check the volume contents, not just successful deployment. The nested LV
# must contain its own seed files rather than hide them on the parent LV.
test "$(cat /var/mnt/target/var/lib/bootc-var-test/parent)" = 'parent seed'
child=/var/mnt/target/var/lib/bootc-var-test/child
test "$(cat "$child/seed")" = 'child seed'
test "$(stat -c '%u:%g:%a' "$child/seed")" = '1001:1002:640'
test "$(readlink "$child/symlink")" = seed
test "$(cat "$child/hardlink")" = 'child seed'
test "$(cat /var/mnt/target/var/lib/bootc-var-test/crosslink)" = 'child seed'
if selinuxenabled; then
    for path in /var /var/lib/bootc-var-test/child /var/lib/bootc-var-test/child/seed; do
        test "$(stat -c '%C' "/var/mnt/target$path")" = "$(matchpathcon -n "$path")"
    done
fi
# What the policy has no label for keeps its own, or gets its directory's.
# The directory gets /var/tmp's on both backends; the file keeps the label
# of the deployment checkout's file on ostree.
check_unlabeled_path() {
    test "$(cat "$1/tmp/bootc-var-test/file")" = tmp
    if selinuxenabled; then
        test "$(stat -c '%C' "$1/tmp/bootc-var-test")" = "$(matchpathcon -n /var/tmp)"
        test "$(stat -c '%C' "$1/tmp/bootc-var-test/file" | cut -d: -f3)" != unlabeled_t
    fi
}
check_unlabeled_path /var/mnt/target/var
# The nested filesystem's root, and the mountpoint below it on the /var
# filesystem, are the image's directory
check_child_dir() {
    test "$(stat -c '%a %u:%g' "$child")" = '750 1001:1002'
    if selinuxenabled; then
        test "$(stat -c '%C' "$child")" = "$(matchpathcon -n /var/lib/bootc-var-test/child)"
    fi
}
check_child_dir
umount "$child"
test ! -e "$child/seed"
check_child_dir
mount /dev/BL/child02 "$child"
test "$(cat "$child/seed")" = 'child seed'

# The image's /var is also still in the backend's state directory, hidden at
# boot by the separate /var
if [[ $is_composefs == "null" ]]; then
    seeded_var=/var/mnt/target/ostree/deploy/default/var
else
    seeded_var=/var/mnt/target/state/os/default/var
fi
test "$(cat "$seeded_var/lib/bootc-var-test/parent")" = 'parent seed'

# Start over on fresh filesystems, keeping their UUIDs for KARGS
remount_fresh() {
    umount -R /var/mnt/target
    mkfs.vfat -F32 "$EFI_PART"
    mkfs.ext4 -F -U "$BOOT_UUID" "$BOOT_PART"
    mkfs.ext4 -F -U "$ROOT_UUID" /dev/BL/root02
    mkfs.ext4 -F /dev/BL/var02
    mkfs.ext4 -F /dev/BL/child02
    if [[ $is_composefs != "null" ]]; then
        tune2fs -O verity /dev/BL/var02
        tune2fs -O verity /dev/BL/root02
    fi
    mount_target "$@"
}

echo "Caller-mounted /var is left alone without --initialize-var-mounts"
remount_fresh
run_install
test ! -e /var/mnt/target/var/lib/bootc-var-test/parent
test ! -e "$child/seed"
# The image's /var stays in the backend's state directory instead
test "$(cat "$seeded_var/lib/bootc-var-test/parent")" = 'parent seed'

echo "--initialize-var-mounts with only a filesystem below /var"
# No /var filesystem: the state directory is /var at boot, with the nested
# filesystem mounted below it
remount_fresh novar
run_install --initialize-var-mounts
test "$(cat "$child/seed")" = 'child seed'
test "$(stat -c '%u:%g:%a' "$child/seed")" = '1001:1002:640'
test "$(readlink "$child/symlink")" = seed
# composefs images record hardlinks, ostree commits don't
if [[ $is_composefs == "null" ]]; then
    test "$(stat -c %h "$child/hardlink")" = 1
else
    test "$(stat -c %i "$child/seed")" = "$(stat -c %i "$child/hardlink")"
fi
test "$(cat "$seeded_var/lib/bootc-var-test/parent")" = 'parent seed'
if selinuxenabled; then
    test "$(stat -c '%C' "$child/seed")" = \
        "$(matchpathcon -n /var/lib/bootc-var-test/child/seed)"
fi

if [[ $is_composefs != "null" ]]; then
    echo "--initialize-var-mounts for an image with [var] mount = \"none\""
    # setup-root bind-mounts the state directory's var over /var, so a /var
    # filesystem is filled but not used, unless the image sets [var] mount =
    # "none" for the fstab entry of /var to be used instead. This VM can't
    # boot the target (a loop device), so check what it would boot with.

    # Print the setup-root configuration in each initramfs the target boots,
    # each after a "== FILE" line: the UKIs' embedded ones, or the BLS
    # entries' initrd files. Fails if there is none.
    installed_setup_root_confs() {
        local f files
        if [[ $boot_type == uki ]]; then
            mapfile -t files < <(find /var/mnt/target/boot -path '*/EFI/Linux/*.efi' ! -name '*.addon.efi' -type f)
        else
            mapfile -t files < <(find /var/mnt/target/boot -name initrd -type f)
        fi
        test "${#files[@]}" -gt 0
        for f in "${files[@]}"; do
            echo "== $f"
            if [[ $boot_type == uki ]]; then
                rm -rf /var/tmp/uki
                bootc internals uki extract "$f" /var/tmp/uki
                f=$(echo /var/tmp/uki/*/initramfs.img)
            fi
            lsinitrd -f usr/lib/composefs/setup-root-conf.toml "$f"
        done > /var/tmp/setup-root-confs
        cat /var/tmp/setup-root-confs
    }
    # Control: the last installation, from the image without the setting,
    # boots no initramfs that has it
    installed_setup_root_confs
    test "$(grep -cx 'mount = "none"' /var/tmp/setup-root-confs)" = 0

    # Install the image with the setting, with /var and the nested volume
    # mounted. Every initramfs the target boots has the setting.
    podman build --build-arg var_mount_none=1 -t "$TARGET_IMAGE-var-none" \
        -f /tmp/Containerfile.drop-lbis
    remount_fresh
    INSTALL_IMAGE=$TARGET_IMAGE-var-none run_install --initialize-var-mounts
    installed_setup_root_confs
    test "$(grep -cx 'mount = "none"' /var/tmp/setup-root-confs)" = \
        "$(grep -c '^== ' /var/tmp/setup-root-confs)"

    # The /var volume and the nested one hold their parts of the image's
    # /var: the hardlink within the nested volume stays one inode, and the
    # name on the /var volume linked to it gets a copy
    test "$(cat /var/mnt/target/var/lib/bootc-var-test/parent)" = 'parent seed'
    test "$(cat "$child/seed")" = 'child seed'
    test "$(stat -c %i "$child/seed")" = "$(stat -c %i "$child/hardlink")"
    test "$(cat /var/mnt/target/var/lib/bootc-var-test/crosslink)" = 'child seed'
    check_unlabeled_path /var/mnt/target/var
    # The nested filesystem's content is on it, not hidden on the /var one,
    # and both its root and the mountpoint under it have the image's
    # directory metadata
    check_child_dir
    umount "$child"
    test -z "$(ls -A "$child")"
    check_child_dir
    mount /dev/BL/child02 "$child"
    # Nothing on the volumes has a label other than the policy's: what
    # restorecon -n would find to relabel at boot, with paths taken relative
    # to the target
    if selinuxenabled; then
        policy=$(. /etc/selinux/config && echo "$SELINUXTYPE")
        relabel=$(setfiles -n -v -r /var/mnt/target \
            "/etc/selinux/$policy/contexts/files/file_contexts" /var/mnt/target/var 2>&1)
        test -z "$relabel" || { echo "$relabel"; exit 1; }
    fi
    # The state directory still has the image's /var, hidden by the volume
    test "$(cat "$seeded_var/lib/bootc-var-test/parent")" = 'parent seed'
else
    echo "Skipping the [var] mount = \"none\" case: setup-root-conf.toml is composefs-only"
fi

echo "Installation to-filesystem with separate /var mount succeeded!"
