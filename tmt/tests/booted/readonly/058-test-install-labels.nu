# Verify that what bootc and bootupd wrote at install time has the label
# the policy gives it, whatever SELinux state the install ran in. bcvk
# installs bootc CI's VMs with SELinux disabled, so the kernel labels
# nothing; Packit installs from a host with SELinux enabled. bootupd_t
# can't read e.g. /boot/bootupd-state.json labeled default_t or
# unlabeled_t, which fails bootloader-update.service.
use std assert
use tap.nu

tap begin "install-time SELinux labels"

if not ("/sys/fs/selinux/enforce" | path exists) {
    print "# skip: SELinux is disabled"
    tap ok
    exit 0
}

# In upgrade scenarios, an older bootc did the install.
let is_upgrade = ($env.BOOTC_test_upgrade_image? | default "" | is-not-empty)
if $is_upgrade {
    print "# skip: installed by an older bootc"
    tap ok
    exit 0
}

# Everything on the /boot filesystem, but not the ESP below it. A /boot on
# vfat (e.g. the ESP itself) can't hold per-file labels. ostree labels the
# kernels and initramfs it copies to /boot/ostree as they are in /usr, which
# isn't what bootupd reads.
let boot_fstype = (^stat -f -c %T /boot | str trim)
let mislabeled = if $boot_fstype in ["msdos" "vfat"] {
    print $"# /boot is ($boot_fstype), not checking its labels"
    []
} else {
    let exclude = if ("/boot/ostree" | path exists) { ["-e" "/boot/ostree"] } else { [] }
    ^restorecon -nvRx ...$exclude /boot | lines | where { |l| $l | str starts-with "Would relabel" }
}

# The aleph file is labeled as if the physical root were /.
let aleph = "/sysroot/.bootc-aleph.json"
let aleph_expected = (^matchpathcon -n /.bootc-aleph.json | str trim)
let aleph_actual = (^stat -c %C $aleph | str trim)
let mislabeled = if $aleph_actual != $aleph_expected {
    $mislabeled | append $"($aleph) is ($aleph_actual), expected ($aleph_expected)"
} else {
    $mislabeled
}

if ($mislabeled | is-not-empty) {
    print ($mislabeled | str join "\n")
}
assert equal ($mislabeled | length) 0 "Expected install-time files to have their policy labels"

# The unit reads /boot/bootupd-state.json as bootupd_t.
let unit = "bootloader-update.service"
let state = (do { ^systemctl is-failed $unit } | complete | get stdout | str trim)
if $state == "failed" {
    ^journalctl -b -u $unit --no-pager
}
assert ($state != "failed") $"($unit) failed"

tap ok
