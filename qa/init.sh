#!/bin/sh
# PID 1 of the QA VM: bring up the pseudo filesystems the agent needs, load
# the veth/cls_bpf/sch_ingress modules, then hand over to the scenario driver.
# The initramfs has no udev, so devtmpfs must be mounted before /dev/console
# and the serial port exist for anything that opens a tty.

PATH=/bin:/sbin
export PATH

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev || echo "init: devtmpfs mount failed"
mkdir -p /dev/pts /run /var/run/netns /tmp /sys/fs/bpf

/sbin/ip link set lo up || echo "init: cannot bring lo up"

for module in /kmod/*.ko; do
    [ -f "$module" ] || continue
    insmod "$module" || echo "init: insmod $module failed"
done

mount -t bpf bpf /sys/fs/bpf || echo "init: cannot mount the bpf filesystem"

# A probe run names one program on the kernel command line; it loads that
# program and never builds the QA topology, so it needs no qdisc or veth.
probe=$(tr ' ' '\n' < /proc/cmdline | grep '^flowspec\.probe=' | cut -d= -f2 | head -n1)
if [ -n "$probe" ]; then
    exec /app/probe-run.sh "$probe"
fi

exec /app/qa-run.sh
