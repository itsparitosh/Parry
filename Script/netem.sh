#!/bin/sh
# netem.sh <delay_ms> <bandwidth_mbit>: delay every packet on the loopback device by
# delay_ms and cap it at bandwidth_mbit (both servers run on one machine, so every
# message between them is delayed once). 0 ms removes the delay. Needs root.
set -e
D=${1:?usage: netem.sh <delay_ms> <bandwidth_mbit>}
B=${2:?usage: netem.sh <delay_ms> <bandwidth_mbit>}
tc qdisc del dev lo root 2>/dev/null || true
tc qdisc add dev lo root handle 1: htb default 10
tc class add dev lo parent 1: classid 1:10 htb rate "${B}mbit"
tc qdisc add dev lo parent 1:10 handle 10: netem delay "${D}ms"
echo "loopback: delay ${D} ms, bandwidth ${B} Mbit/s"
