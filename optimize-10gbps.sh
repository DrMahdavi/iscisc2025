#!/bin/bash
#
# Network optimization for Intel X520 under DDoS
# /etc/network/if-up.d/optimize-10gbps
#

# Only run for our 10Gbps interfaces
#if [[ "$IFACE" != "eth7" ]]; then
#    exit 0
#fi

# Wait for interface to be fully up
sleep 2

# Intel X520 specific optimizations
ethtool -G ens64f0 rx 4096 tx 4096
#ethtool -C ens64f0 adaptive-rx on adaptive-tx on
#ethtool -C ens64f0 rx-usecs 25 rx-frames 32 tx-usecs 25 tx-frames 32
ethtool -K ens64f0 gro on gso on tso on lro off

ethtool -G ens64f1 rx 4096 tx 4096
#ethtool -C ens64f1 adaptive-rx on adaptive-tx on
#ethtool -C ens64f1 rx-usecs 25 rx-frames 32 tx-usecs 25 tx-frames 32
ethtool -K ens64f1 gro on gso on tso on lro off

# RSS optimization - use 6 queues for better performance
ethtool -X ens64f0 equal 16
ethtool -X ens64f1 equal 16


# ens64f0 - first physical interface
ethtool -K ens64f0 rx on
ethtool -K ens64f0 tx on
ethtool -K ens64f0 sg on
ethtool -K ens64f0 tso on
ethtool -K ens64f0 gso on
ethtool -K ens64f0 gro on
ethtool -K ens64f0 lro off
ethtool -K ens64f0 rxvlan on
ethtool -K ens64f0 txvlan on
ethtool -K ens64f0 ntuple on
ethtool -K ens64f0 rxhash on
ethtool -K ens64f0 tx-tcp-segmentation on
ethtool -K ens64f0 tx-tcp6-segmentation on
ethtool -K ens64f0 tx-udp-segmentation on
ethtool -K ens64f0 tx-gre-segmentation on
ethtool -K ens64f0 tx-gre-csum-segmentation on
ethtool -K ens64f0 tx-ipxip4-segmentation on
ethtool -K ens64f0 tx-ipxip6-segmentation on
ethtool -K ens64f0 tx-udp_tnl-segmentation on
ethtool -K ens64f0 tx-udp_tnl-csum-segmentation on
ethtool -K ens64f0 tx-gso-partial on
ethtool -K ens64f0 esp-hw-offload on
ethtool -K ens64f0 esp-tx-csum-hw-offload on

# ens64f1 - second physical interface
ethtool -K ens64f1 rx on
ethtool -K ens64f1 tx on
ethtool -K ens64f1 sg on
ethtool -K ens64f1 tso on
ethtool -K ens64f1 gso on
ethtool -K ens64f1 gro on
ethtool -K ens64f1 lro off
ethtool -K ens64f1 rxvlan on
ethtool -K ens64f1 txvlan on
ethtool -K ens64f1 ntuple on
ethtool -K ens64f1 rxhash on
ethtool -K ens64f1 tx-tcp-segmentation on
ethtool -K ens64f1 tx-tcp6-segmentation on
ethtool -K ens64f1 tx-udp-segmentation on
ethtool -K ens64f1 tx-gre-segmentation on
ethtool -K ens64f1 tx-gre-csum-segmentation on
ethtool -K ens64f1 tx-ipxip4-segmentation on
ethtool -K ens64f1 tx-ipxip6-segmentation on
ethtool -K ens64f1 tx-udp_tnl-segmentation on
ethtool -K ens64f1 tx-udp_tnl-csum-segmentation on
ethtool -K ens64f1 tx-gso-partial on
ethtool -K ens64f1 esp-hw-offload on
ethtool -K ens64f1 esp-tx-csum-hw-offload on

# eth7 - bond interface (inherits from slaves but enable what's possible)
ethtool -K eth7 rx on
ethtool -K eth7 tx on
ethtool -K eth7 sg on
ethtool -K eth7 tso on
ethtool -K eth7 gso on
ethtool -K eth7 gro on
ethtool -K eth7 rxvlan on
ethtool -K eth7 txvlan on


# RPS configuration - distribute to all 88 threads
# First 44 threads (0-43) = 0x00000fffffffffff
# All 88 threads = 0xffffffffffffffffffffff
#RPS_MASK="ffffff,ffffffff,ffffffff"
#RPS_MASK_Rx0="0f00f0,0f00f00f,0f00f00f"
#RPS_MASK_Tx0="00f00f,00f00f00,f00f00f0"
#RPS_MASK_Rx1="f00f00,f00f00f0,0f00f00f"
#RPS_MASK_Tx1="0f00f0,0f00f00f,00f00f00"

RPS_MASK_Rx0="000000,00000000,ffffffff"
RPS_MASK_Tx0="000000,00000fff,fffff000"
RPS_MASK_Rx1="000fff,fffff000,00000000"
RPS_MASK_Tx1="ffffff,ff000000,00000000"

#RPS_MASK_Rx0="f0f0f0,f0f0f0f0,f0f0f0f0"
#RPS_MASK_Tx0="0f0f0f,0f0f0f0f,0f0f0f0f"
#RPS_MASK_Rx1="0f0f0f,0f0f0f0f,0f0f0f0f"
#RPS_MASK_Tx1="f0f0f0,f0f0f0f0,f0f0f0f0"

#RPS_MASK_Rx0="ffffff,ffffffff,ffffffff"
#RPS_MASK_Tx0="ffffff,ffffffff,ffffffff"
#RPS_MASK_Rx1="ffffff,ffffffff,ffffffff"
#RPS_MASK_Tx1="ffffff,ffffffff,ffffffff"


for queue in /sys/class/net/ens64f0/queues/rx-*; do
    [ -d "$queue" ] || continue
    echo "$RPS_MASK_Rx0" > "$queue/rps_cpus"
    echo "8192" > "$queue/rps_flow_cnt"
done

# XPS for transmit
for queue in /sys/class/net/ens64f0/queues/tx-*; do
    [ -d "$queue" ] || continue
    echo "$RPS_MASK_Tx0" > "$queue/xps_cpus"
done

for queue in /sys/class/net/ens64f1/queues/rx-*; do
    [ -d "$queue" ] || continue
    echo "$RPS_MASK_Rx1" > "$queue/rps_cpus"
    echo "8192" > "$queue/rps_flow_cnt"
done

# XPS for transmit
for queue in /sys/class/net/ens64f1/queues/tx-*; do
    [ -d "$queue" ] || continue
    echo "$RPS_MASK_Tx1" > "$queue/xps_cpus"
done



echo "Applied 10Gbps DDoS optimizations to ens64f0"
echo "Applied 10Gbps DDoS optimizations to ens64f1"
