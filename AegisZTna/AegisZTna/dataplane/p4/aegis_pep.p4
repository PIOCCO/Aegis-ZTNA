/*
 * AegisZTNA Post-Decryption Zero Trust Policy Enforcement Point (P4_16 / v1model)
 *
 * Placement:
 *   Sits between the AegisZTNA Gateway TUN interface (GTUN) and the protected
 *   corporate subnet. Decryption (AES-256-GCM) and mTLS identity verification
 *   remain in the Go Gateway; this P4 pipeline enforces line-rate per-packet
 *   anti-spoofing, deny-by-default micro-segmentation, and session kill-switch.
 *
 * Compile for BMv2 (simple_switch_grpc):
 *   p4c --target bmv2 --arch v1model --p4runtime-files aegis_pep.p4info.txt aegis_pep.p4
 */

#include <core.p4>
#include <v1model.p4>

const bit<16> TYPE_IPV4 = 0x0800;
const bit<8>  PROTO_ICMP = 1;
const bit<8>  PROTO_TCP  = 6;
const bit<8>  PROTO_UDP  = 17;

/*************************************************************************
 *********************** H E A D E R S ***********************************
 *************************************************************************/

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<3>  res;
    bit<9>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

header udp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> len;
    bit<16> checksum;
}

struct metadata {
    bit<16> l4_src_port;
    bit<16> l4_dst_port;
    bit<32> session_meter_idx;
    bit<2>  meter_color;
    bit<1>  session_valid;
}

struct headers {
    ethernet_t ethernet;
    ipv4_t     ipv4;
    tcp_t      tcp;
    udp_t      udp;
}

/*************************************************************************
 *********************** P A R S E R *************************************
 *************************************************************************/

parser AegisParser(packet_in packet,
                   out headers hdr,
                   inout metadata meta,
                   inout standard_metadata_t standard_metadata) {

    state start {
        meta.l4_src_port = 0;
        meta.l4_dst_port = 0;
        meta.session_meter_idx = 0;
        meta.meter_color = 0;
        meta.session_valid = 0;
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            PROTO_TCP: parse_tcp;
            PROTO_UDP: parse_udp;
            default: accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        meta.l4_src_port = hdr.tcp.srcPort;
        meta.l4_dst_port = hdr.tcp.dstPort;
        transition accept;
    }

    state parse_udp {
        packet.extract(hdr.udp);
        meta.l4_src_port = hdr.udp.srcPort;
        meta.l4_dst_port = hdr.udp.dstPort;
        transition accept;
    }
}

/*************************************************************************
 ************ C H E C K S U M   V E R I F I C A T I O N ******************
 *************************************************************************/

control AegisVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply {
        verify_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/*************************************************************************
 ************** I N G R E S S   P R O C E S S I N G **********************
 *************************************************************************/

control AegisIngress(inout headers hdr,
                     inout metadata meta,
                     inout standard_metadata_t standard_metadata) {

    /* Per-session rate limiter (e.g., anti-scan / DDoS protection). */
    meter(4096, MeterType.bytes) session_meter;

    /* Per-rule packet/byte counters for forensic & audit visibility. */
    direct_counter(CounterType.packets_and_bytes) acl_counter;
    direct_counter(CounterType.packets_and_bytes) session_counter;

    action drop_packet() {
        mark_to_drop(standard_metadata);
    }

    /*
     * Stage 1 Action: Mark session valid, bind meter index, and meter traffic.
     * Deleting this entry via P4Runtime acts as an instant data-plane kill-switch.
     */
    action allow_session(bit<32> meter_idx) {
        session_counter.count();
        meta.session_valid = 1;
        meta.session_meter_idx = meter_idx;
        session_meter.execute_meter<bit<2>>(meter_idx, meta.meter_color);
    }

    /*
     * Stage 2 Actions: Micro-segmentation ACL decision.
     */
    action allow_forward(bit<9> egress_port) {
        acl_counter.count();
        standard_metadata.egress_spec = egress_port;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    action deny_forward() {
        acl_counter.count();
        mark_to_drop(standard_metadata);
    }

    /*
     * Table 1: Session Anti-Spoofing & Revocation Kill-Switch.
     * Keyed on leased Virtual IP (srcAddr) and expected gateway ingress port.
     */
    table session_anti_spoof {
        key = {
            hdr.ipv4.srcAddr              : exact;
            standard_metadata.ingress_port : exact;
        }
        actions = {
            allow_session;
            drop_packet;
        }
        size = 4096;
        default_action = drop_packet();
        counters = session_counter;
    }

    /*
     * Table 2: Zero Trust Micro-Segmentation ACL (Deny-by-Default).
     * Programmed by the Go PEP/PDP over P4Runtime.
     */
    table microseg_acl {
        key = {
            hdr.ipv4.srcAddr    : ternary;
            hdr.ipv4.dstAddr    : ternary;
            hdr.ipv4.protocol   : ternary;
            meta.l4_dst_port    : ternary;
        }
        actions = {
            allow_forward;
            deny_forward;
        }
        size = 16384;
        default_action = deny_forward();
        counters = acl_counter;
    }

    apply {
        if (!hdr.ipv4.isValid() || hdr.ipv4.ttl <= 1) {
            drop_packet();
            return;
        }

        // 1. Verify active session & anti-spoofing boundary
        session_anti_spoof.apply();
        if (meta.session_valid == 0) {
            return;
        }

        // 2. Drop red-colored packets (exceeded per-session rate limit)
        if (meta.meter_color == 2) {
            drop_packet();
            return;
        }

        // 3. Enforce per-packet L3/L4 micro-segmentation policy
        microseg_acl.apply();
    }
}

/*************************************************************************
 **************** E G R E S S   P R O C E S S I N G **********************
 *************************************************************************/

control AegisEgress(inout headers hdr,
                    inout metadata meta,
                    inout standard_metadata_t standard_metadata) {
    apply { }
}

/*************************************************************************
 ************* C H E C K S U M   C O M P U T A T I O N *******************
 *************************************************************************/

control AegisComputeChecksum(inout headers hdr, inout metadata meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/*************************************************************************
 *********************** D E P A R S E R *********************************
 *************************************************************************/

control AegisDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
        packet.emit(hdr.udp);
    }
}

/*************************************************************************
 *********************** S W I T C H *************************************
 *************************************************************************/

V1Switch(
    AegisParser(),
    AegisVerifyChecksum(),
    AegisIngress(),
    AegisEgress(),
    AegisComputeChecksum(),
    AegisDeparser()
) main;
