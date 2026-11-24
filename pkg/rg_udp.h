/*
 * rg_udp.h — wire format between the libiAP2 blob handler and cphudd.
 * One UDP datagram per state emission, loopback only.
 */
#ifndef RG_UDP_H
#define RG_UDP_H

#include <stdint.h>

#define RG_UDP_PORT 39007

#define RG_PKT_MAGIC0  'R'
#define RG_PKT_MAGIC1  'G'
#define RG_PKT_VERSION 1

/* flags */
#define RG_F_LANE_VALID 0x01   /* lane8 carries a real 0x725d payload */
#define RG_F_VISIBLE    0x02   /* guidance visible; if clear, all fields are hide values */

struct rg_pkt {
    uint8_t  magic0;      /* 'R' */
    uint8_t  magic1;      /* 'G' */
    uint8_t  version;     /* 1 */
    uint8_t  flags;       /* RG_F_* */
    uint8_t  icon;        /* HUD icon code for 0x725c; 0 = hide */
    uint8_t  reserved0;
    uint16_t distance_m;  /* LE; for 0x725e, already clamped to 65535 */
    /* v3func4 (2026-11-16): 0x725d is 8 bytes, ONE per lane -- not the
     * 24-byte {ExtTurnId, BmpID lo, BmpID hi} triple this field used to
     * carry. That triple was a pre-2026-11-06 guess at the format; the
     * real one was read back out of libdevice (drawHUDLaneInfo() hardcodes
     * len=8, HUD_ShowLane adds +1 per lane) and then confirmed on the car
     * by the navi tap, which captured only these five patterns:
     *   16 16 01 00 00 00 00 00   right turn, recommended = 3rd lane
     *   01 16 16 16 00 00 00 00   left  turn, recommended = 1st lane
     *   16 16 16 16 00 00 00 00   4 lanes, none recommended
     *   16 16 16 00 00 00 00 00   3 lanes, none recommended
     *   00 00 00 00 00 00 00 00   cleared
     * Values: 0x00 empty / 0x16 lane present / 0x01 recommended lane.
     * The trailing 16 bytes are reserved so the record stays 36 B: the
     * daemon validates datagrams by exact length, and growing this struct
     * would make a stale hot-replaced cphudd drop EVERY frame (the
     * v3diag2c failure). */
    uint8_t  lane8[8];    /* 0x725d payload, forwarded verbatim */
    uint8_t  reserved[16];/* was lane24[24]; keep for a stable 36 B */

    uint32_t seq;         /* LE; emission counter (debug/dedup) */
};                        /* 36 bytes */

/* ==================================================================
 * blob v2 diagnostic packet (2026-11-10)
 *
 * Purpose: find out WHERE the CarPlay data path dies. Three independent
 * stages can each fail silently, and from the receiving side they all
 * look identical ("no frame arrived"), which is why the counters are
 * split by stage rather than merged:
 *
 *   hook side (inside libiAP2)
 *     p1      Device_StartIdentificationMessage entered  (registration)
 *     p2      IdentificationInformation tail entered      (declare RG comp)
 *     p2b     bytes appended by P2 (cumulative; 70 per call)
 *     p3      IdentificationAcceptedMessage entered        (subscribe)
 *     p3s     1 once the 0x52xx subscription was sent
 *     ids     bitmask of the three RG ids seen at P1 time
 *   receive side (0x52xx handlers)
 *     c1/c2/c4  how many 0x5201 / 0x5202 / 0x5204 arrived
 *   send side
 *     pkt     guidance packets built
 *     ok/err  sendto success / failure counts
 *
 * If p1==0 the hook never ran (wrong injection point). If p1>0 but
 * p2==0 the declaration never got called. If p3>0 but c1==0 the
 * subscription went out but nothing came back. If c1>0 but pkt==0 the
 * parser is at fault. If pkt>0 but ok==0 sendto is still broken.
 *
 * Sent on the SAME socket/port as rg_pkt; distinguished by magic1 'D'.
 * ================================================================== */
/* v3func1 (2026-11-14): the diagnostic record is a new, much smaller
 * layout. The magic is deliberately NOT 'R','D' any more: an old cphudd
 * checks magic0=='R' and would otherwise parse 56 bytes as if they were
 * 640. Little-endian in memory this reads 'F','G','D','R', so every old
 * reader rejects it outright and every new reader checks one word. */
#define RG_DIAG_MAGIC   0x52444746u
#define RG_DIAG_VERSION 3

/* v3diag2f: how many entries per table the record carries, and the
 * marker for "the count itself was out of range, nothing was written". */
#define RG_TAB_DUMP_N   20u
/* v3diag2h: the generic Recv table holds up to 39 ids and OUR THREE sit
 * at the END, so the probe must carry the whole thing, not a prefix. */
#define RG_GEN_DUMP_N   40u
#define RG_TAB_CNT_BAD  0xFFFFFFFFu

/* v3func1: the assembly-buffer scan cap is still used by the serialiser
 * hook (it clamps its own accounting), so it stays even though the
 * scan RESULT is no longer shipped in the record. */
#define RG_BUF_SCAN_CAP 4096

struct rg_diag {
    /* v3func1a (2026-11-14): 56 -> 104 B. Three diagnostic probes added so
     * one driving round can answer WHY the guidance overlay goes blank:
     *   - map_head[8]: what rg_map_ptr() actually reads at runtime
     *   - icon_hist[12]: which icon codes actually went out
     *   - hid_*: who called rg_hide (TLV 0x14 vs state==0)
     * Guidance behaviour is unchanged; these are counters only.
     *
     * Layout: 16 x u32 (64) + map_head[8] (8) + icon_hist[12] (24)
     *       + 3 x u16 (6) + 2 x u8 (2) = 104, no padding.
     * Asserted in rg_udp.h / iap2_rg_blob.c / cphudd.c / rg_test.c. */
    uint32_t magic;        /* RG_DIAG_MAGIC */
    uint32_t seq;
    uint32_t c1, c2, c4;
    uint32_t pkt, ok, err;
    uint32_t fill_t1_cnt;
    uint32_t cbkw_n, cbkw_i, cbkw_v;
    uint32_t hid_n;        /* rg_hide calls, regardless of visible state */
    uint32_t hid_t14;      /* ... triggered by TLV 0x14 == 0 */
    uint32_t hid_st0;      /* ... triggered by state (TLV 0x01) == 0 */
    uint32_t hid_last_t;   /* stage 7: mtype at the last hide; 0xFF = fallback
                            * stage 8: mtype that produced this transition
                            *          (0xFF = unknown -> forced STRAIGHT)
                            * Stage-scoped on purpose -- see the v3func4 note
                            * below. cphudd prints the stage-8 reading as
                            * "S8 t=" and the stage-7 one as "last_t=". */
    uint8_t  map_head[8];  /* rg_map_ptr()[0..7] as read at runtime */
    uint16_t icon_hist[12];/* packets actually emitted, indexed by icon */
    uint16_t hid_last_icon;
    uint16_t last_icon;
    uint16_t last_dist;
    uint8_t  stage;
    uint8_t  flags;

    /* v3func2 (2026-11-15): second probe round. The first round proved every
     * hide comes from state==0 but not WHAT a state==0 packet carries -- and
     * that is the fact the fix depends on. Layout keeps all u32 first so the
     * struct stays padding-free: 104 + 4 + 4 + 16 + 2 + 1 + 1 + 4 = 136. */
    uint32_t state0_gap_ms;   /* last completed state=0 -> state!=0 gap, mono ms */
    uint32_t upd5202_hidden;  /* 0x5202 updates that arrived while visible==0 */
    uint16_t state_hist[8];   /* 0x5201 by TLV 0x01 value; [7] = absent or >6 */
    uint16_t st0_last_dist;   /* distance TLV inside the state=0 packet; 0xFFFF none */
    uint8_t  last_state;      /* last TLV 0x01 value seen; 0xFF = none yet */
    uint8_t  st0_last_mt;     /* maneuver type in the state=0 packet; 0xFF none */
    uint16_t st0_tlv_mask[2]; /* TLV ids present in that packet: [0]=0..15 [1]=16..31 */

    /* v3func3 (2026-11-15): the one fact round two could not answer -- what
     * arrives WHILE we are hidden. Silence means the phone simply stopped
     * talking; a stream of state=3 (LOADING) means our own "retain previous
     * visibility" branch latches the screen dark. 136 + 16 + 4 + 4 = 160. */
    uint16_t st_hidden[8];    /* 0x5201 by TLV 0x01 value, visible==0 only */
    uint32_t upd5201_hidden;  /* 0x5201 packets received while visible==0 */
    uint32_t hid_sup;         /* hides cancelled by the 400 ms grace window */
};

/* v3func4 (2026-11-16) -- stage numbers, and why this struct did NOT grow.
 *
 *   stage 3  identification done   (fill / cbkw / map_head snapshots)
 *   stage 7  session ended         (final counters, last frame, hide reason)
 *   stage 8  transition            (NEW: maneuver type or icon moved)
 *
 * Stage 8 needed five values: type, icon, distance, visibility and the
 * monotonic sequence. Four of the five already exist (hid_last_t,
 * last_icon, last_dist, flags, seq), so the record is 160 B exactly as
 * before. That is deliberate, not luck:
 *
 *   The SENDER (blob) needs a FLASH and the RECEIVER (cphudd) is hot-
 *   replaced from USB. If this struct grew, a run where the daemon file
 *   was not updated would send 168-byte records to a 160-byte reader, and
 *   cphudd's exact-length guard would reject EVERY datagram -- stage 3 and
 *   stage 7 included. That is precisely the v3diag2c failure (128-byte
 *   buffer vs 168-byte record) that cost a whole 37-minute driving round
 *   and read on the car as "the blob never loaded".
 *
 *   Keeping 160 B means the worst case of a stale daemon is one line per
 *   transition reading "UNKNOWN stage=8" -- visible, harmless, and the
 *   round still yields its stage 3 / stage 7 data.
 *
 * If a future round genuinely needs new fields, bump the size AND the
 * _Static_assert below, and ship blob + cphudd in the same package. Do not
 * grow this struct for a probe that can ride on existing bytes.
 */

/* The SENDER (blob, inside ipodservice) and the RECEIVER (cphudd) are
 * two different binaries built by two different compiler invocations.
 * They only agree on this layout because they include this file -- so
 * pin it here, where BOTH see it, instead of relying on the two
 * builds happening to pick the same padding.
 *
 * Why this is not paranoia: v3diag2c shipped a receiver whose buffer
 * was a 128-byte literal against a 168-byte record. Every datagram was
 * truncated and then silently dropped by the exact-length guard, and it
 * cost a whole 37-minute on-car round. A size that is only correct by
 * coincidence is a ship-stopper. If you add a field, this line fails on
 * both sides at once and the host unit test fails on the offsets.
 */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct rg_diag) == 160,
               "rg_diag layout changed: update cphudd's offsets AND "
               "rg_test.c's pinned offsetof() checks together");
#endif

#endif /* RG_UDP_H */
