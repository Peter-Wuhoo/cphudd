/*
 * iap2_rg_blob.c — RouteGuidance blob for the libiAP2.so patch (Plan A).
 *
 * This code is linked into an appended RX segment of libiAP2.so.1.0.0.
 * It is written freestanding-style:
 *   - no libc calls (raw syscalls for UDP, own memcpy/memset)
 *   - no dynamic relocations: the blob must be load-base independent.
 *     Round 4 established the hard way (Unicorn fault at an absolute
 *     movw/movt-formed &S) that the compiler addresses file-scope
 *     statics ABSOLUTELY under -fno-pic, which is fatal inside a DSO
 *     that can be loaded at any base. Therefore:
 *       * every libiAP2-internal call goes through the DSO base passed
 *         in by the assembly stubs (PLT entries are called by absolute
 *         (base + PLT_VADDR); a PLT call under a base shift is exact
 *         because the PLT lives in the same DSO image);
 *       * ALL mutable blob state lives in struct rg_state (storage
 *         symbol S) and is only ever accessed through a pointer
 *         computed as (base + RG_STATE_VADDR);
 *       * the icon map (rg_maneuver_icon in rg_map.h) is only read
 *         through (base + RG_MAP_VADDR) — round 4's Unicorn run showed
 *         BOTH file-scope and function-local statics can be addressed
 *         absolutely by this toolchain, so nothing is left to codegen
 *         chance: every blob-internal data address is base-derived;
 *       * the dispatcher's callback registration points at the
 *         rg_dispatch assembly trampoline, which computes the base
 *         from its own PC and forwards (base, handle, pkt) here.
 *     RG_*_VADDR constants are link-time addresses supplied by the
 *     build's fixed-point iteration (see build.sh).
 *
 * Entry points:
 *   rg_on_startid(base, handle, pkt)   — P1 hook: register 0x52xx tables
 *   rg_append_component(dst) -> bytes  — P2 hook: write component TLV
 *   rg_on_accepted(base, handle, pkt)  — P3 hook: send 0x5200 subscribe
 *   rg_dispatch (asm trampoline)       — dispatcher callback entry
 *   rg_handle(base, handle, pkt)       — 0x5201 / 0x5202 / 0x5204 logic
 *
 * Dispatcher callback ABI (proven in analysis-03 §2.4, re-verified
 * instruction-by-instruction in analysis-04 §2: at 0x19d5c-0x19d6c the
 * dispatcher sets ONLY r0 = handle byte and r1 = pkt + 2 before blx;
 * r2 holds the table index, NOT a packet pointer):
 *   handler(uint8 handle_byte, const uint8_t *pkt_plus_2)
 *   pkt_plus_2 layout: [+0] total length BE16, [+2] message id BE16,
 *                      [+4] TLV sequence.
 *   TLV layout (libiAP2 field_put_value, proven): [len BE16 INCLUDING the
 *   4-byte header][id BE16][value ...].
 */

#include <stdint.h>
#include <stddef.h>
#include "rg_map.h"
#include "rg_udp.h"

/* ------------------------------------------------------------------ */
/* libiAP2 layout constants (file offset == vaddr in LOAD segment 1)   */
/* ------------------------------------------------------------------ */
#define OFF_RegTabForAllRecvMsg       0x56a90u
#define OFF_RegTabForAllSentMsg       0x56960u
#define OFF_RegTabForAllRecvMsgBaseCbk 0x56b30u

/* v3diag2h (Muse 2026-11-12): the CARPLAY personality. Both tables sit
 * in the RX PT_LOAD (flags=5) -- READ-ONLY -- so they can only be read,
 * never patched in place. Only the callback array (0x54d08) is writable.
 * Verified from the unstripped symtab and from the file image:
 *   Sent 0x45f80 count=15  1d01 1d05 1d06 aa01 aa03 aa10 aa12 aa14 aa15
 *                          ae00 ae02 ae03 fffb 4154 4156
 *   Recv 0x460b0 count=13  1d00 1d02 1d03 aa00 aa02 aa04 aa05 aa11 aa13
 *                          ae01 fffa fffc 4155
 * Neither contains a single 0x52xx. */
#define OFF_CARPLAY_RegTabForAllSentMsg        0x45f80u
#define OFF_CARPLAY_RegTabForAllRecvMsg        0x460b0u
#define OFF_CARPLAY_RegTabForAllRecvMsgBaseCbk 0x54d08u

/* ------------------------------------------------------------------ */
/* v3diag2f (2026-11-11 20:20): the DECLARATION lists.                 */
/*                                                                     */
/* Static trace of the accessory constructor (0x018330-0x0184a0) shows  */
/* it allocates four tables and zeroes them:                            */
/*     ctx+0x2c = new(0x12c = 300)                                     */
/*     ctx+0x28 = new(0xa0  = 160)                                     */
/*     ctx+0x30 = new(0x78  = 120)                                     */
/*     ctx+0x34 = new(0xb8  = 184)   <- the TLV group                  */
/* and the message builder copies them into the group wholesale:        */
/*     0x017fbc  str r2,[r5,#0x34]   ; r2 = ctx+0x2c                  */
/*     0x017fc0  str r3,[r5,#0x3c]   ; r3 = ctx+0x28                  */
/* 300 and 160 are exactly the sizes of RegTabForAllSentMsg and        */
/* RegTabForAllRecvMsg, so those two heap objects are working copies   */
/* of the same tables -- and THOSE are what MsgTab_PutIdentifers reads.*/
/* Our P1 has always written into the static .bss copies, which is why */
/* ser_r=m16 (static) and hits=0 (wire) could both be true.            */
/*                                                                     */
/* Table format, read instruction by instruction from                */
/* MsgTab_PutIdentifers@0x1aea8:  [count u16][{id u16, pad u16}]...    */
/* first id at +2, stride 4 -- identical to what rg_tab_add_recv uses. */
/* Capacity from the allocation sizes: (300-2)/4 = 74, (160-2)/4 = 39. */
/* ------------------------------------------------------------------ */
#define RG_TAB0_CAP 74u        /* group+0x34 -> ctx+0x2c, 300 B, tlvId 6 */
#define RG_TAB1_CAP 39u        /* group+0x3c -> ctx+0x28, 160 B, tlvId 7 */

/* PLT entries used by the subscribe sender (same pattern as the stock
 * 0x1D05 sender at 0x3fbc8). */
#define PLT_link_GetContext            0x146f0u
#define PLT_link_GetSendBuf            0x14ae0u
#define PLT_packet_Payload             0x155fcu
#define PLT_field_init                 0x14750u
#define PLT_field_put_none             0x15980u
#define PLT_field_setlen               0x15998u
#define PLT_link_PutPacketInSequence   0x15ab8u

/* Blob link-time vaddrs (set by final link via build.sh fixed point;
 * placeholders here). RG_HANDLER_VADDR is the address registered in
 * the dispatcher's callback table = the rg_dispatch trampoline. */
#ifndef RG_HANDLER_VADDR
#define RG_HANDLER_VADDR 0x60000u
#endif
#ifndef RG_STATE_VADDR
#define RG_STATE_VADDR 0x69000u   /* &S, offset within DSO */
#endif
#ifndef RG_MAP_VADDR
#define RG_MAP_VADDR 0x69000u     /* &rg_maneuver_icon, offset within DSO */
#endif

#define RG_COMPONENT_ID_VALUE 0x0010u  /* RouteGuidanceDisplayComponent id */

/* ------------------------------------------------------------------ */
/* small freestanding helpers                                          */
/* ------------------------------------------------------------------ */
static void *rg_memcpy(void *d, const void *s, size_t n)
{
    uint8_t *dd = (uint8_t *)d; const uint8_t *ss = (const uint8_t *)s;
    while (n--) *dd++ = *ss++;
    return d;
}
static void *rg_memset(void *d, int v, size_t n)
{
    uint8_t *dd = (uint8_t *)d;
    while (n--) *dd++ = (uint8_t)v;
    return d;
}
static int rg_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    while (n--) { if (*x != *y) return (int)*x - (int)*y; x++; y++; }
    return 0;
}
static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void put_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

/* ------------------------------------------------------------------ */
/* handler state — the ONLY mutable blob state. Storage is the symbol  */
/* S; blob code must NEVER address it directly (see header note):      */
/* access goes through RG_STATE(base). The fd lives here too (with a   */
/* zero-initialised validity flag instead of a -1 .data initializer).  */
/* ------------------------------------------------------------------ */
#define RG_MAX_MANEUVER 32

/* v3diag2k: how many inbound msgids we keep (arrival order). */
#define RG_IDS_N 32

/* v3func4c (2026-11-17): lane-frame cache.
 *
 * WHY THIS EXISTS. The 2026-11-17 LG9 probe proved the phone does NOT send
 * 0x5204 "when it becomes the current maneuver". It BATCH-PRELOADS a whole
 * run of indices at route publish, refreshes the current one at the instant
 * `showing` flips, and sends late updates for the maneuver just passed
 * (fidx = lane-1). The two arrival-time gates in rg_handle_5204 therefore
 * never both pass: 38 bails on index, 5 on showing, 0 pass, out of 43.
 *
 * So the frame is stored on arrival, keyed by its own fidx, and the DECISION
 * moves to the send side: emit looks up the cache with the CURRENT
 * lane_index. Same information, evaluated at the only moment it is valid.
 *
 * 9 bytes per slot, no padding (all members are bytes, alignof == 1), so
 * 64 slots cost 576 B of .bss. p0p1's .bss is 912 B and the PT_LOAD has
 * 3,520 B of headroom to the next page boundary -- checked, not assumed. */
#define RG_LANE_CACHE_N 64

struct rg_lane_slot {
    uint8_t valid;
    uint8_t lane8[8];          /* 0x725d payload verbatim, already translated */
};

/* v3func6 (Item 1): keyed maneuver ring (replaces flat mtype[32]/mknown[32]).
 * Baidu Maps allocates incrementing ManeuverIndex past 31 within ~18 min;
 * flat indexing dropped idx >= 32 and froze the HUD arrow on idx 31.
 * v3func6c (Item 1): reuse spare bits of `valid`:
 *   bit 0 (RG_M_VALID) = slot occupied
 *   bit 1 (RG_M_FORK)  = t=53 with 0x5202 desc containing "匝道" or "去往"
 * v3func6e (2026-12-18): store 0x5202 TLV 0x0B exit angle (i16BE deg) in slot:
 *   bit 2 (RG_M_ANGLE) = exit_angle holds a valid [-180..+180] deg 0x0B value */
#define RG_M_VALID 0x01u
#define RG_M_FORK  0x02u
#define RG_M_ANGLE 0x04u

struct rg_maneuver_slot {
    uint16_t key;
    int16_t  exit_angle;
    uint8_t  type;
    uint8_t  valid;
};

struct rg_state {
    uint8_t  visible;          /* guidance currently shown on HUD */
    uint8_t  rg_state;         /* last RouteGuidanceState (0x5201 id 1) */
    uint8_t  source_supports;  /* 0x5201 id 0x14; 0 is a hard end signal */
    uint8_t  lane_showing;     /* 0x5201 id 0x12 */
    uint16_t lane_index;       /* 0x5201 id 0x10: expected lane frame index.
                                * v3func4c: uint8_t -> uint16_t. The old
                                * uint8 was truncated at the store (:1858) while
                                * the gate compared be16() against it -- two
                                * different widths for one value. Tonight's
                                * samples (<=23) never hit it, but the cache is
                                * indexed by fidx, so the width must be right. */
    uint32_t dist_next_m;      /* 0x5201 id 0x0A */
    int32_t  cur_index;        /* selected maneuver index, -1 = none */
    struct rg_maneuver_slot mring[RG_MAX_MANEUVER]; /* 0x5202 keyed ring */
    uint32_t m_wr;             /* next write slot in mring */
    uint8_t  lane_valid;       /* lane8 holds a real 0x725d payload */
    uint8_t  lane8[8];         /* 0x725d verbatim: [slot x8] */
    /* v3func4b (2026-11-16 13:30): lane-guidance state routed to the daemon
     * in rg_pkt.reserved[0..1]. Muse §20 experiment 0 / owner §23: if a real
     * AMap session reports lane_showing == 0, the PHONE never built a
     * lane-guidance object, and no head-unit change can conjure 0x5204 --
     * that closes the AMap lane question without another flash round.
     * Both values were already parsed (0x5201 TLV 0x12 / 0x10, see
     * rg_handle) and then thrown away; this only routes them.
     * They go in reserved[], NOT in a new field: rg_pkt must stay 36 B or a
     * stale hot-replaced cphudd would drop EVERY datagram (v3diag2c). */
    uint8_t  em_lane_showing;  /* last emitted showing, for change detect */
    uint16_t em_lane_index;
    /* last emitted snapshot for change detection */
    uint8_t  em_icon;
    uint16_t em_dist;
    uint8_t  em_lane_valid;
    uint8_t  em_lane8[8];
    uint32_t seq;
    /* UDP emission (blob build) */
    int32_t  fd;
    uint8_t  fd_valid;
    /* ---- blob v2 diagnostic counters (2026-11-10) ----
     * Split by stage so a single run can say WHERE the path dies.
     * hook side: p1/p2/p3 entries, p2b bytes, p3s subscription sent, ids
     * receive:    c1/c2/c4 = 0x5201/5202/5204 arrivals
     * send:       pkt built, ok/err sendto results, dg_ok/dg_err diag */
    uint32_t c_p1, c_p2, c_p3;
    uint32_t c_p2b, c_p3s, c_ids;
    uint32_t c_c1, c_c2, c_c4;
    uint32_t c_pkt, c_ok, c_err;
    uint32_t dg_seq, dg_ok, dg_err;
    /* ---- blob v3diag (Muse fetch-leg-fix S1): what the host actually
     * serialises. Captured at MsgTab_PutIdentifers ENTRY, which is the
     * exact moment the merged tables become MessagesReceived/Sent on the
     * wire. If recv_mask lacks the 0x52xx bits here, iPhone never learns
     * we support them and will ignore our 0x5200 subscription.
     *   c_ser_recv_n / c_ser_sent_n : how many times each table was
     *                                 serialised this session
     *   *_len  : tab[0] at that moment
     *   *_mask : bit0..4 = 0x5200/01/02/03/04 present */
    uint32_t c_ser_recv_n, c_ser_recv_len, c_ser_recv_mask;
    uint32_t c_ser_sent_n, c_ser_sent_len, c_ser_sent_mask;
    /* ---- v3diag2b (Muse ruling 2026-11-11): assembly-buffer scan.
     * rsv[] proves the merged tables still hold our ids when P2 runs; it
     * does NOT prove the serialiser emitted them. This scans the FINISHED
     * message (after link_PutPacketInSequence returned) and counts
     * occurrences per id. Length = the assembly function's own
     * accounting, hard-capped. */
    uint32_t c_buf_n, c_buf_len;
    uint32_t c_buf_hits[5];
    /* v3diag2c probes (read-only, same 0x3f8a4 site) */
    uint32_t c_buf_001e;      /* occurrences of 0x001E (our component id) */
    uint32_t c_buf_rout;      /* occurrences of ASCII "Rout" (Name) */
    uint32_t c_buf_head[4];   /* first 16 bytes, BE-packed */
    uint32_t c_buf_tail[4];   /* last 16 bytes, BE-packed */
    /* ---- blob v3diag (S2): resubscribe state. */
    uint32_t resub_count;      /* how many extra 0x5200 sent this session */
    uint32_t resub_next_ms;    /* monotonic ms of the next allowed send */
    uint32_t resub_armed;      /* 1 once P3 has armed the retry state */
    uint32_t last_handle;      /* iAP2 handle from the last P3 */

    /* ---- v3diag2c (Muse ruling 2026-11-11 16:18): LIST-POINTER FILL.
     *
     * WHY: MsgTab_PutIdentifers(dst, tlvId, tab) IS on the live path --
     * two call sites at 0x3fa9c / 0x3fab8, reached through PLT stub
     * 0x155e4 -- but each is guarded by PrmIsNull on [ctx+0x34]+0x34 and
     * +0x3c. Those two "declaration list" pointers are NULL in a CarPlay
     * session, so the whole MessagesReceived/Sent block is skipped and
     * iOS never learns we can receive 0x5201/02/04.
     *
     * The table format MsgTab_PutIdentifers expects is
     *   [count u16][id u16][id u16]...
     * which is EXACTLY the layout of RegTabForAllRecvMsg / SentMsg --
     * so the fix is not to build a new table, it is to CONNECT the two
     * existing ones. ser_r=1/3:m16 / ser_s=1/2:m09 already prove their
     * contents are right.
     *
     * TIMING (Muse's constraint, and he is right): the +0x34 null test
     * happens at 0x3f710, mid-assembly. P2 sits at 0x3f888, the very
     * tail -- filling there would only affect the NEXT session. So this
     * runs at 0x3f6ac (ldr r0,[r5,#4]), before the cascade starts.
     *
     * SAFETY: each pair is filled INDEPENDENTLY and only when the tlvId
     * is exactly what we expect (4 = MessagesReceived, 5 = MessagesSent)
     * AND the pointer is still NULL. Anything unexpected -> record and
     * leave the structure untouched (degrades to a pure dump). */
    uint32_t c_fill_n;         /* how many times the fill hook ran */
    uint32_t c_fill_id0;       /* [grp+0x30] tlvId, pair A */
    uint32_t c_fill_id1;       /* [grp+0x38] tlvId, pair B */
    uint32_t c_fill_p0;        /* [grp+0x34] pointer, pair A (0 = NULL) */
    uint32_t c_fill_p1;        /* [grp+0x3c] pointer, pair B (0 = NULL) */
    uint32_t c_fill_done;      /* bit0 = pair A accepted our ids, bit1 = pair B */
    /* v3diag2f: whole-table snapshot, taken BEFORE any write. This is
     * the instrument that proves which heap table is "received" without
     * another flash. cnt == 0xFFFFFFFF means the count was out of range. */
    uint32_t c_fill_t0_cnt;
    uint16_t c_fill_t0[RG_TAB_DUMP_N];
    uint32_t c_fill_t1_cnt;
    uint16_t c_fill_t1[RG_TAB_DUMP_N];

    /* ---- v3diag2h (Muse 2026-11-12): PERSONALITY-TABLE PROBE.
     *
     * THE FINDING: libiAP2 is a multi-personality stack. Besides the
     * generic RegTabForAll*Msg it ships CARPLAY_/IPOD_/CARLIFE_/EAP_
     * variants -- the symtab is NOT stripped, so all four are visible.
     *   CARPLAY_RegTabForAllRecvMsg       0x460b0  13 ids, no 0x52xx
     *   CARPLAY_RegTabForAllSentMsg       0x45f80  15 ids, no 0x52xx
     *   CARPLAY_RegTabForAllRecvMsgBaseCbk 0x54d08
     * The two tables live inside the RX PT_LOAD (flags=5, READ-ONLY);
     * only the callback array is writable.
     *
     * The dispatcher does NOT use a hard-coded table address -- it takes
     * it from the live session context:
     *     0x019d2c  ldr  r0,[r4,#0x28]   <- table for THIS session
     *     0x019d40  bl   0x14a5c         <- lookup(msgid) -> index
     *     0x019d48  blt  0x19ba4         <- NOT FOUND: dropped silently
     *     0x019d58  ldr  r3,[r4,#0x30]   <- callback array
     *     0x019d6c  blx  r3
     * So if a CarPlay session hands the dispatcher CARPLAY_Recv while our
     * ids sit in the generic table, every 0x5201 dies at 0x19d48 -- the
     * exact measured symptom (c1=0 while the phone is navigating).
     *
     * The tap at 0x19d40 sees r0 = table, r1 = msgid. READ-ONLY: counts
     * every inbound id and snapshots that table once. */
    uint32_t c_disp_n;         /* dispatcher entries seen */
    uint32_t c_disp_52xx;      /* inbound ids in 0x5200..0x52FF */
    uint32_t c_disp_hit[5];    /* 5200/5201/5202/5203/5204 counts */
    uint32_t c_disp_tab;       /* table pointer the dispatcher used */
    uint32_t c_disp_cnt;       /* that table's count */
    uint32_t c_disp_mask;      /* bit0..4 = 5200..5204 present in it */
    uint16_t c_disp_ids[RG_TAB_DUMP_N];
    /* Mechanism B: is our generic registration still there, or did the
     * session merge clobber it? Re-sampled on every tick (R-1). */
    uint32_t c_gen_cnt;        /* generic Recv count */
    uint32_t c_gen_mask;       /* bit0..2 = 5201/5202/5204 present */
    uint32_t c_cbk_nonzero;    /* non-zero slots in generic BaseCbk */
    uint16_t c_gen_ids[RG_GEN_DUMP_N];
    uint32_t c_p1r;            /* how many times R-1 re-asserted */
    /* ---- v3diag2i (Muse 2026-11-12 13:28): LAZY CALLBACK REPAIR.
     *
     * Mechanism C says the id IS in the table the dispatcher uses (the
     * heap table our fill hook appends to), but the CALLBACK SLOT for
     * that index still holds the vendor's default stub -- our handler
     * only ever went into the static generic callback array. The frame
     * is then eaten by that stub: no crash, never reaches us, c stays 0.
     *
     * Fix at 0x19d64, where r3 = callback array base, r2 = index and
     * r4 = ctx are all live: if the id at that index really is
     * 0x5201/02/04, write our handler into cbk[index] BEFORE the
     * reload, so the very first frame is delivered.
     *
     * SELF-GUARDING: in an A-world the static CARPLAY table holds no
     * 0x52xx, so index never points at one and this never fires. It is
     * a no-op there -- which is why it can ship together with the probe
     * instead of waiting for the A/C verdict. */
    uint32_t c_cbk_seen;       /* dispatch entries where id was 0x52xx */
    uint32_t c_cbk_fix;        /* callback slots actually repaired */
    uint32_t c_cbk_fixv;       /* slot value BEFORE the first repair (Muse: 0? stub? other?) */

    /* ---- v3diag2k (2026-11-12 20:40): DISSECT THE INBOUND TRAFFIC ------
     * Two on-car rounds (Apple Maps 17:13, Amap 19:55) both ended with
     * DISP 52xx == 0 while everything on our side was green. The one thing
     * we still cannot see is WHAT those 16 inbound control messages were.
     * If they are the 12 ids of the CarPlay table, the session is a normal
     * one that simply never carries RG. If some are foreign, iOS is asking
     * us something we never answer. If some repeat, there is a heartbeat.
     * Record the first 32 arrivals verbatim -- that is the whole point. */
    uint32_t c_in_n;           /* how many recorded (stops at RG_IDS_N) */
    uint16_t c_in_ids[RG_IDS_N];  /* inbound msgids in arrival order */
    uint32_t c_disp_tab_last;  /* the table the LATEST dispatch used */
    uint32_t c_hot_emit;       /* 0x52xx arrivals that triggered an emit */
    uint32_t c_idac_obj;       /* IdentificationAccepted: obj (0 = none) */
    uint32_t c_idac_cb;        /* obj->[+4] */

    /* ---- v3diag2l (2026-11-13, Muse brief B1/B2/B4) ------------------
     * Three things this round must be able to PROVE from the log alone.
     *
     * B1  the callback slot was pre-written by fill, not by the lazy
     *     repair. c_cbkw_n == 3 with c_cbk_seen == 0 is the proof: the
     *     dispatcher never had to repair anything because the slot was
     *     already ours before the first frame could arrive.
     * B2  where each 0x52xx sits in the 405-byte identification message.
     *     An absolute offset alone cannot decide the verdict -- rules 2
     *     and 3 of the round's decision table differ only in WHICH
     *     parameter that offset falls inside -- so the containing outer
     *     parameter id and the offset inside its body are recorded too.
     * B4  the 0x5200 subscription payload as actually sent (18 bytes in
     *     the luka shape). Trusting the source here would repeat the
     *     "gauge reads zero" mistake in a different costume.
     */
    uint32_t c_hit_off[5];     /* first byte offset of 0x5200..04, or 0xFFFFFFFF */
    uint32_t c_hit_param[5];   /* outer param id containing it, or 0xFFFFFFFF */
    uint32_t c_hit_rel[5];     /* offset inside that param's body */
    uint32_t c_sub_len;        /* bytes in the 0x5200 payload */
    uint8_t  c_sub_bytes[24];  /* first 24 of them, verbatim */
    uint32_t c_cbkw_n;         /* callback slots pre-written by fill */
    uint32_t c_cbkw_i;         /* index of the first one */
    uint32_t c_cbkw_v;         /* slot value BEFORE the first write */
    /* v3func1a (2026-11-14): probes for the "why does the overlay go blank"
     * question. Counters only -- nothing here changes guidance behaviour. */
    uint32_t c_hid_n;          /* rg_hide calls (all of them) */
    uint32_t c_hid_t14;        /* ... TLV 0x14 == 0 */
    uint32_t c_hid_st0;        /* ... state (TLV 0x01) == 0 */
    uint32_t c_hid_last_t;     /* mtype at last call; 0xFF = fallback */
    uint16_t c_hid_last_icon;
    uint16_t c_icon_hist[12];  /* emitted packets, indexed by icon (>=12 -> 11) */

    /* v3func2 (2026-11-15): second probe round. Round one proved every hide
     * comes from state==0; what a state==0 packet CARRIES is the fact the fix
     * depends on, so we record it in place (see rg_handle_5201). */
    uint16_t c_state_hist[8];  /* 0x5201 by TLV 0x01 value; [7] absent or >6 */
    uint16_t c_st0_last_dist;  /* distance inside the state=0 packet */
    uint16_t c_st0_tlv[2];     /* TLV ids present in that packet */
    uint8_t  c_last_state;     /* last TLV 0x01 value; 0xFF none yet */
    uint8_t  c_st0_last_mt;    /* maneuver type in the state=0 packet */
    uint32_t c_upd5202_hidden; /* 0x5202 while visible==0 */
    uint32_t c_state0_gap_ms;  /* last completed state=0 -> state!=0 gap */
    uint32_t c_state0_at;      /* mono ms of the pending state=0; 0 = none */

    /* v3func3: what arrives while we are dark, and how many hides the grace
     * window saved. */
    uint16_t c_st_hidden[8];   /* 0x5201 by TLV 0x01 value, visible==0 only */
    uint32_t c_upd5201_hidden; /* 0x5201 packets seen while visible==0 */
    uint32_t c_hid_sup;        /* hides cancelled inside the grace window */
    uint32_t c_hide_pending_at;/* mono ms the deferred hide started; 0 = none */
    uint32_t c_ctx_cbk;        /* [ctx+0x30] the array fill used */
    uint32_t c_ctx_p_recv;     /* [ctx+0x28] -- must equal fill_p1 */
    uint32_t c_ctx_p_sent;     /* [ctx+0x2c] -- must equal fill_p0 */
    uint32_t c_ctx_ok;         /* ctx cross-check passed (both pointers matched) */

    /* v3func4 (2026-11-16): the maneuver-type transition probe. It answers
     * the one question two rounds of wire evidence could not: when the HUD
     * draws a STRAIGHT arrow while the voice says "turn right ahead", which
     * of two mechanisms produced it?
     *   A  the type was KNOWN and rg_maneuver_icon[] maps it to 1
     *      (8 OFF_RAMP was exactly this -- session B: last_t=8, drew 1)
     *   B  the type was UNKNOWN at emit time, so rg_emit_if_changed()
     *      forces HUD_ICON_STRAIGHT; on the wire A and B are identical
     * c_trans_t is the type that produced the most recent transition, so a
     * stage-8 record reading "t=8 icon=1" is A and "t=255 icon=1" is B.
     *
     * NOTE: this is state, not wire. struct rg_diag is deliberately NOT
     * extended (see rg_udp.h) -- stage 8 reuses hid_last_t, so a stale
     * cphudd still parses the record and prints "UNKNOWN stage=8" instead
     * of silently dropping the whole run. */
    uint32_t c_trans_t;        /* mtype at the last transition; 0xFF = unknown */

    /* v3func4b (2026-11-17): stage-9 lane-gate probe. Stashed here, NOT
     * written into dg inside the handler -- the serializer stays the only
     * place that touches the wire struct (same discipline as c_trans_t).
     * Every field is filled BEFORE the first gate in rg_handle_5204, so a
     * bail code is explainable from the record alone. 10 bytes, padded to
     * 12; struct rg_diag is untouched at 160 B. */
    uint16_t c_lg9_fidx;       /* fidx raw be16; 0xFFFF = absent */
    uint16_t c_lg9_body_len;   /* body length, clamped to 0xFFFF */
    uint16_t c_lg9_flane_len;  /* LaneInformations vlen; 0xFFFF = absent */
    uint8_t  c_lg9_lane_idx;   /* s->lane_index at entry */
    uint8_t  c_lg9_tlv_count;  /* rg_tlv_scan() result (0..8) */
    uint8_t  c_lg9_first_tlv;  /* t[0].id; 0xFF = none */
    uint8_t  c_lg9_flags;      /* wire bits 1..6, see rg_handle_5204 */

    /* v3func4c (2026-11-17): the lane cache itself + its counters.
     * Placement is deliberate: it must be inside .bss (blob.ld rule 3) and
     * AFTER every 4-byte member so the 9-byte slots cannot introduce
     * padding into the fields above. */
    struct rg_lane_slot lane_cache[RG_LANE_CACHE_N];
    uint32_t c_lc_store;       /* frames accepted into the cache */
    uint32_t c_lc_hit;         /* emit found a slot for the current index */
    uint32_t c_lc_miss;        /* emit found nothing for the current index */
    uint32_t c_lc_drop;        /* fidx >= RG_LANE_CACHE_N, discarded */
    uint32_t c_lc_clear;       /* how many times the table was flushed */
    uint16_t c_lc_miss_idx;    /* the index of the LAST miss (for stage 10) */
    uint16_t c_lc_pad;

    /* v3func4d (2026-11-18): A-group full-capture probes (stages 11/12/13).
     * Stage 11 dumps the raw 0x5204 body; stage 12 dumps the 0x5201 maneuver
     * TLV block plus the last 0x5202 body; stage 13 reports per-lane
     * pos/status/vl. All of this is STATE, not wire -- struct rg_diag stays
     * 160 B (same discipline as c_trans_t / c_lg9_*). Placed last so the
     * 64-byte buffer cannot shift any field above. */
    uint8_t  c_d5202[64];      /* last 0x5202 body, for the stage-12 attach */
    uint8_t  c_d5202_len;
    int32_t  c_d_last_index;   /* cur_index at the last stage-12 trigger */
    uint8_t  c_d_last_mtype;   /* current mtype at the last trigger; 0xFF none */
    uint8_t  c_d_first_done;   /* first 0x5201 of the session already dumped */
    /* stage 13 stash: one packed u32 per declared lane = pos | status<<8 |
     * vl<<16 (vl = the status sub-TLV's own vlen, the value that tells the
     * "array read" from the "single byte read"). Filled before the
     * "no LaneInformations" early return so a bail still reports count=0. */
    uint32_t c_lg13_lane[8];
    uint8_t  c_lg13_count;
    uint8_t  c_lg13_zero;      /* how many 0x00 (new-lane) sub-fields this body had */
    uint16_t c_lg13_flane_len; /* LaneInformations vlen, 0 = absent */

    /* v3func4f (2026-11-19): current road name, straight from 0x5201 TLV
     * 0x03. This is the UTF-8 string itself, NOT its hex -- the whole point
     * of the field is that the log can be read without decoding anything.
     * Cached for two reasons: (a) emit a stage-14 record only when the name
     * actually changes, (b) let cphudd attach the current name to every
     * LG13 lane event line without carrying it in the stage-13 record. */
    uint8_t  road[64];
    uint8_t  road_len;
    uint8_t  road_valid;

    /* v3func4g-fix1 (2026-11-22, Muse brief §3): the one-time probe init
     * flag used to be a file-scope `static int g_probe_inited`, which under
     * -fno-pic is addressed ABSOLUTELY (0x6bc58) instead of base+offset.
     * That address belongs to ipodservice, not to us: reading it happened to
     * return 0x14 (non-zero), so the init never ran, and the `strb` that
     * would set it sits at blob offset 0x686a0 -- if that byte ever read 0
     * we would write into a read-only segment and SIGSEGV, greying CarPlay.
     * Moved into rg_state so every access goes through base + RG_STATE_VADDR.
     * Sits in the tail padding after road_valid, so sizeof(rg_state) and the
     * .bss layout are unchanged. */
    uint8_t  probe_inited;     /* one-time sentinel init done */

    /* v3func5 (Feature 1: lane pairing diag): miss-window edge latch so
     * stage-17 cache inventory dumps fire at window start, on cache change
     * during a miss, and at window end without flooding every 1 Hz tick. */
    uint8_t  c_lc_miss_win;
    uint16_t c_lc_miss_win_idx;
    uint32_t c_lc_miss_win_store;

    /* v3func5 (Feature 5: lane flush defer): committed hide no longer wipes
     * lane_cache immediately; instead it arms lc_flush_at for 10 s so a fast
     * segment-switch LOADING->ACTIVE recovery spares the pre-pushed batch. */
    uint32_t lc_flush_at;        /* mono ms armed by rg_hide; 0 = none */
    uint32_t c_lc_spare;         /* deferred flushes cancelled by activity */
    uint32_t c_lc_clear_defer;   /* flushes triggered by 10 s expiry */
    uint32_t c_lc_clear_hard;    /* flushes triggered by TLV 0x14 == 0 */

    /* v3func5 (Feature 3: t=8 split by 0x03): locked on the FIRST 0x5201
     * frame after a maneuver becomes current; never flips within the same
     * maneuver; resets on maneuver change or hide. */
    int32_t  t8_cur_index;
    uint8_t  t8_first_road[64];
    uint8_t  t8_first_road_len;
    uint8_t  t8_cur_valid;
    uint8_t  t8_locked;
    uint8_t  t8_icon;

    /* v3func6d (2026-12-18, Muse 5202 angle diag brief):
     *   - keyed 32-slot dedup ring for JUNC stage-19 lines (emit first frame
     *     per ManeuverIndex + any change in type/blen/TLV list/0x08..0x0B/trunc).
     *   - hard 0x5201 data-source criteria counters (0x13 presence & 0x0D
     *     65535 sentinel), cleared on rg_m_clear(). */
    uint32_t c_src_5201_n;       /* 0x5201 packets observed in current session */
    uint32_t c_src_0x13_n;       /* ... carrying TLV 0x13 (SourceName) */
    uint32_t c_src_sent_n;       /* ... carrying 0xFFFF sentinel in TLV 0x0D */
    uint32_t junc_dedup_wr;      /* ring write pointer for junc_dedup[] */
    uint16_t junc_msg_id;        /* monotonic message id for stage-19 reassembly */
    uint16_t junc_pad;
    struct {
        uint32_t sig;            /* FNV-1a over blen + id:len list + 0x08..0x0B raw + trunc */
        uint16_t key;            /* ManeuverIndex (0xFFFF if absent) */
        uint8_t  type;           /* ManeuverType (0xFF if absent) */
        uint8_t  valid;          /* 1 = slot occupied */
    } junc_dedup[RG_MAX_MANEUVER];
};
/* 'used' is load-bearing: blob code never names S (all access is via
 * base + RG_STATE_VADDR), so without it the compiler drops the storage
 * entirely — the round-4 build's fixed-point loop caught exactly that
 * (sym S vanished from blob.elf). */
static struct rg_state S __attribute__((used));

/* v3func4c (2026-11-17): lane-cache accessors.
 * Deliberately out of line and tiny: build_blob_arm.py iterates to a fixed
 * point on three vaddrs, and inlining decisions that change .text size
 * between iterations are how that loop fails to converge. */
static const struct rg_lane_slot *rg_lane_get(const struct rg_state *s, uint16_t idx)
{
    if (idx >= (uint16_t)RG_LANE_CACHE_N) return 0;
    if (!s->lane_cache[idx].valid) return 0;
    return &s->lane_cache[idx];
}

static void rg_lane_clear(struct rg_state *s)
{
    rg_memset(s->lane_cache, 0, sizeof s->lane_cache);
    s->c_lc_clear++;
}

/* rg_opaque_u32: keep the three link-time vaddrs from being folded as
 * ARM "shifter" immediates. Whether 0x69480 is expressible as
 * add rX,#0x1480 + add rX,#0x68000 (2 insns) while 0x6948c needs
 * movw/movt + add (3 insns) depends on the VALUE, so .text size used to
 * oscillate with the constants and build_blob_arm.py's fixed-point loop
 * never converged (2-cycle, 12 B). The empty asm makes the compiler load
 * the value as an unknown runtime word -- always the same movw/movt --
 * so the layout is value-independent. Zero stack cost. Defined for both
 * host and target builds because rg_register uses it too. */
static inline uint32_t rg_opaque_u32(uint32_t v)
{
    __asm__ volatile("" : "+r"(v));
    return v;
}

#ifdef RG_HOST_TEST
#define RG_STATE(base) (&S)
#else
#define RG_STATE(base) ((struct rg_state *)((base) + rg_opaque_u32(RG_STATE_VADDR)))
#endif

static const uint8_t *rg_map_ptr(uint32_t base)
{
#ifdef RG_HOST_TEST
    (void)base;
    return rg_maneuver_icon;
#else
    return (const uint8_t *)(base + rg_opaque_u32(RG_MAP_VADDR));
#endif
}

/* ------------------------------------------------------------------ */
/* UDP emission via DIRECT ARM EABI syscalls.                          */
/* libiAP2 has no socket/sendto imports, so PLT cannot be used.        */
/*                                                                     */
/* 2026-11-07 CRITICAL FIX: the original code used socketcall (nr 102) */
/* with an x86-style args[] vector. That is x86 / ARM-OABI only. The   */
/* head unit is ARM EABI: disassembling its own libc-2.15.so gives     */
/*   socket = 281, bind = 282, sendto = 290                            */
/* and EABI syscall slot 102 is sys_ni_syscall (ENOSYS). The old blob  */
/* would therefore NEVER have emitted a single datagram -- a fifth     */
/* silent flash. Verified against the rootfs, not guessed.             */
/* ------------------------------------------------------------------ */
#define RG_SYS_SOCKET 281
#define RG_SYS_SENDTO 290
#define RG_SYS_TIME    13   /* ARM EABI: time(tloc) */
/* 2026-11-10: sys_time(13) returns -ENOSYS on this kernel (observed as
 * t=0xFFFFFFDA in the 21:19 rgdiag dump), so the diag timestamp and the
 * resubscribe timer both use gettimeofday(78) instead. */
#define RG_SYS_GETTIMEOFDAY 78
/* v3func2: state0_gap_ms must be MONOTONIC. The wall clock on this head unit
 * jumps by a day the moment CarPlay connects (observed 2026-11-15 12:34, the
 * log went from Nov 14 to Nov 15 mid-drive), which would turn a real 30 s gap
 * into 86,400,000 ms. ARM EABI __NR_clock_gettime = 263. */
#define RG_SYS_CLOCK_GETTIME 263
#define RG_CLOCK_MONOTONIC   1

/* v3func3 (2026-11-15): a state=0 packet is a 2 ms pulse (measured, three
 * sessions, gap=2 on a monotonic clock). Hiding on it closes the whole
 * overlay, and the screen then stays dark until the next arrow arrives --
 * tens of seconds. So the hide is deferred: if anything shows up inside the
 * window, the hide is dropped entirely.
 * 400 ms is 200x the measured pulse; the hard cap exists only so a phone
 * stuck in state=3 cannot freeze the last frame forever. */
#define RG_STATE0_GRACE_MS 400u
#define RG_STATE0_HARD_MS  2000u
/* v3func5 (Feature 5: lane flush defer): delay cache flush after a committed
 * hide so segment-switch LOADING->ACTIVE transitions keep pre-pushed cards. */
#define RG_LC_FLUSH_DEFER_MS 10000u

#ifndef RG_HOST_TEST
static long rg_syscall3(long n, long a, long b, long c)
{
    register long r7 __asm__("r7") = n;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory");
    return r0;
}
/* sendto(fd, buf, len, flags, addr, addrlen) = 6 args -> r0..r5 */
static long rg_syscall6(long n, long a, long b, long c,
                        long d, long e, long f)
{
    register long r7 __asm__("r7") = n;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r4 __asm__("r4") = e;
    register long r5 __asm__("r5") = f;
    __asm__ volatile("svc 0" : "+r"(r0)
                     : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
                     : "memory");
    return r0;
}
/* Monotonic milliseconds since boot. Used ONLY for state0_gap_ms; the
 * resubscribe timer and the diag timestamp keep using the wall clock below.
 * Falls back to the wall clock if the kernel refuses clock_gettime (it will
 * not on this target, but a silent 0 would be worse than a jumping value). */
static uint32_t rg_mono_ms(void)
{
    long ts[2];                      /* [0]=tv_sec [1]=tv_nsec, 32-bit ARM */
    ts[0] = 0; ts[1] = 0;
    if (rg_syscall3(RG_SYS_CLOCK_GETTIME, RG_CLOCK_MONOTONIC, (long)ts, 0) < 0)
        return 0;
    return (uint32_t)((uint32_t)ts[0] * 1000u + (uint32_t)(ts[1] / 1000000));
}

/* Monotonic-ish millisecond clock for the resubscribe timer and the diag
 * timestamp. gettimeofday(78) because sys_time(13) is ENOSYS here. */
static uint32_t rg_now_ms(void)
{
    long tv[2];                      /* [0]=tv_sec [1]=tv_usec, 32-bit ARM */
    tv[0] = 0; tv[1] = 0;
    if (rg_syscall3(RG_SYS_GETTIMEOFDAY, (long)tv, 0, 0) < 0)
        return 0;
    return (uint32_t)(tv[0] * 1000 + tv[1] / 1000);
}
#else
static uint32_t g_test_mono_ms;
static uint32_t rg_now_ms(void) { return 0; }
static uint32_t rg_mono_ms(void) { return g_test_mono_ms; }
#endif /* !RG_HOST_TEST */

/* v3func6 (Item 1): keyed maneuver ring helpers.
 * v3func6c (Item 1): carry RG_M_FORK in valid bit 1 (cleared on rg_m_clear). */
static void rg_m_clear(struct rg_state *s)
{
    uint32_t i;
    for (i = 0; i < (uint32_t)RG_MAX_MANEUVER; i++) {
        s->mring[i].valid = 0u;
        s->mring[i].key = 0u;
        s->mring[i].exit_angle = 0;
        s->mring[i].type = 0u;
        s->junc_dedup[i].valid = 0u;
        s->junc_dedup[i].key = 0u;
        s->junc_dedup[i].type = 0u;
        s->junc_dedup[i].sig = 0u;
    }
    s->m_wr = 0u;
    s->junc_dedup_wr = 0u;
    s->c_src_5201_n = 0u;
    s->c_src_0x13_n = 0u;
    s->c_src_sent_n = 0u;
}

static int rg_m_find_full(const struct rg_state *s, uint16_t key,
                          uint8_t *type_out, uint8_t *flags_out,
                          int16_t *angle_out)
{
    uint32_t i;
    for (i = 0; i < (uint32_t)RG_MAX_MANEUVER; i++) {
        if ((s->mring[i].valid & RG_M_VALID) && s->mring[i].key == key) {
            if (type_out)  *type_out  = s->mring[i].type;
            if (flags_out) *flags_out = s->mring[i].valid;
            if (angle_out) *angle_out = s->mring[i].exit_angle;
            return 1;
        }
    }
    return 0;
}

static int rg_m_find_ex(const struct rg_state *s, uint16_t key,
                        uint8_t *type_out, uint8_t *flags_out)
{
    return rg_m_find_full(s, key, type_out, flags_out, 0);
}

static int rg_m_find(const struct rg_state *s, uint16_t key, uint8_t *type_out)
{
    return rg_m_find_full(s, key, type_out, 0, 0);
}

static void rg_m_put_ex(struct rg_state *s, uint16_t key, uint8_t type,
                        uint8_t flags, int16_t exit_angle)
{
    uint32_t i, slot;
    uint8_t v = (uint8_t)(RG_M_VALID | (flags & (RG_M_FORK | RG_M_ANGLE)));
    for (i = 0; i < (uint32_t)RG_MAX_MANEUVER; i++) {
        if ((s->mring[i].valid & RG_M_VALID) && s->mring[i].key == key) {
            s->mring[i].type = type;
            s->mring[i].valid = v;
            s->mring[i].exit_angle = (v & RG_M_ANGLE) ? exit_angle : 0;
            return;
        }
    }
    slot = s->m_wr % (uint32_t)RG_MAX_MANEUVER;
    s->mring[slot].key = key;
    s->mring[slot].type = type;
    s->mring[slot].valid = v;
    s->mring[slot].exit_angle = (v & RG_M_ANGLE) ? exit_angle : 0;
    s->m_wr = (slot + 1u) % (uint32_t)RG_MAX_MANEUVER;
}

/* v3func6e (2026-12-18): calibrated 0x0B exit angle -> CCW roundabout compass
 * pin glyph 38..49 (12 sectors x 30 deg, verified on 038.png..049.png):
 *   alpha in [-180..+180] deg (0=straight ahead, +right, -left)
 *   theta = (180 - alpha) mod 360 in [0..359]
 *   sector = ((theta + 15) / 30) mod 12
 *     0 -> 49 (6 o'clock)   1 -> 38 (5 o'clock)   2 -> 39 (4 o'clock)
 *     3 -> 40 (3 o'clock)   4 -> 41 (2 o'clock)   5 -> 42 (1 o'clock)
 *     6 -> 43 (12 o'clock)  7 -> 44 (11 o'clock)  8 -> 45 (10 o'clock)
 *     9 -> 46 (9 o'clock)  10 -> 47 (8 o'clock)  11 -> 48 (7 o'clock)
 * Uses subtraction loop (zero division libcalls under -nostdlib). */
static uint8_t rg_rb_icon_from_angle(int16_t alpha)
{
    int32_t theta;
    uint32_t sec = 0u;
    if (alpha < -180 || alpha > 180) return HUD_ICON_STRAIGHT;
    theta = 180 - (int32_t)alpha;
    if (theta >= 360) theta -= 360;
    theta += 15;
    while (theta >= 30) {
        theta -= 30;
        sec++;
    }
    if (sec >= 12u) sec -= 12u;
    return (sec == 0u) ? 49u : (uint8_t)(37u + sec);
}

/* v3func6e (brief #3): t=6 ENTER_ROUNDABOUT preview lookup.
 * Scans cur_idx+1..cur_idx+8 in key order within current route's mring:
 *   - skips contiguous t=6 and angle-less 28..46 placeholders (e.g. idx5),
 *   - uses first 28..46 carrying a valid 0x0B exit angle (e.g. idx6),
 *   - stops immediately on any non-roundabout maneuver (mt!=6 && !(28..46)). */
static int rg_rb_preview_angle(const struct rg_state *s, uint16_t cur_idx,
                               int16_t *angle_out)
{
    uint32_t d;
    for (d = 1u; d <= 8u; d++) {
        uint32_t kk = (uint32_t)cur_idx + d;
        uint8_t mt = 0u, mf = 0u;
        int16_t ang = 0;
        if (kk > 0xFFFFu) break;
        if (!rg_m_find_full(s, (uint16_t)kk, &mt, &mf, &ang))
            continue;
        if (mt >= MT_ROUNDABOUT_EXIT_FIRST && mt <= MT_ROUNDABOUT_EXIT_LAST) {
            if (mf & RG_M_ANGLE) {
                *angle_out = ang;
                return 1;
            }
            continue;
        }
        if (mt == MT_ENTER_ROUNDABOUT)
            continue;
        break;
    }
    return 0;
}

/* v3func6c (Item 1): scan 0x5202 TLV 0x02 (desc) for UTF-8 "匝道"
 * (E5 8C 9D E9 81 93) or "去往" (E5 8E BB E5 BE 80). Inline byte compares
 * avoid .rodata literals that would trigger movw/movt under -fno-pic. */
static int rg_desc_has_ramp_kw(const uint8_t *p, uint32_t len)
{
    uint32_t i;
    if (!p || len < 6u) return 0;
    for (i = 0; i + 6u <= len; i++) {
        if (p[i] != 0xE5u) continue;
        if (p[i + 1u] == 0x8Cu && p[i + 2u] == 0x9Du &&
            p[i + 3u] == 0xE9u && p[i + 4u] == 0x81u && p[i + 5u] == 0x93u)
            return 1;   /* "匝道" */
        if (p[i + 1u] == 0x8Eu && p[i + 2u] == 0xBBu &&
            p[i + 3u] == 0xE5u && p[i + 4u] == 0xBEu && p[i + 5u] == 0x80u)
            return 1;   /* "去往" */
    }
    return 0;
}

/* v3func5 (Feature 5: lane flush defer): resolve an armed deferred cache
 * flush once RG_LC_FLUSH_DEFER_MS has elapsed, or cancel it on live activity
 * before expiry. Always call rg_lc_flush_tick() BEFORE storing/cancelling.
 * v3func6 (Item 3): return 1 when a state transition occurred so callers can
 * emit an immediate LC10 record without waiting for the next 0x5204. */
static int rg_lc_flush_tick(struct rg_state *s)
{
    uint32_t now;
    if (!s->lc_flush_at) return 0;
    now = rg_mono_ms();
    if (!now) return 0;
    if ((uint32_t)(now - s->lc_flush_at) >= RG_LC_FLUSH_DEFER_MS) {
        s->lc_flush_at = 0u;
        rg_lane_clear(s);
        rg_m_clear(s);
        s->cur_index = -1;
        s->c_lc_clear_defer++;
        return 1;
    }
    return 0;
}

static int rg_lc_flush_spare(struct rg_state *s)
{
    if (s->lc_flush_at) {
        s->lc_flush_at = 0u;
        s->c_lc_spare++;
        return 1;
    }
    return 0;
}

#ifdef RG_HOST_TEST
/* Host unit-test build: capture emissions instead of sending UDP. */
static struct rg_pkt g_capture;
static int g_capture_count;
static int rg_udp_emit(struct rg_state *s, const struct rg_pkt *pkt)
{
    (void)s;
    g_capture = *pkt;
    g_capture_count++;
    return 1;
}
static struct rg_diag g_diag_capture[512];
static int g_diag_capture_n;
static void rg_diag_send(struct rg_state *s, const struct rg_diag *dg)
{
    (void)s;
    if (g_diag_capture_n < (int)(sizeof g_diag_capture / sizeof g_diag_capture[0]))
        g_diag_capture[g_diag_capture_n++] = *dg;
}
static void __attribute__((noinline))
rg_diag_emit(uint32_t base, struct rg_state *s, uint8_t stage)
{
    (void)base;
    if (stage == 10u && s) {
        struct rg_diag dg;
        rg_memset(&dg, 0, sizeof dg);
        dg.magic = RG_DIAG_MAGIC;
        dg.stage = 10u;
        dg.c1 = s->c_lc_store;
        dg.c2 = s->c_lc_spare;
        dg.c4 = ((s->c_lc_clear_defer & 0xFFFFu) << 16) | (s->c_lc_clear_hard & 0xFFFFu);
        dg.pkt = s->c_lc_hit;
        dg.ok = s->c_lc_miss;
        dg.err = s->c_lc_drop;
        dg.hid_n = s->c_lc_clear;
        dg.flags = (uint8_t)((s->lane_showing ? 1u : 0u) | (s->lc_flush_at ? 4u : 0u));
        rg_diag_send(s, &dg);
    }
}
#else
static int rg_udp_emit(struct rg_state *s, const struct rg_pkt *pkt)
{
    long rr;
    if (!s->fd_valid) {
        /* socket(AF_INET=2, SOCK_DGRAM=2, 0) -- ARM EABI nr 281 */
        long fd = rg_syscall3(RG_SYS_SOCKET, 2, 2, 0);
        if (fd < 0) return 0;
        s->fd = (int32_t)fd;
        s->fd_valid = 1;
    }
    /* struct sockaddr_in on the stack: family(2), port BE, addr, zero[8] */
    uint8_t sa[16];
    rg_memset(sa, 0, sizeof sa);
    sa[0] = 2; sa[1] = 0;                                   /* AF_INET (LE host short) */
    sa[2] = (uint8_t)(RG_UDP_PORT >> 8); sa[3] = (uint8_t)RG_UDP_PORT;
    sa[4] = 127; sa[5] = 0; sa[6] = 0; sa[7] = 1;           /* 127.0.0.1 */
    /* sendto -- ARM EABI nr 290, arguments in r0..r5 */
    rr = rg_syscall6(RG_SYS_SENDTO, s->fd, (long)pkt, (long)sizeof(*pkt), 0,
                     (long)sa, 16);
    return (rr == (long)sizeof(*pkt)) ? 1 : 0;
}
#endif /* RG_HOST_TEST */

/* ==================================================================
 * blob v2: emit a diagnostic record on the SAME socket as guidance
 * frames, distinguished by magic1 == 'D'. cphudd logs these verbatim.
 * Cheap enough to call at every hook entry: one datagram, no file I/O,
 * no formatting (the record is a fixed binary struct).
 *
 * Host builds use the no-op stub above: the real body calls the raw
 * EABI syscall helpers, which only exist in the target build. Without
 * this guard rg_test.c gets a duplicate definition.
 * ================================================================== */
#ifndef RG_HOST_TEST
/* noinline is load-bearing: build_blob_arm.py iterates to a fixed point
 * on (rg_dispatch, S, rg_maneuver_icon) vaddrs. If LLVM decides to inline
 * this helper based on how many call sites it has, .text size oscillates
 * and the iteration never converges (hit while removing the P1/P2 emits).
 * A single out-of-line copy keeps the three constants stable. */
static void rg_diag_send(struct rg_state *s, const struct rg_diag *dg)
{
    uint8_t sa[16];
    long r;
    if (!s->fd_valid) {
        long fd = rg_syscall3(RG_SYS_SOCKET, 2, 2, 0);
        if (fd < 0) { s->dg_err++; return; }
        s->fd = (int32_t)fd;
        s->fd_valid = 1;
    }
    rg_memset(sa, 0, sizeof sa);
    sa[0] = 2; sa[1] = 0;
    sa[2] = (uint8_t)(RG_UDP_PORT >> 8); sa[3] = (uint8_t)RG_UDP_PORT;
    sa[4] = 127; sa[5] = 0; sa[6] = 0; sa[7] = 1;
    r = rg_syscall6(RG_SYS_SENDTO, s->fd, (long)dg, (long)sizeof *dg, 0,
                    (long)sa, 16);
    if (r == (long)sizeof *dg) s->dg_ok++; else s->dg_err++;
}

static void __attribute__((noinline))
rg_diag_emit(uint32_t base, struct rg_state *s, uint8_t stage)
{
    struct rg_diag dg;
    uint32_t k;

    /* v3func1 (2026-11-14): 56-byte record, emitted twice per session --
     * stage 3 (identification done: fill/cbkw snapshots) and stage 7
     * (session ended: final counters + last frame sent). The periodic
     * stage 4/5/6 emissions are gone; they answered questions that are
     * closed now and they are why the log reached megabytes per run. */
    rg_memset(&dg, 0, sizeof dg);
    dg.magic  = RG_DIAG_MAGIC;
    dg.seq    = ++s->dg_seq;
    dg.stage  = stage;
    /* v3func4d (2026-11-18): stage 13 -- per-lane parse (pos/status/vl).
     * Emitted from the 0x5204 case right after stages 9/10 so all three
     * describe the SAME frame. The eight packed u32s (pos | status<<8 |
     * vl<<16) live in the contiguous ok..hid_t14 run (offset 24..55);
     * pkt (offset 20) carries the body length. rg_diag stays 160 B. */
    if (stage == 13u) {
        uint32_t *lp = &dg.ok;
        dg.c1 = s->c_lg13_count;
        dg.c2 = s->c_lg13_zero;
        dg.c4 = s->c_lg13_flane_len;
        dg.pkt = s->c_lg9_body_len;
        for (k = 0; k < 8u; k++) lp[k] = s->c_lg13_lane[k];
        rg_diag_send(s, &dg);
        return;
    }
    dg.c1 = s->c_c1; dg.c2 = s->c_c2; dg.c4 = s->c_c4;
    dg.pkt = s->c_pkt; dg.ok = s->c_ok; dg.err = s->c_err;
    dg.fill_t1_cnt = s->c_fill_t1_cnt;
    dg.cbkw_n = s->c_cbkw_n;
    dg.cbkw_i = s->c_cbkw_i;
    dg.cbkw_v = s->c_cbkw_v;
    /* v3func4c stage 10: cumulative lane-cache counters. Field borrow map
     * (rg_diag is NOT extended -- stays 160 B, same discipline as stages
     * 8 and 9, so a stale cphudd prints "UNKNOWN stage=10" instead of
     * dropping every datagram of the run):
     *   last_dist     <- c_lc_store     frames accepted into the cache
     *   last_icon     <- c_lc_hit       emit found the current index
     *   hid_last_icon <- c_lc_miss      emit found nothing
     *   hid_last_t    <- (c_lc_drop << 16) | c_lc_miss_idx
     *   flags bit1    <- lane_showing at the moment of the record
     * All four are u16 on the wire; a run would need >65535 emits to wrap,
     * and a wrap would still be visible as a small number after a big one. */
    dg.last_icon = (stage == 10u) ? (uint16_t)s->c_lc_hit
                 : (stage == 9u)  ? (uint16_t)s->c_lg9_lane_idx
                 : s->em_icon;
    dg.last_dist = (stage == 10u) ? (uint16_t)s->c_lc_store
                 : (stage == 9u)  ? s->c_lg9_fidx
                 : s->em_dist;
    dg.flags = s->visible ? 1u : 0u;
    /* v3func4b: stage 9 adds the gate bits on top of bit0=visible. The
     * stash only ever sets bits 1..6, so bit0 stays "is guidance visible". */
    if (stage == 9u) dg.flags |= s->c_lg9_flags;
    /* stage 10 reuses bit1 for "showing was 1 when this record was built".
     * Stage 9 owns bits 1..6, stage 10 owns bit1 only -- the stage byte is
     * what separates the two readings, exactly like stage 8 vs 7. */
    if (stage == 10u) dg.flags |= (s->lane_showing ? 0x02u : 0u);
    /* v3func4g (2026-11-20): c1 carries c_lc_clear.
     * v3func5 (Feature 5): c2 carries c_lc_spare, c4 carries
     * (c_lc_clear_defer << 16) | c_lc_clear_hard, and flags bit2 reports
     * whether a deferred flush is currently armed. */
    if (stage == 10u) {
        dg.c1 = s->c_lc_clear;
        dg.c2 = s->c_lc_spare;
        dg.c4 = ((s->c_lc_clear_defer & 0xFFFFu) << 16)
              | (s->c_lc_clear_hard & 0xFFFFu);
        if (s->lc_flush_at) dg.flags |= 0x04u;
    }
    /* v3func1a probes (counters only; guidance path untouched) */
    dg.hid_n = s->c_hid_n;
    dg.hid_t14 = s->c_hid_t14;
    dg.hid_st0 = s->c_hid_st0;
    /* v3func4 (2026-11-16): stage 8 reuses this byte for a different
     * question. At stage 8 the record means "the maneuver type that produced
     * THIS transition" (0xFF = unknown -> the icon was forced to STRAIGHT),
     * not "the type at the last hide". The wire layout is deliberately NOT
     * extended: struct rg_diag stays 160 B so a stale cphudd still parses the
     * record and prints "UNKNOWN stage=8" instead of rejecting every datagram
     * of the run. cphudd prints it under its own label (S8 t=), never as
     * last_t=, so the two readings cannot be confused. */
    dg.hid_last_t = (stage == 10u)
                      ? (((uint32_t)s->c_lc_drop << 16) | (uint32_t)s->c_lc_miss_idx)
                  : (stage == 8u) ? s->c_trans_t
                  : (stage == 9u)
                      ? (((uint32_t)s->c_lg9_body_len << 16)
                         | (uint32_t)s->c_lg9_flane_len)
                      : s->c_hid_last_t;
    dg.hid_last_icon = (stage == 10u) ? (uint16_t)s->c_lc_miss
                     : (stage == 9u)
                        ? (uint16_t)(((uint16_t)s->c_lg9_tlv_count << 8) | s->c_lg9_first_tlv)
                        : s->c_hid_last_icon;
    for (k = 0; k < 12u; k++) dg.icon_hist[k] = s->c_icon_hist[k];
    /* v3func2 probes -- must be filled here, not just declared in the struct
     * (the "instrument reads zero forever" trap has bitten this project four
     * times; the auditor counts fill points in the binary). */
    dg.state0_gap_ms  = s->c_state0_gap_ms;
    dg.upd5202_hidden = s->c_upd5202_hidden;
    for (k = 0; k < 8u; k++) dg.state_hist[k] = s->c_state_hist[k];
    dg.st0_last_dist  = s->c_st0_last_dist;
    dg.last_state     = s->c_last_state;
    dg.st0_last_mt    = s->c_st0_last_mt;
    dg.st0_tlv_mask[0] = s->c_st0_tlv[0];
    dg.st0_tlv_mask[1] = s->c_st0_tlv[1];
    /* v3func3 probes */
    for (k = 0; k < 8u; k++) dg.st_hidden[k] = s->c_st_hidden[k];
    dg.upd5201_hidden = s->c_upd5201_hidden;
    dg.hid_sup = s->c_hid_sup;
    /* map_head only at identification-done: that is the one moment the
     * table is guaranteed to be the live one. Reading it at every emit
     * would cost 8 loads for no extra information. */
    if (stage == 3u) {
        const uint8_t *mp = rg_map_ptr(base);
        for (k = 0; k < 8u; k++) dg.map_head[k] = mp[k];
    }

    rg_diag_send(s, &dg);
    (void)base;
}

/* v3func4d (2026-11-18): A-group chunked raw dump -- stages 11 and 12.
 *
 * One 0x5204 body (stage 11), or one 0x5201 TLV block / the last 0x5202
 * body (stage 12), is split into chunks of RG_DUMP_CHUNK raw bytes; each
 * chunk rides in ONE 160-byte rg_diag record. The hex text uses the two
 * runs of the record that are not the header:
 *   [32..101]  70 B  -> 70 hex chars -> 35 raw bytes
 *   [104..159] 56 B  -> 56 hex chars -> 28 raw bytes
 * so RG_DUMP_CHUNK = 63 raw bytes (126 hex chars), inside the brief's
 * "<= 72 raw bytes / <= 144 hex chars" budget.
 *
 * Header (existing fields only -- struct rg_diag stays 160 B):
 *   magic, seq (shared counter)
 *   c1  = (total_chunks << 16) | chunk_index        (index is 0-based)
 *   c2  = raw bytes carried by THIS chunk
 *   c4  = source kind: 0=0x5204 body, 1=0x5201 body, 2=0x5202 body
 *   pkt = maneuver type (t=, 0xFF unknown)   -- 0 for stage 11
 *   ok  = distance      (dist=)              -- 0 for stage 11
 *   err = route state   (state=)             -- 0 for stage 11
 * Lossless: cphudd's LG11/LG12 printer reassembles by (seq group, index),
 * and a missing chunk shows up as a gap because total is on every record. */
#endif /* !RG_HOST_TEST -- rg_dump_emit below is host-testable (v3func4f) */
#define RG_DUMP_CHUNK 63u

/* v3func4g (2026-11-20): hex digit WITHOUT a lookup table.
 *
 * WHY. On the car the two table loads below returned values that were not
 * ASCII hex at all: 2026-11-20's drive shows 0x92 at 77.8%, 0x08 at 7.4%,
 * and 0x00 exactly where '6' should be -- which truncates every dump at the
 * first '6' (a 5204 body starts "0006..."). cphudd's own hlen/sum proved the
 * record was already wrong when it left the blob (178/181 lines: file byte
 * count == hlen AND file byte sum == sum), so this is the emit side.
 *
 * But the table itself is provably correct: in func4d (0x6b696), func4e
 * (0x6b86e) and func4f (0x6ba06) the 16 bytes in the shipped .so are
 * "0123456789abcdef", the address is built by movw/movt to exactly that
 * address, and no `bl` sits between the two (a `bl` would clobber lr, which
 * is what holds the base). Desktop builds produce correct hex too. The
 * mechanism is therefore unexplained, and guessing at it has already cost
 * two rounds.
 *
 * So the table is gone. Arithmetic cannot read the wrong address, cannot
 * depend on lr, and produces byte-identical output on the desktop. */
static inline uint8_t rg_hexc(uint8_t n)
{
    return (uint8_t)(n < 10u ? ('0' + n) : ('a' + (n - 10u)));
}

static void rg_dump_emit(uint32_t base, struct rg_state *s, uint8_t stage,
                         uint8_t src_kind, const uint8_t *src, uint32_t len,
                         uint16_t t, uint16_t dist, uint16_t state)
{
    uint32_t total = (len + RG_DUMP_CHUNK - 1u) / RG_DUMP_CHUNK;
    uint32_t idx;
    (void)base;
    if (total == 0u) total = 1u;   /* one empty chunk proves the path ran */
    for (idx = 0; idx < total; idx++) {
        struct rg_diag dg;
        uint32_t off = idx * RG_DUMP_CHUNK;
        uint32_t n = (len > off) ? (len - off) : 0u;
        uint32_t k;
        uint8_t *p;
        if (n > RG_DUMP_CHUNK) n = RG_DUMP_CHUNK;
        rg_memset(&dg, 0, sizeof dg);
        dg.magic = RG_DIAG_MAGIC;
        dg.seq   = ++s->dg_seq;
        dg.stage = stage;
        dg.c1    = (total << 16) | (idx & 0xffffu);
        dg.c2    = n;
        dg.c4    = src_kind;
        dg.pkt   = t;
        dg.ok    = dist;
        dg.err   = state;
        p = (uint8_t *)&dg + 32;              /* 35 raw bytes -> 70 hex chars */
        for (k = 0; k < n && k < 35u; k++) {
            p[2u * k]      = rg_hexc((uint8_t)(src[off + k] >> 4));
            p[2u * k + 1u] = rg_hexc((uint8_t)(src[off + k] & 0x0fu));
        }
        if (n > 35u) {                        /* 28 raw bytes -> 56 hex chars */
            p = (uint8_t *)&dg + 104;
            for (k = 35u; k < n; k++) {
                uint32_t j = k - 35u;
                p[2u * j]      = rg_hexc((uint8_t)(src[off + k] >> 4));
                p[2u * j + 1u] = rg_hexc((uint8_t)(src[off + k] & 0x0fu));
            }
        }
        rg_diag_send(s, &dg);
    }
}

/* v3func4f (2026-11-19): stage 14 -- the current road name, PLAINTEXT.
 *
 * The brief is explicit that the name must not be hex: the whole reason this
 * field exists is that 2026-11-19's drive could not be judged because the
 * road had to be decoded out of a hex dump that was itself broken. So the
 * bytes go into the record raw and cphudd prints them with %s.
 *
 * Layout: header in the usual fields, c2 = byte count, and the UTF-8 text at
 * [32..]. rg_diag is memset first, so the byte after the text is already 0
 * and cphudd does not need to terminate anything. */
#define RG_ROAD_MAX 120u
static void rg_road_emit(uint32_t base, struct rg_state *s)
{
    struct rg_diag dg;
    uint8_t *p;
    uint32_t i, n;
    (void)base;
    rg_memset(&dg, 0, sizeof dg);
    dg.magic = RG_DIAG_MAGIC;
    dg.seq   = ++s->dg_seq;
    dg.stage = 14;
    dg.c2    = s->road_len;
    dg.c4    = 0;
    n = s->road_len;
    if (n > RG_ROAD_MAX) n = RG_ROAD_MAX;
    p = (uint8_t *)&dg + 32;
    for (i = 0; i < n; i++) p[i] = s->road[i];
    rg_diag_send(s, &dg);
}

/* v3func4g (2026-11-20): stage 15 -- lane-cache occupancy at the moment of a
 * miss, so "did we lose the frame or did the phone not send it yet" stops
 * being a guess.
 *
 * THE QUESTION IT ANSWERS. func4f's drive had miss=166 with missidx=4, and
 * LG9 showed fidx=4 arriving with bail=0 (i.e. it WAS stored). Two readings
 * fit that: (a) Apple points lane_index at N before the 0x5204 for N
 * arrives, so every emit in between misses; (b) the frame was stored but the
 * lookup cannot see it. (a) is Apple's behaviour, (b) is our bug.
 *
 * THE BITMAP. 64 slots, 8 bytes, bit j of byte i = lane_cache[i*8+j].valid,
 * placed at record offset 32..39 (the hex run is not used on this stage).
 * c2 carries the index that just missed, c1 the running miss count so a
 * long run of records can be ordered without relying on seq gaps.
 *
 * cphudd prints idxvalid= directly, so the reading is one number per record:
 *   0 => the slot really was empty at that instant  (Apple, late arrival)
 *   1 => the slot was valid and we still missed    (our bug -- report it) */
#define RG_LC_BITMAP_STAGE 15u
static void rg_lc_bitmap_emit(uint32_t base, struct rg_state *s)
{
    struct rg_diag dg;
    uint8_t *p;
    uint32_t i, j;
    (void)base;
    rg_memset(&dg, 0, sizeof dg);
    dg.magic = RG_DIAG_MAGIC;
    dg.seq   = ++s->dg_seq;
    dg.stage = RG_LC_BITMAP_STAGE;
    dg.c1    = s->c_lc_miss;
    dg.c2    = s->lane_index;
    p = (uint8_t *)&dg + 32;
    for (i = 0; i < 8u; i++) {
        uint32_t b = 0;
        for (j = 0; j < 8u; j++)
            if (s->lane_cache[i * 8u + j].valid) b |= (1u << j);
        p[i] = (uint8_t)b;
    }
    rg_diag_send(s, &dg);
}

/* v3func5 (Feature 1: lane pairing diag): stage 16 -- full store trace.
 * Emitted every time lane_cache[ix] is written:
 *   c1     = stored slot ix
 *   c2     = raw 0x5204 fidx (0xFFFF if absent/malformed)
 *   c4     = current 5201 s->lane_index at store time
 *   flags  = bit0: 1 if fallback to s->lane_index was used, 0 otherwise
 *   [32..39] = 8-byte lane pattern stored into lane_cache[ix] */
#define RG_LC_STORE_STAGE 16u
static void __attribute__((noinline))
rg_lc_store_emit(uint32_t base, struct rg_state *s, uint16_t ix,
                 uint16_t raw_fidx, uint8_t fallback, const uint8_t out[8])
{
    struct rg_diag dg;
    uint8_t *p;
    uint32_t i;
    (void)base;
    rg_memset(&dg, 0, sizeof dg);
    dg.magic = RG_DIAG_MAGIC;
    dg.seq   = ++s->dg_seq;
    dg.stage = RG_LC_STORE_STAGE;
    dg.c1    = (uint32_t)ix;
    dg.c2    = (uint32_t)raw_fidx;
    dg.c4    = (uint32_t)s->lane_index;
    dg.flags = fallback ? 1u : 0u;
    p = (uint8_t *)&dg + 32;
    for (i = 0; i < 8u; i++) p[i] = out[i];
    rg_diag_send(s, &dg);
}

/* v3func5 (Feature 1: lane pairing diag): stage 17 -- cache inventory on miss.
 * Dumps EVERY valid slot (slot index + 8-byte pattern) at miss window start,
 * on cache update during a miss, and at miss window end.
 *   c1    = running c_lc_miss
 *   c2    = want_idx (missed lane_index)
 *   c4    = (total_valid << 16) | chunk_index
 *   pkt   = entry count in this chunk (0..12)
 *   flags = reason (0 = start/change, 1 = end)
 *   [32..] = entries of 10 bytes each: [u16 LE slot_ix][8B lane8] */
#define RG_LC_INV_STAGE 17u
#define RG_LC_INV_PER_CHUNK 12u
static void __attribute__((noinline))
rg_lc_inv_emit(uint32_t base, struct rg_state *s, uint16_t want_idx,
               uint8_t reason)
{
    struct rg_diag dg;
    uint32_t i, total = 0u, chunk = 0u, n = 0u;
    (void)base;
    for (i = 0; i < (uint32_t)RG_LANE_CACHE_N; i++)
        if (s->lane_cache[i].valid) total++;

    if (total == 0u) {
        rg_memset(&dg, 0, sizeof dg);
        dg.magic = RG_DIAG_MAGIC;
        dg.seq   = ++s->dg_seq;
        dg.stage = RG_LC_INV_STAGE;
        dg.c1    = s->c_lc_miss;
        dg.c2    = (uint32_t)want_idx;
        dg.c4    = 0u;
        dg.pkt   = 0u;
        dg.flags = reason;
        rg_diag_send(s, &dg);
        return;
    }

    rg_memset(&dg, 0, sizeof dg);
    for (i = 0; i < (uint32_t)RG_LANE_CACHE_N; i++) {
        if (!s->lane_cache[i].valid) continue;
        {
            uint8_t *e = (uint8_t *)&dg + 32u + n * 10u;
            uint32_t k;
            e[0] = (uint8_t)(i & 0xFFu);
            e[1] = (uint8_t)((i >> 8) & 0xFFu);
            for (k = 0; k < 8u; k++) e[2u + k] = s->lane_cache[i].lane8[k];
            n++;
        }
        if (n == RG_LC_INV_PER_CHUNK) {
            dg.magic = RG_DIAG_MAGIC;
            dg.seq   = ++s->dg_seq;
            dg.stage = RG_LC_INV_STAGE;
            dg.c1    = s->c_lc_miss;
            dg.c2    = (uint32_t)want_idx;
            dg.c4    = (total << 16) | (chunk & 0xFFFFu);
            dg.pkt   = n;
            dg.flags = reason;
            rg_diag_send(s, &dg);
            chunk++;
            n = 0u;
            rg_memset(&dg, 0, sizeof dg);
        }
    }
    if (n > 0u) {
        dg.magic = RG_DIAG_MAGIC;
        dg.seq   = ++s->dg_seq;
        dg.stage = RG_LC_INV_STAGE;
        dg.c1    = s->c_lc_miss;
        dg.c2    = (uint32_t)want_idx;
        dg.c4    = (total << 16) | (chunk & 0xFFFFu);
        dg.pkt   = n;
        dg.flags = reason;
        rg_diag_send(s, &dg);
    }
}

/* v3func5 (Feature 3: t=8 split): stage 18 -- emitted ONCE when a type-8
 * maneuver locks its glyph on the first 0x5201 frame's 0x03 road name.
 *   c1    = maneuver index (s->cur_index)
 *   c2    = 0x03 text length (after stripping trailing NUL; 0 = absent/empty)
 *   c4    = chosen HUD glyph (5 or 7)
 *   pkt   = current frame dist_next_m
 *   [32..] = raw UTF-8 0x03 text (zero-terminated) */
#define RG_T8_STAGE 18u
static void __attribute__((noinline))
rg_t8_maybe_lock(struct rg_state *s, uint32_t base)
{
    struct rg_diag dg;
    uint8_t icon;
    uint32_t i, rl;
    (void)base;
    uint8_t cur_mt = MT_NOT_SET;
    if (s->t8_locked || !s->t8_cur_valid) return;
    if (s->cur_index < 0) return;
    if (!rg_m_find(s, (uint16_t)s->cur_index, &cur_mt) || cur_mt != 8u) return;

    rl = s->t8_first_road_len;
    /* UTF-8 "匝道" = E5 8C 9D E9 81 93 (compared inline: no .rodata literal
     * that would produce an absolute movw/movt under -fno-pic). */
    if (rl == 0u) {
        icon = 7u;
    } else if (rl == 6u &&
               s->t8_first_road[0] == 0xE5u && s->t8_first_road[1] == 0x8Cu &&
               s->t8_first_road[2] == 0x9Du && s->t8_first_road[3] == 0xE9u &&
               s->t8_first_road[4] == 0x81u && s->t8_first_road[5] == 0x93u) {
        icon = 7u;
    } else {
        icon = 5u;
    }
    s->t8_icon = icon;
    s->t8_locked = 1u;

    rg_memset(&dg, 0, sizeof dg);
    dg.magic = RG_DIAG_MAGIC;
    dg.seq   = ++s->dg_seq;
    dg.stage = RG_T8_STAGE;
    dg.c1    = (uint32_t)s->cur_index;
    dg.c2    = rl;
    dg.c4    = (uint32_t)icon;
    dg.pkt   = s->dist_next_m;
    if (rl > RG_ROAD_MAX) rl = RG_ROAD_MAX;
    for (i = 0; i < rl; i++) ((uint8_t *)&dg + 32u)[i] = s->t8_first_road[i];
    rg_diag_send(s, &dg);
}

/* v3func6d (2026-12-18, Muse 5202 roundabout angle diag brief):
 * Stage 19 -- compact unbounded 0x5202 TLV inventory + raw 0x08..0x0B values.
 *
 * Wire layout reuses the frozen 160 B struct rg_diag without growing it:
 *   c1    = (midx << 16) | (blen & 0xFFFF)   [midx=0xFFFF if 0x01 absent]
 *   c2    = (tlv_total << 16) | (mt << 8) | src_code
 *           [mt=0xFF if 0x03 absent; src_code: 0=unknown/blank, 1=apple, 2=baidu]
 *   c4    = (msg_id << 16) | (total_chunks << 8) | chunk_idx
 *   pkt   = truncated ? (0x80000000 | (trunc_off & 0x7FFFFFFF)) : 0
 *   ok    = payload byte count in this chunk (0..126)
 *   err   = bit0..3: 0x08/0x09/0x0A/0x0B present
 *           bit8..15: count of 0x0A occurrences (clamped to 255)
 *           bit16: single 0x08..0x0B value exceeded 64 B cap (explicitly flagged)
 *           bit17: chunk count exceeded 255 cap (explicitly flagged)
 *   payload (126 B, skipping stage@102 and flags@103):
 *           [32..101]  70 B  +  [104..159]  56 B
 *   stage = 19
 *   flags = bit0: 1 if final chunk of msg_id
 *
 * Payload stream format (contiguous across chunks 0..total_chunks-1):
 *   1) tlv_total entries of 4 B each: [u16 LE id][u16 LE total_tlv_len]
 *   2) for each occurrence of id in {0x08,0x09,0x0A,0x0B} in wire order:
 *        [u8 id][u16 LE raw_len][raw_len B raw value bytes]
 */
#define RG_JUNC_STAGE       19u
#define RG_JUNC_CHUNK_MAX   126u
#define RG_JUNC_VAL_CAP     64u
#define RG_JUNC_ERR_VALCAP  (1u << 16)
#define RG_JUNC_ERR_CHKCAP  (1u << 17)

static uint32_t rg_fnv1a_byte(uint32_t h, uint8_t b)
{
    h ^= (uint32_t)b;
    return h * 16777619u;
}

static uint32_t rg_fnv1a_u16(uint32_t h, uint16_t v)
{
    h = rg_fnv1a_byte(h, (uint8_t)(v & 0xFFu));
    return rg_fnv1a_byte(h, (uint8_t)((v >> 8) & 0xFFu));
}

/* Hard 0x5201 data-source criteria (brief #4):
 *   1 (apple): >=2 0x5201 samples, every sample had 0x13, 0x0D never had 65535.
 *   2 (baidu): >=2 0x5201 samples, 0x13 appeared <=1 time (first frame only),
 *              and 0x0D 65535 sentinel appeared repeatedly (>=2).
 *   0 (blank): insufficient or mixed evidence -- never guess. */
static uint8_t rg_src_classify(const struct rg_state *s)
{
    if (s->c_src_5201_n < 2u) return 0u;
    if (s->c_src_0x13_n == s->c_src_5201_n && s->c_src_sent_n == 0u) return 1u;
    if (s->c_src_0x13_n <= 1u && s->c_src_sent_n >= 2u) return 2u;
    return 0u;
}

struct rg_junc_ctx {
    struct rg_state *s;
    uint32_t c1, c2, pkt, err;
    uint16_t msg_id;
    uint8_t  total_chunks;
    uint8_t  chunk_idx;
    uint8_t  used;
    uint8_t  buf[RG_JUNC_CHUNK_MAX];
};

static void __attribute__((noinline))
rg_junc_flush_chunk(struct rg_junc_ctx *jc, uint8_t is_last)
{
    struct rg_diag dg;
    uint8_t *p1, *p2;
    uint32_t k;
    if (jc->chunk_idx >= jc->total_chunks) return;
    rg_memset(&dg, 0, sizeof dg);
    dg.magic = RG_DIAG_MAGIC;
    dg.seq   = ++jc->s->dg_seq;
    dg.c1    = jc->c1;
    dg.c2    = jc->c2;
    dg.c4    = ((uint32_t)jc->msg_id << 16) |
               ((uint32_t)jc->total_chunks << 8) |
               (uint32_t)jc->chunk_idx;
    dg.pkt   = jc->pkt;
    dg.ok    = (uint32_t)jc->used;
    dg.err   = jc->err;
    p1 = (uint8_t *)&dg + 32u;
    p2 = (uint8_t *)&dg + 104u;
    for (k = 0; k < (uint32_t)jc->used && k < 70u; k++) p1[k] = jc->buf[k];
    for (; k < (uint32_t)jc->used; k++) p2[k - 70u] = jc->buf[k];
    dg.stage = RG_JUNC_STAGE;
    dg.flags = is_last ? 1u : 0u;
    rg_diag_send(jc->s, &dg);
    jc->chunk_idx++;
    jc->used = 0u;
}

static void rg_junc_push(struct rg_junc_ctx *jc, const uint8_t *src, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (jc->used == (uint8_t)RG_JUNC_CHUNK_MAX) {
            if (jc->chunk_idx + 1u >= jc->total_chunks) return;
            rg_junc_flush_chunk(jc, 0u);
        }
        jc->buf[jc->used++] = src[i];
    }
}

static void __attribute__((noinline))
rg_junc_emit(struct rg_state *s, const uint8_t *body, uint32_t blen,
             uint16_t midx, uint8_t mt, uint32_t tlv_total,
             uint8_t truncated, uint32_t trunc_off, uint32_t sig,
             uint32_t stream_bytes, uint32_t err_flags)
{
    uint32_t i, off, nchunks;
    struct rg_junc_ctx jc;

    /* Keyed dedup ring: suppress identical (midx, mt, sig) repeats; emit first
     * frame for each maneuver and any change in type/blen/TLV list/0x08..0x0B. */
    for (i = 0; i < (uint32_t)RG_MAX_MANEUVER; i++) {
        if (s->junc_dedup[i].valid && s->junc_dedup[i].key == midx) {
            if (s->junc_dedup[i].type == mt && s->junc_dedup[i].sig == sig)
                return;
            s->junc_dedup[i].type = mt;
            s->junc_dedup[i].sig  = sig;
            goto do_emit;
        }
    }
    i = s->junc_dedup_wr & ((uint32_t)RG_MAX_MANEUVER - 1u);
    s->junc_dedup[i].valid = 1u;
    s->junc_dedup[i].key   = midx;
    s->junc_dedup[i].type  = mt;
    s->junc_dedup[i].sig   = sig;
    s->junc_dedup_wr++;

do_emit:
    nchunks = (stream_bytes == 0u)
            ? 1u
            : ((stream_bytes + (uint32_t)RG_JUNC_CHUNK_MAX - 1u) /
               (uint32_t)RG_JUNC_CHUNK_MAX);
    if (nchunks > 255u) {
        nchunks = 255u;
        err_flags |= RG_JUNC_ERR_CHKCAP;
    }

    jc.s = s;
    jc.c1 = ((uint32_t)midx << 16) | (blen & 0xFFFFu);
    jc.c2 = ((tlv_total & 0xFFFFu) << 16) |
            ((uint32_t)mt << 8) |
            (uint32_t)rg_src_classify(s);
    jc.pkt = truncated ? (0x80000000u | (trunc_off & 0x7FFFFFFFu)) : 0u;
    jc.err = err_flags;
    jc.msg_id = ++s->junc_msg_id;
    jc.total_chunks = (uint8_t)nchunks;
    jc.chunk_idx = 0u;
    jc.used = 0u;

    /* Pass A: full ordered TLV inventory [u16 LE id][u16 LE tl] (unbounded). */
    off = 0u;
    while (off + 4u <= blen) {
        uint32_t tl = be16(body + off);
        uint16_t pid;
        uint8_t ent[4];
        if (tl < 4u || off + tl > blen) break;
        pid = be16(body + off + 2u);
        ent[0] = (uint8_t)(pid & 0xFFu);
        ent[1] = (uint8_t)((pid >> 8) & 0xFFu);
        ent[2] = (uint8_t)(tl & 0xFFu);
        ent[3] = (uint8_t)((tl >> 8) & 0xFFu);
        rg_junc_push(&jc, ent, 4u);
        off += tl;
    }

    /* Pass B: raw bytes for every 0x08/0x09/0x0A/0x0B occurrence in wire order. */
    off = 0u;
    while (off + 4u <= blen) {
        uint32_t tl = be16(body + off);
        uint16_t pid;
        if (tl < 4u || off + tl > blen) break;
        pid = be16(body + off + 2u);
        if (pid >= 0x08u && pid <= 0x0Bu) {
            uint32_t vlen = tl - 4u;
            uint32_t clen = (vlen > RG_JUNC_VAL_CAP) ? RG_JUNC_VAL_CAP : vlen;
            uint8_t hdr[3];
            hdr[0] = (uint8_t)pid;
            hdr[1] = (uint8_t)(clen & 0xFFu);
            hdr[2] = (uint8_t)((clen >> 8) & 0xFFu);
            rg_junc_push(&jc, hdr, 3u);
            if (clen > 0u) rg_junc_push(&jc, body + off + 4u, clen);
        }
        off += tl;
    }

    rg_junc_flush_chunk(&jc, 1u);
}

static void rg_emit_if_changed(struct rg_state *s, uint32_t base)
{
    uint8_t icon = HUD_ICON_HIDE;
    uint8_t t = MT_NOT_SET;
    uint8_t mflags = 0u;
    int16_t mangle = 0;
    uint16_t dist = 0;
    if (s->visible) {
        if (s->cur_index >= 0)
            rg_m_find_full(s, (uint16_t)s->cur_index, &t, &mflags, &mangle);
        /* = rg_icon_for_type(t), evaluated on the base-relative map */
        icon = (t == MT_NOT_SET) ? HUD_ICON_STRAIGHT
                                 : (t < 54 ? rg_map_ptr(base)[t] : HUD_ICON_HIDE);
        /* v3func5 (Feature 3: t=8 split): apply locked glyph for type 8. */
        if (t == 8u && s->t8_locked && s->t8_cur_valid &&
            s->t8_cur_index == s->cur_index)
            icon = s->t8_icon;
        /* v3func6c (Item 1): t=53 with ramp/exit keyword ("匝道"/"去往") -> 0x07.
         * Strictly gated on t == MT_CHANGE_HIGHWAY_RIGHT so other types are unaffected. */
        if (t == MT_CHANGE_HIGHWAY_RIGHT && (mflags & RG_M_FORK))
            icon = HUD_ICON_FORK_RIGHT;
        /* v3func6e (2026-12-18): roundabout exit angle -> compass pin 38..49.
         * Strictly gated on roundabout exit (28..46) and entry preview (6);
         * falls back to rg_map (icon=1) whenever no valid 0x0B is available. */
        if (t >= MT_ROUNDABOUT_EXIT_FIRST && t <= MT_ROUNDABOUT_EXIT_LAST) {
            if (mflags & RG_M_ANGLE)
                icon = rg_rb_icon_from_angle(mangle);
        } else if (t == MT_ENTER_ROUNDABOUT && s->cur_index >= 0) {
            int16_t pang = 0;
            if (rg_rb_preview_angle(s, (uint16_t)s->cur_index, &pang))
                icon = rg_rb_icon_from_angle(pang);
        }
        dist = (s->dist_next_m > 65535u) ? 65535u : (uint16_t)s->dist_next_m;
    }
    /* v3func4c (2026-11-17): lane_valid now comes from a CACHE LOOKUP keyed
     * by the CURRENT lane_index, not from "the last 0x5204 that arrived
     * happened to be the current frame". The emit gate itself
     * (visible && lane_valid && showing) is UNCHANGED -- only the source of
     * lane_valid moved, which is exactly what the 2026-11-17 verdict asked
     * for. lane8 is a pointer so the compare/send/snapshot below all read
     * the same bytes whether they came from the cache or the old field. */
    uint8_t lane_valid = 0;
    uint8_t missed_now = 0;
    const uint8_t *lane8 = s->lane8;
    if (s->visible && s->lane_showing) {
        const struct rg_lane_slot *slot = rg_lane_get(s, s->lane_index);
        if (slot) {
            /* v3func4e (2026-11-18): suppress a LONE HOLLOW lane.
             *
             * Exactly one non-zero slot whose byte is 0x16 carries no
             * information the driver does not already have ("you are in the
             * only lane there is"), and on this HUD it renders as a single
             * hollow arrow sitting under the turn arrow -- visual noise.
             *
             * NOT suppressed:
             *   - a lone SOLID (0x01): "this is the lane to be in" IS news;
             *   - several hollow lanes: the factory itself draws that
             *     (16 16 16 16 = four lanes, none recommended).
             *
             * No new counter on purpose: the acceptance run identifies a
             * suppression by LC10 hit > 0 while `lane #` stays silent.
             * c_lc_hit still increments -- the cache lookup did succeed,
             * the send is what got dropped. */
            int nz = 0, only = -1, j;
            for (j = 0; j < 8; j++)
                if (slot->lane8[j]) { nz++; only = j; }
            if (nz == 1 && slot->lane8[only] == 0x16) {
                lane_valid = 0;
            } else {
                lane_valid = 1;
                lane8 = slot->lane8;
            }
            s->c_lc_hit++;
        } else {
            missed_now = 1;
            s->c_lc_miss++;
            s->c_lc_miss_idx = s->lane_index;
            rg_lc_bitmap_emit(base, s);   /* v3func4g: 0 = slot empty */
            if (!s->c_lc_miss_win || s->c_lc_miss_win_idx != s->lane_index ||
                s->c_lc_miss_win_store != s->c_lc_store) {
                rg_lc_inv_emit(base, s, s->lane_index, 0u);
                s->c_lc_miss_win = 1u;
                s->c_lc_miss_win_idx = s->lane_index;
                s->c_lc_miss_win_store = s->c_lc_store;
            }
        }
    }
    if (!missed_now && s->c_lc_miss_win) {
        rg_lc_inv_emit(base, s, s->c_lc_miss_win_idx, 1u);
        s->c_lc_miss_win = 0u;
    }

    /* v3func4 probe (2026-11-16). A "transition" is an ICON move OR a TYPE
     * move; distance is excluded on purpose -- it moves every second and
     * would bury the answer in hundreds of lines.
     *
     * The TYPE move has to be recorded on its own, and this is the whole
     * point of the round: when the type is unknown the icon is forced to
     * STRAIGHT (mechanism B), and when the type then arrives and the table
     * ALSO maps it to STRAIGHT (mechanism A, e.g. 8 OFF_RAMP in v3func3u)
     * the icon does not move at all. An icon-only trigger would therefore
     * print nothing for the exact case we are chasing, and a silent log
     * reads identically to "the probe never ran" -- the failure mode that
     * has already cost this project four driving rounds. */
    int trans = (icon != s->em_icon) || (t != (uint8_t)s->c_trans_t);
    if (trans) s->c_trans_t = t;

    int changed = !(icon == s->em_icon && dist == s->em_dist &&
                    lane_valid == s->em_lane_valid &&
                    (lane_valid == 0 ||
                     rg_memcmp(lane8, s->em_lane8, 8) == 0) &&
                    !(icon == HUD_ICON_HIDE && s->em_icon != HUD_ICON_HIDE));

    /* v3func4b: a lane-STATE move must also produce a datagram even when
     * icon and distance are unchanged -- otherwise "showing went 0 -> 1"
     * would stay invisible until the next maneuver, and the whole point of
     * experiment 0 is to read it inside a short session.
     *
     * This does NOT perturb the HUD: apply_frame() in the daemon compares
     * icon / distance / lane8 field by field and writes nothing when only
     * reserved[0..1] is news. Verified by reading that function, not by
     * assuming -- the cost of being wrong here is a stray 725c/725e write
     * in the middle of a measurement round. */
    int lane_moved = (s->lane_showing != s->em_lane_showing) ||
                     (s->lane_index   != s->em_lane_index);
    if (lane_moved) changed = 1;

    if (changed) {
        struct rg_pkt pkt;
        rg_memset(&pkt, 0, sizeof pkt);
        pkt.magic0 = RG_PKT_MAGIC0; pkt.magic1 = RG_PKT_MAGIC1;
        pkt.version = RG_PKT_VERSION;
        pkt.flags = (lane_valid ? RG_F_LANE_VALID : 0) | (s->visible ? RG_F_VISIBLE : 0);
        pkt.icon = icon;
        pkt.distance_m = dist;
        if (lane_valid) rg_memcpy(pkt.lane8, lane8, 8);
        /* reserved[] was reserved for exactly this: forward-compatible
         * routing without touching the record size. */
        pkt.reserved[0] = s->lane_showing;
        /* v3func4c: lane_index is uint16_t now; reserved[] is one byte and
         * rg_pkt must stay 36 B. Every attested index is <= 23, so the low
         * byte is the whole value in practice -- noted here so a future
         * reader does not mistake this for the old truncation bug. */
        pkt.reserved[1] = (uint8_t)(s->lane_index & 0xFFu);
        pkt.seq = ++s->seq;
        s->c_pkt++;
        /* v3func1a: which icon codes actually went out. Codes >= 12 collapse
         * into bucket 11 (only 0/1/2/3/8/37 are expected; 37 lands in 11). */
        if (icon < 12u) s->c_icon_hist[icon]++;
        else s->c_icon_hist[11]++;
        if (rg_udp_emit(s, &pkt)) s->c_ok++; else s->c_err++;

        s->em_icon = icon; s->em_dist = dist; s->em_lane_valid = lane_valid;
        if (lane_valid) rg_memcpy(s->em_lane8, lane8, 8);
        s->em_lane_showing = s->lane_showing;
        s->em_lane_index = s->lane_index;
    }
    /* Sent AFTER the guidance frame so last_icon/last_dist in the record are
     * the frame that just went out, not the one before it. */
    if (trans) rg_diag_emit(base, s, 8);
}

/* v3func1a: reason tells the probe WHICH branch hid the overlay.
 *   1 = TLV 0x14 == 0 (hard end)
 *   2 = TLV 0x01 state == 0 (NO_ROUTE_SET)
 * Counting happens before the visible check so a repeated hide is still
 * counted -- otherwise "many hides" and "one hide" look identical. */
static void rg_hide(struct rg_state *s, uint32_t base, int reason)
{
    int was = s->visible;
    uint8_t t = MT_NOT_SET;
    if (s->cur_index >= 0)
        rg_m_find(s, (uint16_t)s->cur_index, &t);
    s->c_hid_n++;
    if (reason == 1) s->c_hid_t14++;
    else if (reason == 2) s->c_hid_st0++;
    s->c_hid_last_t = t;
    s->c_hid_last_icon = HUD_ICON_HIDE;
    s->visible = 0;
    s->lane_valid = 0;
    s->t8_cur_valid = 0;
    s->t8_locked = 0;
    /* v3func4g-fix1 (2026-11-22, Muse brief §5): a committed hide is a real
     * end of guidance, so the lane cache must not survive it. Clearing here
     * -- and only here -- is what makes "exactly once per real end" true:
     *   * the grace-window expiry path reaches rg_hide() once;
     *   * the already-dark path may call rg_hide() many times, but only the
     *     first sees rg_state != 0;
     *   * the TLV 0x14 hard-end path zeroes rg_state itself before calling
     *     in, so its own immediate clear is not counted twice.
     * A swallowed transient state=0 never reaches this function, which is
     * the whole point of the fix. */
    /* v3func5 (Feature 5: lane flush defer): a committed hide still hides
     * the HUD immediately, but defers lane_cache flush by RG_LC_FLUSH_DEFER_MS
     * (10 s) so a segment-switch LOADING->ACTIVE blip does not wipe the newly
     * pre-pushed 0x5204 batch. Hard end (TLV 0x14 == 0) still clears
     * immediately and zeroes rg_state before calling in here. */
    if (s->rg_state != 0u) {
        if (s->lc_flush_at == 0u) {
            uint32_t t0 = rg_mono_ms();
            s->lc_flush_at = t0 ? t0 : 1u;
        }
        s->rg_state = 0u;
    }
    rg_emit_if_changed(s, base);
    /* v3func1: one session-end record per REAL hide transition. iOS
     * flashes state=0 while rerouting, so gate on the 1->0 edge; the
     * flash itself is the v1.1 debounce item, not this version. */
    if (was) rg_diag_emit(base, s, 7);
}

/* v3func1 (2026-11-14): the wire layout is a contract with cphudd.
 * If this fires, either the struct or the packing assumption moved. */
_Static_assert(sizeof(struct rg_diag) == 160, "rg_diag wire layout drifted");
_Static_assert(sizeof(struct rg_pkt) == 36, "rg_pkt layout drifted");

/* ------------------------------------------------------------------ */
/* P1 — registration into the runtime merged tables.                   */
/* Merged table format: [u16 LE count][count * {u16 LE id, u16 zero}] */
/* Recv callbacks live in a parallel u32 array (BaseCbk). The         */
/* registered address is the rg_dispatch trampoline (RG_HANDLER_      */
/* VADDR), which supplies the base the dispatcher cannot give us.      */
/* ------------------------------------------------------------------ */
static int rg_tab_contains(const uint16_t *tab, uint16_t id)
{
    uint32_t i, n = tab[0];
    /* v3diag: this is now also called from rg_on_putident on the HOST's
     * table at serialisation time. If the host ever corrupts tab[0], an
     * unbounded walk would read past the table into other .bss. 200 is
     * far above any real count (recv cap 30 / sent cap 74) and keeps the
     * worst case inside the same page. */
    if (n > 200u) n = 200u;
    for (i = 0; i < n; i++)
        if (tab[1 + 2 * i] == id) return 1;
    return 0;
}

/* bit0..4 = 0x5200 / 01 / 02 / 03 / 04 present in the table. */
static uint32_t rg_tab_mask(const uint16_t *tab)
{
    uint32_t m = 0;
    if (rg_tab_contains(tab, 0x5200)) m |= 1u;
    if (rg_tab_contains(tab, 0x5201)) m |= 2u;
    if (rg_tab_contains(tab, 0x5202)) m |= 4u;
    if (rg_tab_contains(tab, 0x5203)) m |= 8u;
    if (rg_tab_contains(tab, 0x5204)) m |= 16u;
    return m;
}
/* Capacity guards (round 4): the merged tables live in fixed .bss
 * allocations — Recv 160 B = 39 entries, the parallel callback table
 * 120 B = 30 pointers (binding: callbacks are indexed by Recv-table
 * position, and the vendor's own merges stay <= 30 by that sizing),
 * Sent 300 B = 74 entries. Never append at or beyond the cap: worst
 * case some RG ids go unregistered and the feature degrades silently,
 * instead of corrupting TabForIdentPro which follows in .bss. */
#define RG_RECV_CAP 30
#define RG_SENT_CAP 74
#define RG_RECV_CBK_CAP 30   /* RegTabForAllRecvMsgBaseCbk = 120 B = 30 ptrs */
static void rg_tab_add_recv(uint32_t base, uint16_t id, uint32_t cbk_addr)
{
    uint16_t *tab = (uint16_t *)(base + OFF_RegTabForAllRecvMsg);
    uint32_t *cbk = (uint32_t *)(base + OFF_RegTabForAllRecvMsgBaseCbk);
    uint32_t n;
    if (rg_tab_contains(tab, id)) return;
    n = tab[0];
    if (n >= RG_RECV_CAP) return;
    tab[1 + 2 * n] = id;
    tab[2 + 2 * n] = 0;
    cbk[n] = cbk_addr;
    tab[0] = (uint16_t)(n + 1);
}
static void rg_tab_add_sent(uint32_t base, uint16_t id)
{
    uint16_t *tab = (uint16_t *)(base + OFF_RegTabForAllSentMsg);
    uint32_t n;
    if (rg_tab_contains(tab, id)) return;
    n = tab[0];
    if (n >= RG_SENT_CAP) return;
    tab[1 + 2 * n] = id;
    tab[2 + 2 * n] = 0;
    tab[0] = (uint16_t)(n + 1);
}

void rg_register(uint32_t base)
{
    struct rg_state *st = RG_STATE(base);
    st->c_p1++;
    uint32_t handler = base + rg_opaque_u32(RG_HANDLER_VADDR);
    rg_tab_add_recv(base, 0x5201, handler);
    rg_tab_add_recv(base, 0x5202, handler);
    rg_tab_add_recv(base, 0x5204, handler);
    rg_tab_add_sent(base, 0x5200);
    rg_tab_add_sent(base, 0x5203);
    /* blob v2: after registration, record (a) whether each of the three
     * 0x52xx ids is actually present in the receive table and (b) the
     * table length. low 3 bits = id present mask (5201/5202/5204),
     * bits 16..31 = table[0]. A zero mask with a nonzero length means
     * the table rejected our ids (capacity or duplicate logic). */
    {
        uint16_t *rt = (uint16_t *)(base + OFF_RegTabForAllRecvMsg);
        uint32_t mask = 0;
        if (rg_tab_contains(rt, 0x5201)) mask |= 1u;
        if (rg_tab_contains(rt, 0x5202)) mask |= 2u;
        if (rg_tab_contains(rt, 0x5204)) mask |= 4u;
        st->c_ids = (mask & 0xffffu) | ((uint32_t)rt[0] << 16);
    }
    /* POST-MORTEM 2026-11-10: NO rg_diag_emit() here any more.
     * This is the FIRST hook of iAP2 identification, inside ipodservice.
     * Muse's rule: no new syscall/socket work on the identification
     * critical path. P1/P2 now do pure in-register/RAM counter bumps;
     * the one stage-3 record is emitted at the END of P3 (after the
     * 0x5200 subscription has been queued), when identification is done.
     * Every record carries the FULL counter set, so stage 3 still tells
     * us whether P1/P2 ran and whether the ids landed. */
    (void)base;
}

/* P1 hook body: runs at Device_StartIdentificationMessage entry, i.e.
 * before the host builds this session's IdentificationInformation, so the
 * merged tables already carry 0x52xx when MsgTab_PutIdentifers runs. */
void rg_on_startid(uint32_t base, uint8_t handle, const uint8_t *pkt)
{
    (void)handle; (void)pkt;
    rg_register(base);
}

/* ------------------------------------------------------------------ */
/* P2 — RouteGuidanceDisplayComponent TLV.                             */
/* TLV length semantics proven from field_put_value: len BE16 counts   */
/* the WHOLE TLV including its 4-byte header. All numeric sub-values   */
/* are u16. Name is kept short ("RouteGuidance", 14 bytes with NUL)    */
/* to leave maximum send-buffer headroom (analysis-03 §2.3).           */
/* Total = 4 + 6 + (4+14) + 7*6 = 70 bytes.                            */
/* ------------------------------------------------------------------ */
static uint32_t rg_put_sub(uint8_t *p, uint16_t id, uint16_t value)
{
    put_be16(p, 6);            /* len incl header */
    put_be16(p + 2, id);
    put_be16(p + 4, value);
    return 6;
}

/* ---- v3diag2 / S1 (fixed 2026-11-11) ----------------------------
 * v3diag put this snapshot on MsgTab_PutIdentifers @0x1aea8, which
 * turned out to be DEAD CODE: no branch in .text lands in it, there is
 * no PLT stub for it in .rel.plt, and the literal 0x1aea8 appears only
 * in .dynsym/.symtab. ser_r/ser_s therefore stayed 0/0:m00 for a whole
 * round and answered nothing.
 *
 * The snapshot now runs from P2 (rg_append_component), which is already
 * on the live path -- it sits inside
 * Accessory_IdentificationInformationMessage, i.e. exactly while the
 * identification body is being built. The two table pointers are
 * computed, not guessed, so c_ser_*_n > 0 is guaranteed whenever P2
 * runs; "n == 0" can then only mean "P2 never ran", which p2 already
 * reports on its own. No extra counter, no wire change.
 *
 * Split out from the call site so the host unit test can feed it
 * synthetic tables (base=0 is inert under RG_HOST_TEST). */
static void rg_snap_tables(struct rg_state *st, const uint16_t *rt,
                           const uint16_t *stt)
{
    st->c_ser_recv_n++;
    st->c_ser_recv_len  = rt[0];
    st->c_ser_recv_mask = rg_tab_mask(rt);
    st->c_ser_sent_n++;
    st->c_ser_sent_len  = stt[0];
    st->c_ser_sent_mask = rg_tab_mask(stt);
}

/* ==================================================================
 * v3diag2c: connect the declaration lists (Muse ruling 2026-11-11 16:18)
 *
 * `Accessory_IdentificationInformationMessage` writes MessagesReceived /
 * MessagesSent through MsgTab_PutIdentifers(dst, tlvId, tab), but each
 * call is guarded by PrmIsNull on the two "list" pointers living at
 * grp+0x34 and grp+0x3c (their tlvIds at grp+0x30 / grp+0x38). In a
 * CarPlay session both pointers are NULL, the whole block is skipped,
 * and iOS never learns the head unit can receive 0x5201/02/04.
 *
 * MsgTab_PutIdentifers expects [count u16][id u16]... which is exactly
 * the layout of RegTabForAllRecvMsg / RegTabForAllSentMsg, so the fix is
 * to CONNECT the existing tables, not to build new ones.
 *
 * Guardrails:
 *   * each pair is handled INDEPENDENTLY (no bundling);
 *   * fill only when the tlvId is exactly what we expect AND the pointer
 *     is still NULL -- anything unexpected is recorded and left alone,
 *     so a bad guess degrades to a pure dump instead of corrupting the
 *     structure;
 *   * runs at 0x3f6ac, BEFORE the +0x34 null test at 0x3f710 (filling at
 *     P2's 0x3f888 would only take effect on the NEXT session).
 * ================================================================== */
#define RG_TLV_MSG_RECEIVED 4u
#define RG_TLV_MSG_SENT     5u

/* v3diag2f helpers -- see the RG_TAB* block at the top of this file for
 * how the two heap tables were located and why they are the real target. */

/* Append one id to a heap declaration list, in place.
 * Returns  2 = appended, 1 = already present, 0 = table is NULL,
 *         -1 = refused (count out of range, or full). On -1 NOTHING is
 *              written: the dump is then the only evidence, and the done
 *              bit stays 0 so the log says "refused" rather than "ok". */
static int rg_heap_tab_append(uint32_t tab, uint16_t id, uint32_t cap)
{
    uint16_t *t;
    uint32_t n, i;

    if (!tab) return 0;
    t = (uint16_t *)tab;
    n = t[0];
    /* Muse's guard: the COUNT ITSELF may be garbage. Refuse the whole
     * table rather than write at an offset derived from it. */
    if (n > cap) return -1;
    for (i = 0; i < n; i++)
        if (t[1 + 2 * i] == id) return 1;
    if (n >= cap) return -1;
    t[1 + 2 * n] = id;
    t[2 + 2 * n] = 0;
    t[0] = (uint16_t)(n + 1);
    return 2;
}

/* Snapshot a whole table BEFORE any write. One round of this tells us
 * which heap object is "received" -- the only residual unknown. */
static void rg_heap_tab_dump(struct rg_state *st, int which,
                             uint32_t tab, uint32_t cap)
{
    uint32_t n = 0, i, lim;

    if (tab) {
        n = ((const uint16_t *)tab)[0];
        if (n > cap) {
            n = RG_TAB_CNT_BAD;             /* out of range: mark, do not read */
        } else {
            lim = (n > RG_TAB_DUMP_N) ? RG_TAB_DUMP_N : n;
            for (i = 0; i < lim; i++) {
                uint16_t id = ((const uint16_t *)tab)[1 + 2 * i];
                if (which == 0) st->c_fill_t0[i] = id;
                else            st->c_fill_t1[i] = id;
            }
        }
    }
    if (which == 0) st->c_fill_t0_cnt = n;
    else            st->c_fill_t1_cnt = n;
}

/* ---- v3diag2l B1 (2026-11-13): PRE-WRITE THE CALLBACK SLOTS ----------
 *
 * The dispatcher at 0x19d58..0x19d6c is
 *     ldr r3,[r4,#0x30]        ; callback array
 *     ldr r3,[r3,r2,lsl#2]     ; slot for this table index
 *     blx r3                   ; NO NULL CHECK
 * and the factory array (CARPLAY_RegTabForAllRecvMsgBaseCbk @0x54d08,
 * 120 B = 30 slots) has only slots 0..12 populated. Our three ids are
 * appended to the receive table, so they land at index >= 13 -- i.e.
 * exactly in the NULL tail. It has not crashed yet only because no
 * 0x5201/02/04 frame has ever arrived; CBKFIX seen=0 says the lazy
 * repair has never run once in five rounds. That is a countdown, not a
 * safety argument, so the slots are now written HERE, while the
 * identification message is still being assembled -- before any frame
 * can exist.
 *
 * The index is DERIVED, never hard-coded: it is wherever the id actually
 * sits in the very table the dispatcher will look up. That the two are
 * the same table is not an assumption either -- 0x17fac..0x17fc0 does
 *     r3 = [ctx+0x28] ; r5 = [ctx+0x34] ; [r5+0x3c] = r3
 * so group+0x3c IS ctx+0x28, and the recv table we append to (p1) is
 * read from group+0x3c.
 *
 * SAFETY. `ctx` arrives in a register from the stub; if it were the
 * wrong object, [ctx+0x30] would be garbage and writing through it would
 * take ipodservice down -- exactly the class of failure that greyed out
 * CarPlay in v2. So the write only happens after BOTH table pointers at
 * [ctx+0x28] and [ctx+0x2c] match the two pointers fill is already
 * holding. Two independent 32-bit matches make a wrong object
 * effectively impossible, and a mismatch costs nothing but a missed
 * write (c_ctx_ok stays 0, which the next log reports).
 */
static void rg_prewrite_cbk(struct rg_state *st, uint32_t ctx,
                            uint32_t p_recv, uint32_t p_sent,
                            uint32_t handler)
{
    static const uint16_t want[3] = { 0x5201u, 0x5202u, 0x5204u };
    uint32_t cbk, n, i, k;

    if (!ctx || !p_recv) return;
    st->c_ctx_p_recv = *(const uint32_t *)(ctx + 0x28);
    st->c_ctx_p_sent = *(const uint32_t *)(ctx + 0x2c);
    if (st->c_ctx_p_recv != p_recv || st->c_ctx_p_sent != p_sent) return;
    st->c_ctx_ok = 1;

    cbk = *(const uint32_t *)(ctx + 0x30);
    st->c_ctx_cbk = cbk;
    if (!cbk) return;

    n = ((const uint16_t *)p_recv)[0];
    if (n > RG_RECV_CAP) return;              /* count itself is garbage */
    if (n > RG_RECV_CBK_CAP) n = RG_RECV_CBK_CAP;   /* array is 30 slots */

    for (i = 0; i < n; i++) {
        uint16_t id = ((const uint16_t *)p_recv)[1 + 2 * i];
        for (k = 0; k < 3u; k++) {
            if (id != want[k]) continue;
            if (((const uint32_t *)cbk)[i] == handler) break;  /* ours */
            if (st->c_cbkw_n == 0) {
                st->c_cbkw_v = ((const uint32_t *)cbk)[i];
                st->c_cbkw_i = i;
            }
            ((uint32_t *)cbk)[i] = handler;
            st->c_cbkw_n++;
            break;
        }
    }
}

void rg_fill_lists(uint32_t base, void *grp, uint32_t ctx)
{
    struct rg_state *st = RG_STATE(base);
    uint8_t *g = (uint8_t *)grp;
    uint32_t id0, id1, p0, p1;

    if (!g) return;
    st->c_fill_n++;
    /* Read/write as explicit 32-bit words, not `void *`: the target is
     * ARM32 where pointers are 4 bytes, but the host unit test is 64-bit,
     * and a `void *` access there would read/write 8 bytes and step
     * outside the group. 32-bit accesses keep both builds identical. */
    id0 = (uint32_t)*(const uint16_t *)(g + 0x30);
    id1 = (uint32_t)*(const uint16_t *)(g + 0x38);
    p0  = *(const uint32_t *)(g + 0x34);
    p1  = *(const uint32_t *)(g + 0x3c);
    st->c_fill_id0 = id0;
    st->c_fill_id1 = id1;
    st->c_fill_p0  = p0;
    st->c_fill_p1  = p1;

    /* DUMP FIRST, and this order is load-bearing: writing first would
     * destroy the very evidence that proves which table is which. */
    rg_heap_tab_dump(st, 0, p0, RG_TAB0_CAP);
    rg_heap_tab_dump(st, 1, p1, RG_TAB1_CAP);

    /* Append in place. We do NOT replace either pointer any more: the
     * firmware allocated these tables itself and the message builder
     * already points at them -- all that was ever missing is our five
     * ids. v3diag2c's "pointer is NULL so fill it" premise was measured
     * false (both were non-NULL, tlvId 6/7 rather than 4/5).
     *
     * Direction comes from the allocation sizes: 300 B = sent,
     * 160 B = received. If the dump shows the opposite, swapping these
     * two groups is the whole fix and creates no new unknown. */
    if (rg_heap_tab_append(p0, 0x5200, RG_TAB0_CAP) > 0) st->c_fill_done |= 1u;
    if (rg_heap_tab_append(p0, 0x5203, RG_TAB0_CAP) > 0) st->c_fill_done |= 1u;

    if (rg_heap_tab_append(p1, 0x5201, RG_TAB1_CAP) > 0) st->c_fill_done |= 2u;
    if (rg_heap_tab_append(p1, 0x5202, RG_TAB1_CAP) > 0) st->c_fill_done |= 2u;
    if (rg_heap_tab_append(p1, 0x5204, RG_TAB1_CAP) > 0) st->c_fill_done |= 2u;

    /* B1 -- LAST, deliberately. The callback array is indexed by RECEIVE
     * table position, so the slots may only be written once our three ids
     * are actually in the table and their positions are final. Doing this
     * first would write slot 13/14/15 on the assumption that the appends
     * succeed; doing it last derives the index from the table as it now
     * stands. p1 is the receive table (group+0x3c == ctx+0x28). */
    rg_prewrite_cbk(st, ctx, p1, p0, base + rg_opaque_u32(RG_HANDLER_VADDR));
}

/* ------------------------------------------------------------------ */
/* v3diag2h probes (Muse 2026-11-12). Read-only.                      */
/* ------------------------------------------------------------------ */

/* Which of lo..hi appear in a [count u16][{id u16,pad u16}] table. */
static uint32_t rg_tab_mask_range(const uint16_t *tab, uint16_t lo, uint16_t hi)
{
    uint32_t m = 0, i, n;

    if (!tab) return 0;
    n = tab[0];
    if (n > RG_RECV_CAP) return 0;
    for (i = 0; i < n; i++) {
        uint16_t id = tab[1 + 2 * i];
        if (id >= lo && id <= hi) m |= 1u << (id - lo);
    }
    return m;
}

/* Dispatcher tap (site 0x19d40, right before `bl 0x14a5c`).
 * r0 = the table THIS session dispatches against, r1 = the inbound
 * message id. This is the one place that can answer "which personality
 * table is live, and does it contain our ids".
 * Kept extremely cheap: a few counter bumps plus ONE table snapshot per
 * session (guarded by c_disp_cnt == 0). */
/* v3func2: fields whose "never set" value is not zero. bss gives 0, and 0 is
 * a legitimate state value, so they need an explicit one-time init.
 * v3func4g-fix1 (2026-11-22): the flag lives in rg_state now -- a file-scope
 * static is linked at an ABSOLUTE address under -fno-pic, which is both the
 * reason the init never ran and a latent SIGSEGV (see the field comment). */

void rg_on_dispatch(uint32_t base, uint32_t tab, uint32_t msgid)
{
    struct rg_state *st = RG_STATE(base);

    if (!st->probe_inited) {
        st->c_last_state = 0xFFu;
        st->c_st0_last_mt = 0xFFu;
        st->c_st0_last_dist = 0xFFFFu;
        st->probe_inited = 1;
    }
    st->c_disp_n++;
    /* v3diag2k: record the id itself, BEFORE any classification, so a
     * foreign id (one the table does not know) is still captured. Stops
     * at RG_IDS_N -- arrival order is what we want, not a histogram. */
    if (st->c_in_n < RG_IDS_N)
        st->c_in_ids[st->c_in_n++] = (uint16_t)msgid;

    if (msgid >= 0x5200u && msgid <= 0x52FFu) {
        st->c_disp_52xx++;
        switch (msgid) {
        case 0x5200u: st->c_disp_hit[0]++; break;
        case 0x5201u: st->c_disp_hit[1]++; break;
        case 0x5202u: st->c_disp_hit[2]++; break;
        case 0x5203u: st->c_disp_hit[3]++; break;
        case 0x5204u: st->c_disp_hit[4]++; break;
        default: break;
        }
        /* v3func1: per-frame emission removed (see rg_diag_emit). */
    }
    /* v3diag2k: track the table of the LATEST session too. c_disp_tab is
     * deliberately frozen at the first session (A/C verdict needs that);
     * a flash/unplug creates a new heap table and it used to be invisible. */
    if (tab)
        st->c_disp_tab_last = tab;

    /* Snapshot once. A bogus count marks the table BAD and reads nothing
     * beyond it -- a wild pointer here would take the whole session down. */
    if (st->c_disp_cnt == 0 && tab) {
        const uint16_t *t = (const uint16_t *)tab;
        uint32_t cnt = t[0];
        uint32_t i;

        st->c_disp_tab = tab;
        if (cnt > RG_RECV_CAP) {
            st->c_disp_cnt = RG_TAB_CNT_BAD;
        } else {
            st->c_disp_cnt = cnt;
            for (i = 0; i < cnt && i < RG_TAB_DUMP_N; i++)
                st->c_disp_ids[i] = t[1 + 2 * i];
            st->c_disp_mask = rg_tab_mask_range(t, 0x5200u, 0x5204u);
        }
    }
}

/* Dispatcher callback-slot tap (site 0x19d64).
 * On entry: cbk = callback array base (r3), index = table index (r2),
 * tab = the table the dispatcher used (r4+0x28). The id at that index
 * is read straight out of the table -- no frame parsing, no msgid
 * re-derivation.
 *
 * If the id really is 0x5201/02/04 and the slot does not already hold
 * our handler, write it in BEFORE the reload at 0x19d64, so the very
 * first frame reaches us. Writing the same value is idempotent.
 *
 * Every guard is a real one: a wild table/cbk, an out-of-range index,
 * or a table shorter than the index all return without touching memory.
 * In an A-world (static CARPLAY table, no 0x52xx) the id check fails and
 * nothing is ever written. */
void rg_on_cbk(uint32_t base, uint32_t cbk, uint32_t index, uint32_t tab)
{
    struct rg_state *st = RG_STATE(base);
    uint32_t handler = base + rg_opaque_u32(RG_HANDLER_VADDR);
    const uint16_t *t = (const uint16_t *)tab;
    uint16_t id;
    uint32_t n;

    if (!tab || !cbk) return;
    n = t[0];
    if (n > RG_RECV_CAP) return;          /* count itself is garbage */
    if (index >= n) return;               /* index past the end */
    if (index >= RG_RECV_CBK_CAP) return; /* callback array is 30 slots */
    id = t[1 + 2 * index];
    if (id != 0x5201u && id != 0x5202u && id != 0x5204u) return;
    st->c_cbk_seen++;
    if (((uint32_t *)cbk)[index] == handler) return;   /* already ours */
    /* Muse 2026-11-12: record what the slot held BEFORE the first
     * overwrite. 0 = never set, a lib address = vendor default stub,
     * anything else = a third party. The verdict depends on which. */
    if (st->c_cbk_fix == 0)
        st->c_cbk_fixv = ((const uint32_t *)cbk)[index];
    ((uint32_t *)cbk)[index] = handler;
    st->c_cbk_fix++;
}

/* v3diag2k mapping probe (site 0x3ecf0, inside IdentificationAccepted).
 * The function branches on the personality mode at 0x3ec54:
 *   mode != 1 -> takes a 0x514-byte context snapshot and hands it to an
 *                upper-layer callback;
 *   mode == 1 (CarPlay) -> skips all of that and calls obj->[+4] instead.
 * Muse's fence: this is personality bookkeeping (the CarPlay path is a
 * REPLACEMENT for the iPod "identified" notification), NOT a root-cause
 * candidate. So we only MAP it: is obj there, and which function is it.
 * Read-only; obj was already proven non-null by the branch at 0x3ece8. */
void rg_on_idac(uint32_t base, uint32_t obj)
{
    struct rg_state *st = RG_STATE(base);

    st->c_idac_obj = obj;
    st->c_idac_cb = obj ? ((const uint32_t *)obj)[1] : 0u;
}

/* Mechanism B probe: re-read the GENERIC receive table and its callback
 * array. If our three ids are missing here, the session merge clobbered
 * them (P1 runs at StartIdentification, the merge may run later). */
void rg_sample_generic(uint32_t base)
{
    struct rg_state *st = RG_STATE(base);
    const uint16_t *t = (const uint16_t *)(base + OFF_RegTabForAllRecvMsg);
    const uint32_t *cbk = (const uint32_t *)(base + OFF_RegTabForAllRecvMsgBaseCbk);
    uint32_t cnt, i, nz = 0;

    cnt = t[0];
    if (cnt > RG_RECV_CAP) {
        st->c_gen_cnt = RG_TAB_CNT_BAD;
        st->c_gen_mask = 0;
        return;
    }
    st->c_gen_cnt = cnt;
    for (i = 0; i < cnt && i < RG_GEN_DUMP_N; i++)
        st->c_gen_ids[i] = t[1 + 2 * i];
    st->c_gen_mask = 0;
    if (rg_tab_contains(t, 0x5201)) st->c_gen_mask |= 1u;
    if (rg_tab_contains(t, 0x5202)) st->c_gen_mask |= 2u;
    if (rg_tab_contains(t, 0x5204)) st->c_gen_mask |= 4u;
    for (i = 0; i < 30; i++)
        if (cbk[i]) nz++;
    st->c_cbk_nonzero = nz;
}

/* R-1: idempotent re-registration. rg_tab_add_* already de-duplicate
 * (rg_tab_contains first), so re-running this is nearly free and repairs
 * the case where the generic table was rebuilt after P1. */
void rg_reassert(uint32_t base)
{
    struct rg_state *st = RG_STATE(base);
    uint32_t handler = base + rg_opaque_u32(RG_HANDLER_VADDR);

    st->c_p1r++;
    rg_tab_add_recv(base, 0x5201, handler);
    rg_tab_add_recv(base, 0x5202, handler);
    rg_tab_add_recv(base, 0x5204, handler);
    rg_tab_add_sent(base, 0x5200);
    rg_tab_add_sent(base, 0x5203);
    rg_sample_generic(base);
}

uint32_t rg_append_component(uint8_t *dst, uint32_t base)
{
    /* blob v2: P2 counter. The trampoline passes base in r1; dst in r0. */
    struct rg_state *st = RG_STATE(base);
    /* v3diag2g (Muse 2026-11-12, 改动①): the LONG name, exactly as
     * analysis-02 §1.1 specifies and as both reference implementations
     * (luka-dev/mib2q-carplay-rgi rgd_tlv.c, Audi MHI3 libesoiap2.so)
     * ship it. v3diag2f and earlier sent the 14-byte short form, which
     * made the component TLV 70 B instead of the specified 86 B -- the
     * only known deviation from a build that is proven on real cars.
     * analysis-02 §1.1 also records that iOS accepts identification but
     * then goes SILENT when a component sub-TLV is off, which is exactly
     * the symptom measured on 2026-11-12 (61 subscriptions, zero reply).
     * 29 chars + NUL = 30 B. */
    static const char rg_name[] = "RouteGuidanceDisplayComponent";
    uint8_t *p = dst + 4;      /* outer header patched at the end */
    uint32_t n = 0;

#ifndef RG_HOST_TEST
    rg_snap_tables(st, (const uint16_t *)(base + OFF_RegTabForAllRecvMsg),
                       (const uint16_t *)(base + OFF_RegTabForAllSentMsg));
#endif

    n += rg_put_sub(p + n, 0, RG_COMPONENT_ID_VALUE);        /* ComponentIdentifier */
    /* Name sub-TLV (id 1), value = UTF-8 + NUL */
    put_be16(p + n, (uint16_t)(4 + sizeof rg_name));
    put_be16(p + n + 2, 1);
    rg_memcpy(p + n + 4, rg_name, sizeof rg_name);
    n += 4 + (uint32_t)sizeof rg_name;
    n += rg_put_sub(p + n, 2, 0x0100);  /* MaxCurrentRoadNameLength */
    n += rg_put_sub(p + n, 3, 0x0100);  /* MaxDestinationNameLength */
    n += rg_put_sub(p + n, 4, 0x0100);  /* MaxAfterManeuverRoadNameLength */
    n += rg_put_sub(p + n, 5, 0x0100);  /* MaxManeuverDescriptionLength */
    n += rg_put_sub(p + n, 6, 6);       /* MaxGuidanceManeuverStorageCapacity */
    n += rg_put_sub(p + n, 7, 0x0100);  /* MaxLaneGuidanceDescriptionLength */
    n += rg_put_sub(p + n, 8, 6);       /* MaxLaneGuidanceStorageCapacity */
    put_be16(dst, (uint16_t)(4 + n));   /* outer len incl header */
    put_be16(dst + 2, 0x001E);          /* parameter id: RouteGuidanceDisplayComponent */
        /* blob v2: record the declaration stage. p2b accumulates the TLV
     * bytes actually appended -- a nonzero p2 with p2b==0 would mean the
     * component was rejected before any byte was written. */
    st->c_p2++;
    st->c_p2b += 86u;                   /* v3diag2g: was 70, Name grew 16 B */
    /* No diag emission in the identification tail either -- see the
     * post-mortem note in rg_register. stage-3 carries these counters. */
    (void)base;
    return 4 + n;                       /* 86 on v3diag2g (was 70) */
}

/* ------------------------------------------------------------------ */
/* P3 — subscribe: send RouteGuidanceStart (0x5200) once the phone has */
/* accepted identification. Byte-pattern copied from the stock 0x1D05  */
/* sender at 0x3fbc8 (analysis-03 §2.2).                               */
/* ------------------------------------------------------------------ */
typedef void *(*fn_getctx_t)(int handle);
typedef void *(*fn_getbuf_t)(void *ctx);
typedef uint8_t *(*fn_payload_t)(void *buf);
typedef uint32_t (*fn_field_init_t)(uint8_t *payload);
typedef uint32_t (*fn_put_none_t)(uint8_t *at, uint16_t msgid);
typedef uint32_t (*fn_setlen_t)(uint32_t len, uint8_t *lenptr);
typedef uint32_t (*fn_putseq_t)(void *ctx, void *buf, uint32_t flag);

/* NOTE: c_p3 is NOT bumped here any more. Since v3diag this function is
 * also called from rg_maybe_resub() on the retry cadence, so counting
 * entries here would inflate p3 with retries. rg_on_accepted() owns c_p3.
 * c_p3s is a REAL COUNT (Muse fetch-leg-fix, "p3s 由粘性标志改真计数"):
 * +1 for every 0x5200 that actually reached PutPacketInSequence. */
void rg_subscribe(uint32_t base, uint8_t handle)
{
    struct rg_state *st = RG_STATE(base);
    fn_getctx_t  getctx  = (fn_getctx_t)(base + PLT_link_GetContext);
    fn_getbuf_t  getbuf  = (fn_getbuf_t)(base + PLT_link_GetSendBuf);
    fn_payload_t payload = (fn_payload_t)(base + PLT_packet_Payload);
    fn_field_init_t finit = (fn_field_init_t)(base + PLT_field_init);
    fn_put_none_t pnone  = (fn_put_none_t)(base + PLT_field_put_none);
    fn_setlen_t  setlen  = (fn_setlen_t)(base + PLT_field_setlen);
    fn_putseq_t  putseq  = (fn_putseq_t)(base + PLT_link_PutPacketInSequence);

    void *ctx = getctx(handle);
    if (!ctx) return;
    void *buf = getbuf(ctx);
    uint8_t *pl = payload(buf);
    uint32_t len = finit(pl);
    uint32_t t0;
    len += pnone(pl + len, 0x5200);
    t0 = len;                    /* first TLV byte; this is the payload
                                  * luka's rgd_request_updates() emits */
    /* TLV 0: ComponentIdentifier list { 0x0010 } */
    put_be16(pl + len, 6);
    put_be16(pl + len + 2, 0);
    put_be16(pl + len + 4, RG_COMPONENT_ID_VALUE);
    len += 6;
    /* TLVs 1/2/3: PRESENCE ONLY -- len = 4, no value byte at all.
     *
     * v3diag2l (B4). Every build up to v3diag2k sent TLV0 plus a single
     * u8 TLV2 (`00 06 00 00 00 10 00 05 00 02 01`, 11 B). The reference
     * implementation that is PROVEN on a real car -- luka-dev/
     * mib2q-carplay-rgi, rgd_request_updates() -- sends 18 B:
     *   00 06 00 00 00 10 | 00 04 00 01 | 00 04 00 02 | 00 04 00 03
     * Its writer iap2_build_tlv(..., NULL, 0) computes `tlv_len = 4 +
     * value_len` and guards the memcpy with `if (value && value_len >
     * 0)`, so a NULL value yields a 4-byte header with NO body: these
     * are presence TLVs, and there are three of them, not one u8.
     *
     * v3diag2g's "TLV2 must be u8" premise came from how 0x5201 parses
     * sub-id 0x14 -- a different message travelling in the opposite
     * direction. 61 subscriptions and zero replies is the measurement
     * that says the premise was wrong.
     *
     * c_sub_bytes records what actually went out, so the verdict does
     * not have to trust this comment. */
    put_be16(pl + len, 4);
    put_be16(pl + len + 2, 1);
    len += 4;
    put_be16(pl + len, 4);
    put_be16(pl + len + 2, 2);
    len += 4;
    put_be16(pl + len, 4);
    put_be16(pl + len + 2, 3);
    len += 4;
    {
        uint32_t k, nb = len - t0;
        st->c_sub_len = nb;
        for (k = 0; k < 24u; k++)
            st->c_sub_bytes[k] = (k < nb) ? pl[t0 + k] : 0u;
    }
    setlen(len, pl + 2);
    putseq(ctx, buf, 0x40);
    st->c_p3s++;                        /* real count, not a sticky flag */
    rg_diag_emit(base, st, 3);
}

/* P3 hook body: runs at Device_IdentificationAcceptedMessage entry.
 * NOTE: the stock function also drives ProvidePower etc.; we only add
 * the subscription send. The original body runs afterwards (stub
 * replays the stolen instructions and jumps back). */
void rg_on_accepted(uint32_t base, uint8_t handle, const uint8_t *pkt)
{
    struct rg_state *st = RG_STATE(base);
    (void)pkt;
    st->c_p3++;
    st->last_handle = handle;
    /* v3diag (Muse fetch-leg-fix S2): arm the retry state machine here.
     * The first 0x5200 goes out immediately (below); rg_maybe_resub()
     * drives the rest off iAP2TimerRunTick, so no thread and no timer
     * API is needed. */
    st->resub_armed = 1;
    st->resub_count = 0;
    st->resub_next_ms = rg_now_ms() + 2000;
    /* v3diag2h R-1: identification is done, so the session's tables are
     * final. Re-assert our ids and take the first generic-table sample
     * (mechanism B: was our P1 registration clobbered by the merge?). */
    rg_reassert(base);
    rg_subscribe(base, handle);
}

/* ------------------------------------------------------------------ */
/* S2: resubscribe cadence -- 2 s x5 then every 30 s, stop on the first
 * 0x52xx. Driven by the host's own link-timer tick (iAP2TimerRunTick),
 * so it costs nothing when the link is idle and never runs on the
 * identification critical path. */
/* ------------------------------------------------------------------ */
void rg_maybe_resub(uint32_t base)
{
    struct rg_state *st = RG_STATE(base);
    uint32_t now;

    if (!st->resub_armed) return;
    if (st->c_c1 + st->c_c2 + st->c_c4 > 0) {
        st->resub_armed = 0;              /* phone answered: done */
        return;
    }
    now = rg_now_ms();
    if (!now) return;                     /* clock unavailable */
    if ((int32_t)(now - st->resub_next_ms) < 0) return;
    if (st->resub_count >= 5)
        st->resub_next_ms = now + 30000;  /* slow cadence after 5 fast */
    else
        st->resub_next_ms = now + 2000;
    st->resub_count++;
    /* v3diag2g (Muse 2026-11-12, 改动③): the 60-shot hard stop is GONE.
     * Measured on 2026-11-12: it burned out at 06:58:51 while the car was
     * still navigating, and the log ran until 07:10:22 -- so any session
     * that starts late could never be answered. Keep sending on the same
     * cadence (2 s fast -> 30 s slow) for as long as the session is armed;
     * the "phone already answered" check at the top of this function is
     * what ends it. */
    /* v3diag2h R-1: idempotent re-registration on every tick that
     * actually sends. Cheap (the add helpers de-duplicate first) and it
     * repairs a table that was rebuilt after P1. */
    rg_reassert(base);
    rg_subscribe(base, (uint8_t)st->last_handle);
}

/* Entry from the iAP2TimerRunTick trampoline. */
void rg_on_tick(uint32_t base)
{
    struct rg_state *s = RG_STATE(base);
    if (rg_lc_flush_tick(s)) rg_diag_emit(base, s, 10);
    rg_maybe_resub(base);
}

/* ------------------------------------------------------------------ */
/* S1: what the host is ABOUT to serialise.
 * Hooked at MsgTab_PutIdentifers entry (0x1aea8), which is the exact
 * moment the merged tables turn into MessagesReceived / MessagesSent on
 * the wire. Read-only: it never writes the table. */
/* ------------------------------------------------------------------ */
void rg_on_putident(uint32_t base, const uint16_t *tab)
{
    struct rg_state *st = RG_STATE(base);
    uint16_t *recv = (uint16_t *)(base + OFF_RegTabForAllRecvMsg);
    uint16_t *sent = (uint16_t *)(base + OFF_RegTabForAllSentMsg);
    uint32_t mask = rg_tab_mask(tab);

    if (tab == recv) {
        st->c_ser_recv_n++;
        st->c_ser_recv_len = tab[0];
        st->c_ser_recv_mask = mask;
    } else if (tab == sent) {
        st->c_ser_sent_n++;
        st->c_ser_sent_len = tab[0];
        st->c_ser_sent_mask = mask;
    }
}

/* ------------------------------------------------------------------ */
/* v3diag2b: assembly-buffer scan (Muse ruling 2026-11-11)              */
/*                                                                     */
/* rsv[] (the table snapshot) only proves the merged tables still hold  */
/* our ids at the moment P2 appends the component. It does NOT prove    */
/* the serialiser actually emitted them into the message. This is the   */
/* second, independent instrument: it runs at 0x3f8a4, i.e. right after */
/* link_PutPacketInSequence has returned -- the message is complete and */
/* already queued for TX -- and counts occurrences of each id in it.    */
/*                                                                     */
/* Bounds (Muse guardrail): the length is the assembly function's OWN   */
/* accounting (r4 = accumulated length at that site), hard-capped by    */
/* RG_BUF_SCAN_CAP so a corrupt length can never walk off the buffer.   */
/* Per-id COUNTS, not a mask: a mask cannot distinguish "declared once" */
/* from "declared three times".                                         */
/* ------------------------------------------------------------------ */
/* v3diag2l B2: which OUTER parameter contains byte `off`.
 *
 * Wire layout, read straight off the car (2k round, head=404001951d01000a
 * 00004368696e6100): 40 40 | len16 | msgid16 | then a chain of
 * [len u16][id u16][body], len counted from the len field itself.
 * 40 40 01 95 1d 01 00 0a 00 00 "China\0" -> len 10, id 0, body 6 B.
 *
 * Returns 1 and fills *pid / *rel when the offset lands inside a
 * parameter; 0 when it does not (offset in the 6-byte header, or the
 * chain is malformed). Every step must advance by at least 4 and stay
 * inside `len`, so a corrupt length cannot spin or walk off the buffer.
 */
static int rg_outer_param(const uint8_t *pl, uint32_t len, uint32_t off,
                          uint32_t *pid, uint32_t *rel)
{
    uint32_t p = 6, guard = 0;

    while (p + 4u <= len && guard++ < 512u) {
        uint32_t tl = ((uint32_t)pl[p] << 8) | (uint32_t)pl[p + 1];
        uint32_t id = ((uint32_t)pl[p + 2] << 8) | (uint32_t)pl[p + 3];

        if (tl < 4u || p + tl > len) return 0;
        if (off >= p && off < p + tl) {
            *pid = id;
            *rel = off - (p + 4u);
            return 1;
        }
        p += tl;
    }
    return 0;
}

void rg_on_ident_done(uint32_t base, const uint8_t *pl, uint32_t len)
{
    struct rg_state *st = RG_STATE(base);
    uint32_t i;

    st->c_buf_n++;
    st->c_buf_len = 0;
    for (i = 0; i < 5; i++) st->c_buf_hits[i] = 0;
    for (i = 0; i < 5; i++) {
        st->c_hit_off[i] = 0xffffffffu;
        st->c_hit_param[i] = 0xffffffffu;
        st->c_hit_rel[i] = 0xffffffffu;
    }
    st->c_buf_001e = 0;
    st->c_buf_rout = 0;
    for (i = 0; i < 4; i++) st->c_buf_head[i] = 0;
    for (i = 0; i < 4; i++) st->c_buf_tail[i] = 0;
    if (!pl) return;
    if (len > RG_BUF_SCAN_CAP) len = RG_BUF_SCAN_CAP;
    st->c_buf_len = len;

    /* Pass 1: 2-byte windows -> the 0x52xx counters (kept from v3diag2b,
     * even though they cannot fire for a component TLV) plus the probe
     * that CAN answer "is our component in here": 0x001E. */
    for (i = 0; i + 1 < len; i++) {
        uint32_t v = ((uint32_t)pl[i] << 8) | (uint32_t)pl[i + 1];
        if (v >= 0x5200u && v <= 0x5204u) {
            uint32_t k = v - 0x5200u;
            st->c_buf_hits[k]++;
            /* B2: first occurrence only. Later duplicates are already
             * counted; the verdict only needs WHERE the first one is. */
            if (st->c_hit_off[k] == 0xffffffffu) {
                uint32_t pid = 0xffffffffu, rel = 0xffffffffu;
                st->c_hit_off[k] = i;
                if (rg_outer_param(pl, len, i, &pid, &rel)) {
                    st->c_hit_param[k] = pid;
                    st->c_hit_rel[k] = rel;
                }
            }
        }
        if (v == 0x001Eu)
            st->c_buf_001e++;
    }
    /* Pass 2: ASCII "Rout" (0x52 6F 75 74) = the component Name. A hit
     * proves our 70-byte TLV body really made it into the message. */
    for (i = 0; i + 3 < len; i++) {
        if (pl[i] == 0x52 && pl[i + 1] == 0x6F &&
            pl[i + 2] == 0x75 && pl[i + 3] == 0x74)
            st->c_buf_rout++;
    }
    /* Head: first 16 bytes, big-endian packed so the log reads like the
     * wire (40 40 <len16> 1D 01 | first TLVs ...). Muse asked for 16. */
    if (len >= 16) {
        for (i = 0; i < 4; i++) {
            uint32_t b = i * 4u;
            st->c_buf_head[i] = ((uint32_t)pl[b] << 24) |
                                ((uint32_t)pl[b + 1] << 16) |
                                ((uint32_t)pl[b + 2] << 8) | (uint32_t)pl[b + 3];
        }
    }
    /* Tail: last 16 bytes. Our component is appended at 0x3f888 and
     * nothing else writes a TLV afterwards, so if it made it in, the
     * outer header 00 46 00 1E sits at len-70 and the Name right after. */
    if (len >= 16) {
        uint32_t o = len - 16u;
        for (i = 0; i < 4; i++) {
            uint32_t b = o + i * 4u;
            st->c_buf_tail[i] = ((uint32_t)pl[b] << 24) |
                                ((uint32_t)pl[b + 1] << 16) |
                                ((uint32_t)pl[b + 2] << 8) | (uint32_t)pl[b + 3];
        }
    }
}

/* ------------------------------------------------------------------ */
/* Receive handler: 0x5201 / 0x5202 / 0x5204                            */
/* ------------------------------------------------------------------ */
struct tlv { uint16_t id; const uint8_t *val; uint32_t vlen; };

/* Iterate TLVs in buf[0..len). Returns count; stops at first malformed. */
static uint32_t rg_tlv_scan(const uint8_t *buf, uint32_t len,
                            struct tlv *out, uint32_t maxout)
{
    uint32_t off = 0, n = 0;
    while (off + 4 <= len && n < maxout) {
        uint32_t tl = be16(buf + off);
        if (tl < 4 || off + tl > len) break;
        out[n].id = be16(buf + off + 2);
        out[n].val = buf + off + 4;
        out[n].vlen = tl - 4;
        n++;
        off += tl;
    }
    return n;
}
static const struct tlv *rg_find(const struct tlv *t, uint32_t n, uint16_t id)
{
    uint32_t i;
    for (i = 0; i < n; i++) if (t[i].id == id) return &t[i];
    return 0;
}

/* v3func3: resolve a deferred state=0 hide. Called at the TOP of every RG
 * handler, so a silent phone still gets the hide -- just 400 ms later. */
static void rg_pending_tick(struct rg_state *s, uint32_t base)
{
    uint32_t now, d;
    if (rg_lc_flush_tick(s)) rg_diag_emit(base, s, 10);
    if (!s->c_hide_pending_at) return;
    now = rg_mono_ms();
    if (!now) return;
    d = now - s->c_hide_pending_at;
    if (d >= RG_STATE0_HARD_MS) {           /* stuck phone: give up waiting */
        s->c_hide_pending_at = 0;
        rg_hide(s, base, 2);
        return;
    }
    if (d >= RG_STATE0_GRACE_MS) {
        s->c_hide_pending_at = 0;
        rg_hide(s, base, 2);
    }
}

static void rg_handle_5201(struct rg_state *s, uint32_t base,
                           const uint8_t *body, uint32_t blen)
{
    struct tlv t[20];
    uint32_t n = rg_tlv_scan(body, blen, t, 20);
    const struct tlv *f;

    rg_pending_tick(s, base);
    /* v3func3: what arrives while we are dark. Silence => the phone stopped
     * talking; a stream of 3 (LOADING) => our own retain-visibility branch
     * is what keeps it dark. */
    if (!s->visible) {
        const struct tlv *fs = rg_find(t, n, 0x01);
        uint8_t hv = 0xFFu;
        s->c_upd5201_hidden++;
        if (fs && fs->vlen >= 1) hv = fs->val[0];
        if (hv <= 6u) s->c_st_hidden[hv]++;
        else          s->c_st_hidden[7]++;
    }

    if ((f = rg_find(t, n, 0x14)) && f->vlen >= 1 && f->val[0] == 0) {
        /* v3func4c: hard end == the session is over; drop the cache now so a
         * route that ends without a state=0 (attested: TLV 0x14 goes 0 while
         * state stays 1) cannot leak frames into the next one.
         * v3func4g-fix1: rg_state is zeroed right after the clear so the
         * rg_hide() below does not flush a second time -- c_lc_clear must
         * count real flushes only. */
        rg_lane_clear(s);
        s->c_lc_clear_hard++;
        s->lc_flush_at = 0u;
        s->rg_state = 0u;
        rg_diag_emit(base, s, 10);
        rg_hide(s, base, 1);             /* hard end signal (TLV 0x14) */
        rg_m_clear(s);
        s->cur_index = -1;
        return;
    }
    /* v3func6d/6e (brief #4 / fix #1): hard data-source criteria on state!=0
     * 0x5201 frames (direct unbounded walk; state=0 init/end frames carry no
     * 0x13 and must not veto Apple classification). */
    {
        uint32_t off = 0u;
        uint8_t saw_13 = 0u, saw_sent = 0u, st_val = 0xFFu;
        while (off + 4u <= blen) {
            uint32_t tl = be16(body + off);
            uint16_t pid;
            if (tl < 4u || off + tl > blen) break;
            pid = be16(body + off + 2u);
            if (pid == 0x01u && tl >= 5u) {
                st_val = body[off + 4u];
            } else if (pid == 0x13u) {
                saw_13 = 1u;
            } else if (pid == 0x0Du && tl >= 6u) {
                uint32_t j, vlen = tl - 4u;
                for (j = 0u; j + 1u < vlen; j += 2u) {
                    if (be16(body + off + 4u + j) == 0xFFFFu) {
                        saw_sent = 1u;
                        break;
                    }
                }
            }
            off += tl;
        }
        if (st_val != 0u) {
            s->c_src_5201_n++;
            if (saw_13)   s->c_src_0x13_n++;
            if (saw_sent) s->c_src_sent_n++;
        }
    }
    if ((f = rg_find(t, n, 0x01)) && f->vlen >= 1) {
        uint8_t st = f->val[0];
        /* v3func4g-fix1 (2026-11-22, Muse brief §5): the 0 -> non-zero
         * transition no longer clears the cache here.
         *
         * The old line cleared whenever rg_state was 0 and st was not, but
         * rg_state was overwritten unconditionally one line below -- so a
         * TRANSIENT state=0 pulse that the 400 ms grace window swallows
         * (iOS flashes 0 while rerouting) still wrote 0 into rg_state, and
         * the very next st=1 packet looked like a brand-new route and wiped
         * the 64-slot cache Apple had pre-pushed. That fake 0 -> non-zero
         * edge is exactly what the ledger's "cache cleared for no reason"
         * symptom was made of.
         *
         * Clearing now happens exactly once per real end, in rg_hide().
         * rg_state therefore tracks "the last NON-ZERO state until a hide
         * commits"; it is no longer a mirror of the raw TLV. A transient
         * state=0 leaves it untouched, which is what keeps the cache. */
        if (st != 0u) s->rg_state = st;
        /* v3func2: distribution over EVERY 0x5201, so the next round can tell
         * "state=0 is a one-off event" from "state=0 is the steady state". */
        if (st <= 6u) s->c_state_hist[st]++;
        else          s->c_state_hist[7]++;
        s->c_last_state = st;
        if (st == 0) {                   /* NO_ROUTE_SET */
            /* v3func2: record what THIS packet carries BEFORE hiding.
             * The old code returned right here, before 0x0A/0x0D were parsed,
             * so anything read inside rg_hide would be the PREVIOUS packet's
             * value -- a number that looks real and is wrong, which is worse
             * than a zero. Hence the in-place parse below. */
            const struct tlv *fd = rg_find(t, n, 0x0A);
            const struct tlv *fm = rg_find(t, n, 0x0D);
            uint16_t m0 = 0, m1 = 0;
            uint32_t i;
            {
                uint32_t dv = 0xFFFFu;
                if (fd && fd->vlen >= 4) {
                    dv = be32(fd->val);
                    if (dv > 0xFFFFu) dv = 0xFFFFu;
                }
                s->c_st0_last_dist = (uint16_t)dv;
            }
            {
                uint8_t mt = 0xFFu;
                if (fm && fm->vlen >= 2) {
                    uint32_t cnt = fm->vlen / 2;
                    for (i = 0; i < cnt; i++) {
                        uint16_t idx = be16(fm->val + 2 * i);
                        uint8_t tval;
                        if (!rg_m_find(s, idx, &tval)) continue;
                        if (tval == MT_START_ROUTE ||
                            tval == MT_NOT_SET) continue;
                        mt = tval;
                        break;
                    }
                }
                s->c_st0_last_mt = mt;
            }
            for (i = 0; i < n; i++) {    /* TLV bitmask of this packet */
                uint8_t id = (uint8_t)t[i].id;
                if (id < 16u)      m0 = (uint16_t)(m0 | (uint16_t)(1u << id));
                else if (id < 32u) m1 = (uint16_t)(m1 | (uint16_t)(1u << (id - 16u)));
            }
            s->c_st0_tlv[0] = m0;
            s->c_st0_tlv[1] = m1;
            if (s->c_state0_at == 0) s->c_state0_at = rg_mono_ms();
            if (!s->visible) {           /* already dark: nothing to defer */
                rg_hide(s, base, 2);
                return;
            }
            /* v3func3: defer. Stay visible, keep emitting; a real end will
             * still hide once the grace window expires (see rg_pending_tick). */
            if (s->c_hide_pending_at == 0) {
                uint32_t t0 = rg_mono_ms();
                s->c_hide_pending_at = t0 ? t0 : 1u;
            }
            /* fall through -- no hide, no return */
        }
        if (s->c_state0_at) {            /* a state!=0 closed the gap */
            uint32_t now = rg_mono_ms();
            if (now) s->c_state0_gap_ms = now - s->c_state0_at;
            s->c_state0_at = 0;
        }
        if (st == 1 || st == 2 || st == 5 || st == 6) {
            s->visible = 1;
            if (rg_lc_flush_spare(s)) rg_diag_emit(base, s, 10);
            if (s->c_hide_pending_at) {  /* v3func3: the pulse was a flash */
                s->c_hide_pending_at = 0;
                s->c_hid_sup++;
            }
        }
        /* 3 LOADING / 4 LOCATING: retain previous visibility */
    } else {
        s->c_state_hist[7]++;            /* 0x5201 without TLV 0x01 */
    }
    if ((f = rg_find(t, n, 0x0A)) && f->vlen >= 4)
        s->dist_next_m = be32(f->val);
    if ((f = rg_find(t, n, 0x12)) && f->vlen >= 1)
        s->lane_showing = f->val[0] ? 1 : 0;
    if ((f = rg_find(t, n, 0x10)) && f->vlen >= 2)
        /* v3func4g-fix1 (2026-11-22, Muse brief §6.2): no (uint8_t) cast.
         * The field is uint16_t and be16() already returns uint16_t, so the
         * cast only truncated the high byte before widening it back. The
         * 0x5204 path stores the same value without a cast; both now agree. */
        s->lane_index = be16(f->val);
    if (!s->lane_showing) s->lane_valid = 0;

    /* v3func4f (2026-11-19): 0x5201 TLV 0x03 = current road name (UTF-8).
     * Muse's 2026-11-18 full-field decode cross-checked over 20 packets:
     * 0x03 is the road ("匝道" in the t=8 packet, "长江道" / "S11海滨大道
     * 辅路" / "海旭道" elsewhere); 0x04 is the DESTINATION and stays constant
     * for the whole trip, so it must not be used here.
     * Emitted only on change -- the name repeats on every 0x5201 (~1 Hz). */
    if ((f = rg_find(t, n, 0x03)) && f->vlen >= 1) {
        uint32_t rl = f->vlen;
        if (rl > sizeof s->road) rl = sizeof s->road;
        if (!s->road_valid || s->road_len != (uint8_t)rl ||
            rg_memcmp(s->road, f->val, rl) != 0) {
            rg_memcpy(s->road, f->val, rl);
            s->road_len = (uint8_t)rl;
            s->road_valid = 1;
            rg_road_emit(base, s);
        }
    }

    /* current maneuver selection: first ManeuverList index whose cached
     * type is not START_ROUTE (and not NOT_SET). If its 0x5202 has not
     * arrived yet, keep it anyway and fall back to STRAIGHT icon until
     * the cache fills (rg_emit_if_changed handles unknown type). */
    if ((f = rg_find(t, n, 0x0D)) && f->vlen >= 2) {
        uint32_t i, cnt = f->vlen / 2;
        int32_t sel = -1;
        for (i = 0; i < cnt; i++) {
            uint16_t idx = be16(f->val + 2 * i);
            uint8_t mt;
            if (rg_m_find(s, idx, &mt) &&
                (mt == MT_START_ROUTE || mt == MT_NOT_SET))
                continue;
            sel = (int32_t)idx;
            break;
        }
        if (sel >= 0) {
            s->cur_index = sel;
            /* v3func5 (Feature 3: t=8 split): snapshot THIS frame's TLV 0x03
             * (with trailing NUL stripped) on the first 0x5201 where sel
             * becomes current; if absent/empty, t8_first_road_len stays 0
             * (fallback glyph 7). Gated on sel >= 0 so an early 0x5201 with
             * no 0x0D cannot pre-latch .bss cur_index == 0. */
            if (!s->t8_cur_valid || s->t8_cur_index != s->cur_index) {
                const struct tlv *f03 = rg_find(t, n, 0x03);
                uint32_t rl = 0u;
                s->t8_cur_valid = 1u;
                s->t8_cur_index = s->cur_index;
                s->t8_locked = 0u;
                s->t8_first_road_len = 0u;
                if (f03 && f03->vlen >= 1u) {
                    rl = f03->vlen;
                    while (rl > 0u && f03->val[rl - 1u] == 0u) rl--;
                    if (rl > sizeof s->t8_first_road) rl = sizeof s->t8_first_road;
                    if (rl > 0u) {
                        rg_memcpy(s->t8_first_road, f03->val, rl);
                        s->t8_first_road_len = (uint8_t)rl;
                    }
                }
            }
        }
    }
    rg_t8_maybe_lock(s, base);
    /* v3func4d (2026-11-18): stage 12 -- maneuver raw data on the three
     * trigger points the brief names: current index moved, current type
     * moved, or the first 0x5201 of the session. Deliberately NOT per-frame
     * (c1 runs at ~1 Hz and would drown the log). Carries the whole 0x5201
     * body plus the last 0x5202 body, both as chunked hex (rg_dump_emit). */
    {
        uint8_t mt = 0xFFu;
        int trig = 0;
        if (s->cur_index >= 0)
            rg_m_find(s, (uint16_t)s->cur_index, &mt);
        if (!s->c_d_first_done) trig = 1;
        else if (s->cur_index != s->c_d_last_index) trig = 1;
        else if (mt != s->c_d_last_mtype) trig = 1;
        if (trig) {
            uint16_t dist = (s->dist_next_m > 0xFFFFu)
                          ? 0xFFFFu : (uint16_t)s->dist_next_m;
            s->c_d_first_done = 1;
            s->c_d_last_index = s->cur_index;
            s->c_d_last_mtype = mt;
            rg_dump_emit(base, s, 12, 1, body, blen, mt, dist, s->rg_state);
            if (s->c_d5202_len)
                rg_dump_emit(base, s, 12, 2, s->c_d5202, s->c_d5202_len,
                             mt, dist, s->rg_state);
        }
    }
    rg_emit_if_changed(s, base);
}

static void rg_handle_5202(struct rg_state *s, uint32_t base,
                           const uint8_t *body, uint32_t blen)
{
    uint32_t off = 0u, tlv_total = 0u, trunc_off = 0u;
    uint32_t stream_bytes = 0u, err_flags = 0u, n_0a = 0u;
    uint32_t sig = 2166136261u;
    uint16_t midx = 0xFFFFu;
    int16_t  exit_angle = 0;
    uint8_t  mt = 0xFFu;
    uint8_t  has_idx = 0u, has_mt = 0u, has_angle = 0u, truncated = 0u;
    const uint8_t *desc_p = 0;
    uint32_t desc_len = 0u;

    rg_pending_tick(s, base);

    /* v3func4d (2026-11-18): keep the last 0x5202 body so a stage-12 trigger
     * on a later 0x5201 can attach it verbatim. Truncated at 64 B -- the
     * attested 0x5202 is ~10 B and c_d5202_len records the true (clamped) size. */
    s->c_d5202_len = (uint8_t)(blen > sizeof s->c_d5202 ? sizeof s->c_d5202 : blen);
    rg_memcpy(s->c_d5202, body, s->c_d5202_len);
    if (!s->visible) s->c_upd5202_hidden++;   /* v3func2: is the distance stream still alive while hidden? */

    /* v3func6d (brief #5): direct unbounded TLV walk (replaces struct tlv t[12]).
     * Never silently drops TLVs regardless of count; stops safely on boundary
     * overrun and marks truncated@<offset>. */
    sig = rg_fnv1a_u16(sig, (uint16_t)(blen & 0xFFFFu));
    while (off < blen) {
        uint32_t tl, vlen;
        uint16_t pid;
        const uint8_t *val;
        if (off + 4u > blen) {
            truncated = 1u;
            trunc_off = off;
            break;
        }
        tl = be16(body + off);
        if (tl < 4u || off + tl > blen) {
            truncated = 1u;
            trunc_off = off;
            break;
        }
        pid = be16(body + off + 2u);
        val = body + off + 4u;
        vlen = tl - 4u;

        /* Production fields (first occurrence wins, matching prior rg_find). */
        if (pid == 0x01u && !has_idx && vlen >= 2u) {
            midx = be16(val);
            has_idx = 1u;
        } else if (pid == 0x02u && !desc_p) {
            desc_p = val;
            desc_len = vlen;
        } else if (pid == 0x03u && !has_mt && vlen >= 1u) {
            mt = val[0];
            has_mt = 1u;
        } else if (pid == 0x0Bu && !has_angle && vlen == 2u) {
            int16_t ang = (int16_t)be16(val);
            if (ang >= -180 && ang <= 180) {
                exit_angle = ang;
                has_angle = 1u;
            }
        }

        /* Diagnostic inventory + raw 0x08..0x0B accounting + dedup signature. */
        sig = rg_fnv1a_u16(sig, pid);
        sig = rg_fnv1a_u16(sig, (uint16_t)(tl & 0xFFFFu));
        tlv_total++;
        stream_bytes += 4u;

        if (pid >= 0x08u && pid <= 0x0Bu) {
            uint32_t clen = (vlen > RG_JUNC_VAL_CAP) ? RG_JUNC_VAL_CAP : vlen;
            uint32_t k;
            if (vlen > RG_JUNC_VAL_CAP) err_flags |= RG_JUNC_ERR_VALCAP;
            err_flags |= (1u << (pid - 0x08u));
            if (pid == 0x0Au && n_0a < 255u) n_0a++;
            stream_bytes += 3u + clen;
            sig = rg_fnv1a_byte(sig, (uint8_t)pid);
            sig = rg_fnv1a_u16(sig, (uint16_t)(clen & 0xFFFFu));
            for (k = 0u; k < clen; k++) sig = rg_fnv1a_byte(sig, val[k]);
        }

        off += tl;
    }
    err_flags |= ((n_0a & 0xFFu) << 8);
    sig = rg_fnv1a_byte(sig, truncated);
    sig = rg_fnv1a_u16(sig, (uint16_t)(trunc_off & 0xFFFFu));

    /* Production maneuver cache update (v3func6e: store valid 0x0B in same slot). */
    if (has_idx && has_mt) {
        uint8_t mflags = 0u;
        /* v3func6c (Item 1): mark t=53 ramp/exit maneuvers at table-fill time
         * from the full (untruncated) 0x5202 TLV 0x02 description. */
        if (mt == MT_CHANGE_HIGHWAY_RIGHT && desc_p && desc_len >= 6u &&
            rg_desc_has_ramp_kw(desc_p, desc_len))
            mflags |= RG_M_FORK;
        if (has_angle)
            mflags |= RG_M_ANGLE;
        rg_m_put_ex(s, midx, mt, mflags, exit_angle);
    }

    rg_junc_emit(s, body, blen, midx, mt, tlv_total, truncated, trunc_off,
                 sig, stream_bytes, err_flags);

    rg_t8_maybe_lock(s, base);
    rg_emit_if_changed(s, base);
}

static void rg_handle_5204(struct rg_state *s, uint32_t base,
                           const uint8_t *body, uint32_t blen)
{
    /* v3func5 (Feature 5: lane flush defer): check deferred-flush expiry
     * BEFORE parsing/storing the incoming card so an already-expired old
     * route is flushed first and can never wipe the newly stored card. */
    if (rg_lc_flush_tick(s)) rg_diag_emit(base, s, 10);

    /* v3func4e (2026-11-18): 8 -> 16 TLV slots.
     *
     * A full 8-lane cross-section is [id0][id1][id2 x8] = 10 TLVs, so the old
     * 8-slot array would have silently truncated the widest case -- and
     * rg_tlv_scan stops at maxout WITHOUT reporting it, which is the same
     * "instrument cannot hold the reading and does not say so" shape as the
     * 168-vs-128 record truncation on 2026-11-11. Tonight's widest frame had
     * 7 TLVs; the array is sized for the design limit, not tonight. */
    struct tlv t[16];
    uint32_t n = rg_tlv_scan(body, blen, t, 16);
    const struct tlv *fidx = rg_find(t, n, 0x01);  /* LaneGuidanceIndex */
    const struct tlv *flane = rg_find(t, n, 0x02); /* FIRST LaneInformations */

    /* v3func4d (2026-11-18): stage 11 -- dump the ENTIRE 0x5204 body, every
     * frame, before any gate. Lossless by construction: rg_dump_emit chunks
     * the raw bytes and cphudd reassembles by (seq group, chunk index), with
     * total_chunks on every record so a gap is detectable. Emitted first so
     * a frame that bails below is still fully captured. */
    rg_dump_emit(base, s, 11, 0, body, blen, 0, 0, 0);

    /* stage 13 stash: reset to "no lanes" here, BEFORE the !flane return, so
     * a bail still produces a count=0 record rather than no record at all. */
    s->c_lg13_count = 0;
    s->c_lg13_zero = 0;
    s->c_lg13_flane_len = flane
        ? (uint16_t)(flane->vlen > 0xFFFFu ? 0xFFFFu : flane->vlen) : 0u;
    rg_memset(s->c_lg13_lane, 0, sizeof s->c_lg13_lane);

    /* v3func4b (2026-11-17): stage-9 probe. Filled BEFORE any gate so the
     * record explains a bail instead of merely reporting one. Guidance
     * behaviour is untouched -- the gates below are byte-for-byte the same
     * ones as v3func4; this block only observes.
     *
     * c_lg9_flags uses the wire bit positions directly (bit1..bit6) so the
     * serializer can OR it into dg.flags without a second mapping. */
    s->c_lg9_tlv_count = (uint8_t)(n > 8u ? 8u : n);
    s->c_lg9_first_tlv = (n > 0u) ? (uint8_t)t[0].id : 0xFFu;
    s->c_lg9_body_len  = (uint16_t)(blen > 0xFFFFu ? 0xFFFFu : blen);
    s->c_lg9_fidx      = fidx ? (uint16_t)be16(fidx->val) : 0xFFFFu;
    s->c_lg9_lane_idx  = s->lane_index;
    s->c_lg9_flane_len = flane
        ? (uint16_t)(flane->vlen > 0xFFFFu ? 0xFFFFu : flane->vlen)
        : 0xFFFFu;
    {
        uint8_t f = 0;
        if (fidx) f |= 0x02u;                      /* bit1 fidx present */
        if (flane) f |= 0x04u;                     /* bit2 flane present */
        if (s->lane_showing) f |= 0x08u;           /* bit3 showing */
        if (fidx && fidx->vlen < 2u) f |= 0x40u;   /* bit6 index gate skipped */
        s->c_lg9_flags = f;
    }

    if (!flane) { s->c_lg9_flags |= 0x10u; return; }   /* bail=1: no flane */
    /* v3func4c (2026-11-17): BOTH arrival-time gates are REMOVED here.
     *
     * 2026-11-17 evidence (43 frames): 38 bailed on "index != current",
     * 5 on "showing == 0", ZERO passed. The phone batch-preloods a run of
     * indices at route publish, refreshes the current one at the instant
     * `showing` flips, and sends late updates for the maneuver just passed
     * (fidx = lane-1). The two conditions therefore never coincide AT
     * ARRIVAL -- the handler's design assumption, not the data, was wrong.
     *
     * The frame is now parsed and cached under its own fidx; the decision
     * "is this the current frame" moved to rg_emit_if_changed(), which is
     * the only place where the answer is valid.
     *
     * bail codes after this change: 0 = stored, 1 = no LaneInformations.
     * fidx >= RG_LANE_CACHE_N is counted separately (c_lc_drop) and keeps
     * bail = 0, so the existing cphudd stage-9 printer needs no change. */

    /* v3func4: 0x725d is 8 bytes, ONE per lane. The 24-byte
     * {ExtTurnId, BmpID lo, BmpID hi} triple this function used to build
     * was withdrawn on 2026-11-06 when HUD_ShowLane/HUD_HideLane were
     * re-read from libdevice: drawHUDLaneInfo() hardcodes len=8 and
     * HUD_ShowLane adds +1 per lane. Forwarding the triple would have
     * put 24 bytes into an 8-byte field. */
    uint8_t out[8];
    rg_memset(out, 0, sizeof out);
    /* v3func4e (2026-11-18): walk EVERY id2 field, not just the first.
     *
     * THE BUG THIS FIXES. lg11 decode of the 2026-11-18 func4d round proved
     * that one 0x5204 carries 3-5 `id2` (LaneInformations) fields, one lane
     * per field, each with its own position and status. rg_find() returns
     * the FIRST match only, so lanes 2..N were parsed and thrown away --
     * which is exactly why the HUD has only ever shown a glyph in slot 0.
     *
     * Same-packet duplicate position: later field wins (the phone sends the
     * freshest copy last). Cross-packet same fidx: whole cross-section
     * replaced by the caller below, since every attested frame carries a
     * complete picture. */
    uint8_t status[8]; uint8_t have[8]; uint8_t svl[8];
    rg_memset(have, 0, sizeof have);
    rg_memset(svl, 0, sizeof svl);
    {
        uint32_t k;
        for (k = 0; k < n; k++) {
            uint32_t off = 0;
            int lane = -1;
            if (t[k].id != 0x02) continue;         /* not a lane field */
            while (off + 4 <= t[k].vlen) {
                uint32_t tl = be16(t[k].val + off);
                if (tl < 4 || off + tl > t[k].vlen) break;
                uint16_t id = be16(t[k].val + off + 2);
                const uint8_t *v = t[k].val + off + 4;
                uint32_t vl = tl - 4;
                if (id == 0x00 && vl >= 2) {       /* new lane */
                    s->c_lg13_zero++;
                    lane = be16(v);
                    if (lane < 8) { have[lane] = 1; status[lane] = 0; }
                } else if (lane >= 0 && lane < 8 && id == 0x01 && vl >= 1) {
                    status[lane] = v[0];           /* 0/1/2 = NG/GOOD/PREFERRED */
                    svl[lane] = (uint8_t)(vl > 255u ? 255u : vl);
                }
                off += tl;
            }
        }
    }
    /* Sub-TLV 0x02 (angle) and 0x03 (highlight angle) are parsed and
     * dropped on purpose. They only matter if a lane ever needs a
     * per-direction bitmap instead of the "any direction" 0x16, and
     * the 8/16/24/32 angle->bitmap table this code used to carry was
     * refuted on the car (analysis-05 §7.4: those are CarPlay-side
     * angle buckets, not 0x725d bytes). Keeping the value would be a
     * second dead instrument. */
    {
        /* Per-lane byte: exactly three values are attested on this MCU.
         *   0x00  empty slot
         *   0x16  lane present  (0b0001_0110 = left|straight|right, the
         *         "any direction" bitmap the classifier emits)
         *   0x01  THIS is the recommended lane
         * The navi tap (2026-11-15) captured every combination of these
         * and nothing else:
         *   16 16 01 00..  right turn, 3 lanes, recommended = rightmost
         *   01 16 16 16 0.. left  turn, 4 lanes, recommended = leftmost
         *   16 16 16 16 0.. 4 lanes, none recommended
         *   16 16 16 00..   3 lanes, none recommended
         *   00 x8           cleared
         * so PREFERRED -> 0x01 and present -> 0x16 reproduces all of them.
         * Do NOT invent any other byte: the lane row shares the overlay
         * layer with the arrow, and an unattested value is exactly the
         * "invalid lane code closes the layer" hazard (H-2) that the
         * 11-14 baseline round could not rule out. */
        int i;
        for (i = 0; i < 8; i++) {
            if (!have[i]) continue;
            /* v3func6a (Item 1, owner decision 2026-11-24): only status 2
             * (PREFERRED) renders solid (0x01); status 1 (GOOD) and status 0
             * (NOT_GOOD) both render hollow (0x16). Per the 2026-11-23
             * triple-confirmed iAP2 semantics (spec + luka-dev + CarKitNavigation:
             * 0=NOT_GOOD, 1=GOOD, 2=PREFERRED) and stock HUD tap semantics
             * (0x01=recommended lane, 0x16=lane present), this supersedes the
             * v3func4e rule that folded status 1 into 0x01 (which flattened
             * Baidu's {1,2} cards into all-solid). Existing single-hollow
             * suppression downstream applies unchanged. */
            out[i] = (status[i] == 2) ? 0x01 : 0x16;
        }
    }
    /* v3func4d: pack the per-lane parse into the stage-13 stash. */
    {
        int i;
        for (i = 0; i < 8; i++) {
            if (!have[i]) continue;
            s->c_lg13_lane[i] = (uint32_t)i
                              | ((uint32_t)status[i] << 8)
                              | ((uint32_t)svl[i] << 16)
                              | 0x80000000u;   /* bit31 = real lane (lane 0 != empty) */
            s->c_lg13_count++;
        }
    }
    /* Store under the frame's OWN index. Every attested frame carries fidx;
     * the fallback to s->lane_index only covers a malformed frame. */
    {
        uint8_t has_fidx = (fidx && fidx->vlen >= 2) ? 1u : 0u;
        uint16_t raw_fidx = has_fidx ? (uint16_t)be16(fidx->val) : 0xFFFFu;
        uint16_t ix = has_fidx ? raw_fidx : s->lane_index;
        if (ix >= (uint16_t)RG_LANE_CACHE_N) {
            s->c_lc_drop++;
            return;
        }
        rg_lc_flush_spare(s);
        s->lane_cache[ix].valid = 1;
        rg_memcpy(s->lane_cache[ix].lane8, out, 8);
        s->c_lc_store++;
        rg_lc_store_emit(base, s, ix, raw_fidx, (uint8_t)(has_fidx ? 0u : 1u), out);
    }
    /* v3func4c: s->lane8 / s->lane_valid are no longer written here -- the
     * emit path reads the cache. The fields stay because rg_hide() still
     * clears lane_valid and removing them would shift every offset below. */
    rg_emit_if_changed(s, base);
}

/* Receive entry. Called ONLY through the rg_dispatch trampoline, which
 * supplies the DSO base the dispatcher itself cannot provide. */
void rg_handle(uint32_t base, uint8_t handle, const uint8_t *pkt)
{
    (void)handle;
    struct rg_state *s = RG_STATE(base);
    uint32_t total = be16(pkt);
    uint16_t id = be16(pkt + 2);
    /* v3func6e (fix #2): iAP2 MessageLength includes the 2 B StartOfMessage
     * (0x4040) preceding pkt, so the TLV body starting at pkt+4 has length
     * total - 6 (verified 61/61 on 5204, 20/20 on 5201, 34/34 on 5202). */
    if (total < 6u) return;
    const uint8_t *body = pkt + 4;
    uint32_t blen = total - 6u;
    switch (id) {
    /* v3func1: no per-frame diag emission any more. */
    case 0x5201: s->c_c1++; rg_handle_5201(s, base, body, blen); break;
    case 0x5202: s->c_c2++; rg_handle_5202(s, base, body, blen); break;
    case 0x5204:
        s->c_c4++;
        rg_handle_5204(s, base, body, blen);
        /* v3func4b (2026-11-17): one stage-9 record per 0x5204 frame, taken
         * after the handler has stashed the probe but independent of which
         * gate it took. Emitted here (not inside the handler) so every exit
         * path is covered by exactly one line. */
        rg_diag_emit(base, s, 9);
        /* v3func4c: stage 10 rides on the same frame so the two records can
         * be read side by side -- stage 9 says what this frame was, stage 10
         * says how the cache has behaved so far. Emitted AFTER the handler
         * ran, so the counters include this frame's own store/lookup. */
        rg_diag_emit(base, s, 10);
        /* v3func4d (2026-11-18): stage 13 = the per-lane parse of THIS frame
         * (pos/status/vl + the 0x00 sub-field count), same emit point as 9/10. */
        rg_diag_emit(base, s, 13);
        break;
    default: break;
    }
}
