/*
 * rg_dump_test.c — host acceptance test for the stage-11/12 hex dump.
 *
 * WHY THIS FILE EXISTS (v3func4f, 2026-11-19)
 *   The func4f brief asks for a desktop test that proves the LG11/LG12 hex
 *   is byte-for-byte the input packet. That test could not run before this
 *   version: rg_dump_emit() sat inside `#ifndef RG_HOST_TEST`, so on the
 *   desktop the dump path did not exist at all. It is now compiled for both
 *   builds and rg_diag_send() has a host stub that captures the records.
 *
 * WHAT IT CHECKS
 *   1. one 63-byte chunk      -> 126 hex chars, equal to the input
 *   2. a 100-byte body        -> 2 chunks, reassembly equal to the input
 *   3. every emitted hex byte is an ASCII hex digit (this is the actual
 *      regression: the car wrote 0x84/0x99 instead of '0'/'9')
 *   4. chunk header fields (c1 index/total, c2 raw count, c4 source kind)
 *
 * Build:  python -m ziglang cc -I. -o rg_dump_test rg_dump_test.c
 *         (RG_HOST_TEST is defined below, before the include)
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#define RG_HOST_TEST 1
#include "iap2_rg_blob.c"

static int failures = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                   printf(__VA_ARGS__); printf("\n"); failures++; } \
    else { printf("ok: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* Reassemble every captured record into one hex string, in arrival order. */
static char g_hex[8192];
static int  g_hex_n;

static void collect(void)
{
    int i, k;
    g_hex_n = 0;
    for (i = 0; i < g_diag_capture_n; i++) {
        const struct rg_diag *d = &g_diag_capture[i];
        if (d->stage != 11u && d->stage != 12u) continue;
        const uint8_t *p1 = (const uint8_t *)d + 32;
        const uint8_t *p2 = (const uint8_t *)d + 104;
        uint32_t nhex = (uint32_t)d->c2 * 2u;
        for (k = 0; k < (int)nhex; k++)
            g_hex[g_hex_n++] = (char)((k < 70) ? p1[k] : p2[k - 70]);
    }
    g_hex[g_hex_n] = 0;
}

static void expect_hex(const uint8_t *buf, int len, const char *what)
{
    char want[8192];
    int i, bad = 0;
    for (i = 0; i < len; i++) sprintf(want + 2 * i, "%02x", buf[i]);
    want[2 * len] = 0;
    CHECK(g_hex_n == 2 * len, "%s: hex length %d == %d (len x2)", what, g_hex_n, 2 * len);
    CHECK(strcmp(g_hex, want) == 0, "%s: hex equals input", what);
    for (i = 0; i < g_hex_n; i++) {
        char c = g_hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) bad++;
    }
    CHECK(bad == 0, "%s: all %d hex chars are ASCII hex digits (bad=%d)",
          what, g_hex_n, bad);
}

int main(void)
{
    static uint8_t buf[256];
    int i;

    /* ---- 1. exactly one full chunk (63 raw bytes) ---- */
    for (i = 0; i < 63; i++) buf[i] = (uint8_t)(i * 7 + 3);
    g_diag_capture_n = 0;
    rg_dump_emit(0, &S, 11, 0, buf, 63, 0, 0, 0);
    CHECK(g_diag_capture_n == 1, "63 B -> 1 record (got %d)", g_diag_capture_n);
    if (g_diag_capture_n == 1) {
        CHECK((g_diag_capture[0].c1 >> 16) == 1u, "63 B -> total_chunks 1");
        CHECK((g_diag_capture[0].c1 & 0xffffu) == 0u, "63 B -> chunk index 0");
        CHECK(g_diag_capture[0].c2 == 63u, "63 B -> c2 63");
        CHECK(g_diag_capture[0].c4 == 0u, "63 B -> c4 source kind 0");
        CHECK(g_diag_capture[0].stage == 11u, "63 B -> stage 11");
        collect();
        expect_hex(buf, 63, "63 B");
    }

    /* ---- 2. two chunks (100 raw bytes) ---- */
    for (i = 0; i < 100; i++) buf[i] = (uint8_t)(255 - i);
    g_diag_capture_n = 0;
    rg_dump_emit(0, &S, 11, 0, buf, 100, 0, 0, 0);
    CHECK(g_diag_capture_n == 2, "100 B -> 2 records (got %d)", g_diag_capture_n);
    if (g_diag_capture_n == 2) {
        CHECK((g_diag_capture[0].c1 >> 16) == 2u, "100 B -> total_chunks 2");
        CHECK((g_diag_capture[1].c1 & 0xffffu) == 1u, "100 B -> second index 1");
        CHECK(g_diag_capture[0].c2 == 63u, "100 B -> chunk0 c2 63");
        CHECK(g_diag_capture[1].c2 == 37u, "100 B -> chunk1 c2 37");
        collect();
        expect_hex(buf, 100, "100 B");
    }

    /* ---- 3. a real 0x5204 body through the handler ---- */
    {
        static const uint8_t body[] = {
            0x00, 0x06, 0x00, 0x00, 0x00, 0x10,             /* id 0x00 */
            0x00, 0x06, 0x00, 0x01, 0x00, 0x03,             /* fidx 3 */
            0x00, 0x0D, 0x00, 0x02,                          /* LaneInformations */
            0x00, 0x06, 0x00, 0x00, 0x00, 0x00,              /*  pos 0 */
            0x00, 0x05, 0x00, 0x01, 0x02,                    /*  status 2 */
        };
        g_diag_capture_n = 0;
        rg_handle_5204(&S, 0, body, (uint32_t)sizeof body);
        CHECK(g_diag_capture_n >= 1, "0x5204 body -> at least one dump record (got %d)",
              g_diag_capture_n);
        if (g_diag_capture_n >= 1) {
            CHECK(g_diag_capture[0].stage == 11u, "0x5204 body -> stage 11");
            CHECK(g_diag_capture[0].c4 == 0u, "0x5204 body -> c4 0 (0x5204)");
            collect();
            expect_hex(body, (int)sizeof body, "0x5204 body");
        }
    }

    /* ---- 4. road name (stage 14), plaintext, on change only ---- */
    {
        /* 0x5201: state=1, TLV 0x03 = "匝道" (UTF-8 e5 8c 9d e9 81 93) */
        static const uint8_t b1[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x0A, 0x00, 0x03, 0xE5, 0x8C, 0x9D, 0xE9, 0x81, 0x93,
        };
        /* same road again -> must NOT emit a second stage-14 record */
        /* then a different road: 0x03 = "长江道" (e9 95 bf e6 b1 9f e9 81 93) */
        static const uint8_t b2[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x0D, 0x00, 0x03,
            0xE9, 0x95, 0xBF, 0xE6, 0xB1, 0x9F, 0xE9, 0x81, 0x93,
        };
        int n14, i, first = -1;

        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, b1, (uint32_t)sizeof b1);
        n14 = 0;
        for (i = 0; i < g_diag_capture_n; i++)
            if (g_diag_capture[i].stage == 14) { n14++; if (first < 0) first = i; }
        CHECK(n14 == 1, "road: first 0x5201 emits exactly 1 stage-14 record (got %d)", n14);
        if (first >= 0) {
            const char *p = (const char *)&g_diag_capture[first] + 32;
            CHECK(g_diag_capture[first].c2 == 6u, "road: c2 6 bytes (got %u)",
                  (unsigned)g_diag_capture[first].c2);
            CHECK(strcmp(p, "\xE5\x8C\x9D\xE9\x81\x93") == 0,
                  "road: payload is the UTF-8 name, not hex");
        }

        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, b1, (uint32_t)sizeof b1);
        n14 = 0;
        for (i = 0; i < g_diag_capture_n; i++)
            if (g_diag_capture[i].stage == 14) n14++;
        CHECK(n14 == 0, "road: unchanged name emits nothing (got %d)", n14);

        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, b2, (uint32_t)sizeof b2);
        n14 = 0; first = -1;
        for (i = 0; i < g_diag_capture_n; i++)
            if (g_diag_capture[i].stage == 14) { n14++; if (first < 0) first = i; }
        CHECK(n14 == 1, "road: changed name emits exactly 1 record (got %d)", n14);
        if (first >= 0)
            CHECK(g_diag_capture[first].c2 == 9u, "road: new name is 9 bytes (got %u)",
                  (unsigned)g_diag_capture[first].c2);
    }

    /* ---- 5. stage 15: bitmap packing + the idxvalid reading ---- */
    {
        int i, k, found = -1;
        const uint8_t *p;

        /* (a) direct: slots 0, 4 and 63 valid -> byte0 bit0|bit4, byte7 bit7 */
        for (i = 0; i < RG_LANE_CACHE_N; i++) S.lane_cache[i].valid = 0;
        S.lane_cache[0].valid = 1;
        S.lane_cache[4].valid = 1;
        S.lane_cache[63].valid = 1;
        S.c_lc_miss = 7;
        S.lane_index = 4;
        g_diag_capture_n = 0;
        rg_lc_bitmap_emit(0, &S);
        CHECK(g_diag_capture_n == 1, "stage15: one record per call (got %d)", g_diag_capture_n);
        if (g_diag_capture_n == 1) {
            p = (const uint8_t *)&g_diag_capture[0] + 32;
            CHECK(g_diag_capture[0].stage == 15u, "stage15: stage byte 15");
            CHECK(g_diag_capture[0].c2 == 4u, "stage15: c2 carries the index");
            CHECK(g_diag_capture[0].c1 == 7u, "stage15: c1 carries the miss count");
            CHECK((p[0] & 0x11u) == 0x11u, "stage15: slots 0 and 4 set (byte0=0x%02x)", p[0]);
            CHECK((p[7] & 0x80u) == 0x80u, "stage15: slot 63 set (byte7=0x%02x)", p[7]);
            CHECK(p[1] == 0u && p[6] == 0u, "stage15: untouched bytes stay 0");
        }

        /* (b) the reading cphudd prints: bit for the missed index */
        for (i = 0; i < RG_LANE_CACHE_N; i++) S.lane_cache[i].valid = 0;
        S.visible = 1;
        S.lane_showing = 1;
        S.lane_index = 4;
        g_diag_capture_n = 0;
        rg_emit_if_changed(&S, 0);
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 15) { found = k; break; }
        CHECK(found >= 0, "stage15: a real miss emits a bitmap record");
        if (found >= 0) {
            p = (const uint8_t *)&g_diag_capture[found] + 32;
            CHECK(g_diag_capture[found].c2 == 4u, "stage15: miss reports idx 4");
            CHECK(((p[4 >> 3] >> (4 & 7)) & 1u) == 0u,
                  "stage15: idxvalid = 0 when the slot is empty (Apple late)");
        }

        /* (c) same miss, slot now valid -> the bit reads 1 (our bug shape) */
        S.lane_cache[4].valid = 1;
        g_diag_capture_n = 0;
        rg_lc_bitmap_emit(0, &S);
        if (g_diag_capture_n == 1) {
            p = (const uint8_t *)&g_diag_capture[0] + 32;
            CHECK(((p[4 >> 3] >> (4 & 7)) & 1u) == 1u,
                  "stage15: idxvalid = 1 when the slot is valid (our bug)");
        }
        S.visible = 0; S.lane_showing = 0;
    }

    /* ---- 6. v3func4g-fix1: one-time probe init now lives in rg_state ---- */
    {
        struct rg_state *s = &S;
        memset(&S, 0, sizeof S);
        rg_on_dispatch(0, 0, 0x1234);   /* tab=0 -> snapshot walk skipped */
        CHECK(s->probe_inited == 1, "probe: flag set on the first dispatch");
        CHECK(s->c_last_state == 0xFF, "probe: c_last_state 0xFF (got %02x)",
              (unsigned)s->c_last_state);
        CHECK(s->c_st0_last_mt == 0xFF, "probe: c_st0_last_mt 0xFF (got %02x)",
              (unsigned)s->c_st0_last_mt);
        CHECK(s->c_st0_last_dist == 0xFFFF,
              "probe: c_st0_last_dist 0xFFFF (got %04x)",
              (unsigned)s->c_st0_last_dist);

        /* second dispatch must not re-run the init */
        s->c_last_state = 0x02;
        s->c_st0_last_mt = 0x03;
        s->c_st0_last_dist = 0x0123;
        rg_on_dispatch(0, 0, 0x1234);
        CHECK(s->c_last_state == 0x02,
              "probe: second dispatch keeps c_last_state (got %02x)",
              (unsigned)s->c_last_state);
        CHECK(s->c_st0_last_mt == 0x03,
              "probe: second dispatch keeps c_st0_last_mt (got %02x)",
              (unsigned)s->c_st0_last_mt);
        CHECK(s->c_st0_last_dist == 0x0123,
              "probe: second dispatch keeps c_st0_last_dist (got %04x)",
              (unsigned)s->c_st0_last_dist);
    }

    /* ---- 7. v3func4g-fix1: a transient state=0 keeps the lane cache ----
     * The 400 ms grace window cannot be driven on the host (rg_mono_ms()
     * returns 0 there), so the "committed hide" half is exercised by
     * calling rg_hide() directly -- that is the exact function the expiry
     * path calls, so the counting behaviour under test is the same. */
    {
        /* rg_tlv_scan() framing is [total_len u16 BE][id u16 BE][value..],
         * where total_len includes the 4-byte header. A 1-byte TLV is
         * therefore 5 bytes: 00 05 <id> <val>. */
        static const uint8_t st0[] = { 0x00, 0x05, 0x00, 0x01, 0x00 };
        static const uint8_t st1[] = { 0x00, 0x05, 0x00, 0x01, 0x01 };
        static const uint8_t end[] = { 0x00, 0x05, 0x00, 0x14, 0x00 };

        memset(&S, 0, sizeof S);
        S.lane_cache[3].valid = 1;
        S.lane_cache[3].lane8[0] = 0x16;
        S.rg_state = 1;
        S.visible = 1;
        S.c_lc_clear = 0;

        /* (a) a swallowed state=0 pulse must NOT flush the cache */
        rg_handle_5201(&S, 0, st0, (uint32_t)sizeof st0);
        CHECK(S.c_lc_clear == 0,
              "transient: state=0 pulse does not clear (clear=%u)",
              (unsigned)S.c_lc_clear);
        CHECK(S.lane_cache[3].valid == 1,
              "transient: the cached slot survives the pulse");
        CHECK(S.rg_state == 1,
              "transient: rg_state keeps the last non-zero value (got %u)",
              (unsigned)S.rg_state);

        /* (b) st=1 inside the window: pulse suppressed, still no clear */
        rg_handle_5201(&S, 0, st1, (uint32_t)sizeof st1);
        CHECK(S.c_lc_clear == 0,
              "transient: st=1 after the pulse does not clear either");
        CHECK(S.c_hid_sup == 1, "transient: the pulse was counted suppressed (got %u)",
              (unsigned)S.c_hid_sup);
        CHECK(S.lane_cache[3].valid == 1, "transient: slot still cached");

        /* (c) v3func5 (Feature 5): committed hide DEFERS clear by 10 s instead
         * of wiping immediately; once 10 s elapses, clear runs exactly once
         * and a repeated hide does not clear again. */
        g_test_mono_ms = 1000u;
        S.c_lc_clear = 0;
        S.c_lc_clear_defer = 0;
        S.lc_flush_at = 0;
        S.visible = 1;
        S.rg_state = 1;
        rg_hide(&S, 0, 2);
        CHECK(S.c_lc_clear == 0 && S.lc_flush_at != 0,
              "real end: committed hide defers flush (clear=%u flush_at=%u)",
              (unsigned)S.c_lc_clear, (unsigned)S.lc_flush_at);
        CHECK(S.lane_cache[3].valid == 1,
              "real end: slot survives while inside 10 s defer window");
        g_test_mono_ms = 11000u;
        rg_on_tick(0);
        CHECK(S.c_lc_clear == 1 && S.c_lc_clear_defer == 1,
              "real end: flush executes after 10 s (clear=%u defer=%u)",
              (unsigned)S.c_lc_clear, (unsigned)S.c_lc_clear_defer);
        CHECK(S.lane_cache[3].valid == 0, "real end: the cache is empty");
        rg_hide(&S, 0, 2);
        g_test_mono_ms = 25000u;
        rg_on_tick(0);
        CHECK(S.c_lc_clear == 1,
              "real end: a repeated hide does not clear again (got %u)",
              (unsigned)S.c_lc_clear);

        /* (d) TLV 0x14 == 0 hard end clears immediately and exactly once */
        S.lane_cache[3].valid = 1;
        S.c_lc_clear = 0;
        S.c_lc_clear_hard = 0;
        S.lc_flush_at = 0;
        S.rg_state = 1;
        S.visible = 1;
        rg_handle_5201(&S, 0, end, (uint32_t)sizeof end);
        CHECK(S.c_lc_clear == 1 && S.c_lc_clear_hard == 1 && S.lc_flush_at == 0,
              "hard end: TLV 0x14==0 clears immediately once (clear=%u hard=%u)",
              (unsigned)S.c_lc_clear, (unsigned)S.c_lc_clear_hard);
        CHECK(S.lane_cache[3].valid == 0, "hard end: the cache is empty");
        CHECK(S.rg_state == 0, "hard end: rg_state is zeroed (got %u)",
              (unsigned)S.rg_state);
        g_test_mono_ms = 40000u;
        rg_on_tick(0);
        CHECK(S.c_lc_clear == 1, "hard end: no second clear after 15 s");
        g_test_mono_ms = 0u;
    }

    /* ---- 8. v3func5 Feature 1: lane pairing diag (LC16 store + LC17 inv) ---- */
    {
        /* 7-lane card stored under fidx=6: [2,2,2,2,2,0,0] -> 01x5 16x2 00 */
        static const uint8_t card7_ix6[] = {
            0x00, 0x06, 0x00, 0x00, 0x00, 0x10,
            0x00, 0x06, 0x00, 0x01, 0x00, 0x06,
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x02,
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01, 0x00, 0x05, 0x00, 0x01, 0x02,
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x02, 0x00, 0x05, 0x00, 0x01, 0x02,
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x03, 0x00, 0x05, 0x00, 0x01, 0x02,
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x01, 0x02,
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00, 0x01, 0x00,
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x01, 0x00,
        };
        static const uint8_t want7[8] = { 1, 1, 1, 1, 1, 0x16, 0x16, 0 };
        /* malformed 5204 without fidx -> fallback to s->lane_index */
        static const uint8_t card_nofidx[] = {
            0x00, 0x06, 0x00, 0x00, 0x00, 0x10,
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x02,
        };
        /* 5201: state=1, lane_idx=2, lane_showing=1 */
        static const uint8_t show_idx2[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x06, 0x00, 0x10, 0x00, 0x02,
            0x00, 0x05, 0x00, 0x12, 0x01,
        };
        static const uint8_t hide_lane[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x06, 0x00, 0x10, 0x00, 0x02,
            0x00, 0x05, 0x00, 0x12, 0x00,
        };
        int k, f16 = -1, f17 = -1, f17_end = -1;

        /* (a) wrong-slot scenario: stored at ix=6, pointer=2 misses */
        memset(&S, 0, sizeof S);
        g_diag_capture_n = 0;
        rg_handle_5204(&S, 0, card7_ix6, (uint32_t)sizeof card7_ix6);
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 16) f16 = k;
        CHECK(f16 >= 0, "f1-diag: store emits LC16 record");
        if (f16 >= 0) {
            const uint8_t *pat = (const uint8_t *)&g_diag_capture[f16] + 32;
            CHECK(g_diag_capture[f16].c1 == 6u && g_diag_capture[f16].c2 == 6u &&
                  (g_diag_capture[f16].flags & 1u) == 0u,
                  "f1-diag: LC16 reports store_ix=6 raw_fidx=6 fallback=0");
            CHECK(memcmp(pat, want7, 8) == 0,
                  "f1-diag: LC16 carries exact 7-lane pattern");
        }
        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, show_idx2, (uint32_t)sizeof show_idx2);
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 17) f17 = k;
        CHECK(f17 >= 0, "f1-diag: miss emits LC17 cache inventory");
        if (f17 >= 0) {
            const uint8_t *e = (const uint8_t *)&g_diag_capture[f17] + 32;
            unsigned ix = (unsigned)e[0] | ((unsigned)e[1] << 8);
            CHECK(g_diag_capture[f17].c2 == 2u && g_diag_capture[f17].pkt == 1u &&
                  (g_diag_capture[f17].c4 >> 16) == 1u && (g_diag_capture[f17].flags & 1u) == 0u,
                  "f1-diag: LC17 start want_idx=2 valid=1");
            CHECK(ix == 6u && memcmp(e + 2, want7, 8) == 0,
                  "f1-diag: LC17 inventory lists slot 6 with 7-lane pattern");
        }
        /* closing the miss window emits LC17 ev=end */
        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, hide_lane, (uint32_t)sizeof hide_lane);
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 17 && (g_diag_capture[k].flags & 1u)) f17_end = k;
        CHECK(f17_end >= 0, "f1-diag: closing miss window emits LC17 ev=end");

        /* (b) unsent scenario: empty cache, pointer=2 misses -> LC17 valid=0 */
        memset(&S, 0, sizeof S);
        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, show_idx2, (uint32_t)sizeof show_idx2);
        f17 = -1;
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 17) f17 = k;
        CHECK(f17 >= 0 && g_diag_capture[f17].pkt == 0u &&
              (g_diag_capture[f17].c4 >> 16) == 0u,
              "f1-diag: unsent scenario LC17 reports valid=0 (empty)");

        /* (c) fallback scenario: fidx absent -> uses s->lane_index */
        memset(&S, 0, sizeof S);
        S.lane_index = 9u;
        g_diag_capture_n = 0;
        rg_handle_5204(&S, 0, card_nofidx, (uint32_t)sizeof card_nofidx);
        f16 = -1;
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 16) f16 = k;
        CHECK(f16 >= 0 && g_diag_capture[f16].c1 == 9u &&
              g_diag_capture[f16].c2 == 0xFFFFu &&
              (g_diag_capture[f16].flags & 1u) == 1u &&
              g_diag_capture[f16].c4 == 9u,
              "f1-diag: fallback store reports ix=9 raw=0xFFFF fallback=1 ptr=9");
    }

    /* ---- 9. v3func5 Feature 5: lane flush defer (all 6 brief scenarios) ---- */
    {
        static const uint8_t st0[] = { 0x00, 0x05, 0x00, 0x01, 0x00 };
        static const uint8_t st3[] = { 0x00, 0x05, 0x00, 0x01, 0x03 };
        static const uint8_t st1[] = { 0x00, 0x05, 0x00, 0x01, 0x01 };
        static const uint8_t end[] = { 0x00, 0x05, 0x00, 0x14, 0x00 };
        static const uint8_t c_tpl[] = {
            0x00, 0x06, 0x00, 0x00, 0x00, 0x10,
            0x00, 0x06, 0x00, 0x01, 0x00, 0x00, /* byte 11 = fidx */
            0x00, 0x0F, 0x00, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x02,
        };
        uint8_t card[sizeof c_tpl];
        uint8_t show_p[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x06, 0x00, 0x10, 0x00, 0x00, /* byte 10 = idx */
            0x00, 0x05, 0x00, 0x12, 0x01,
        };
        int idx;

        /* 9.1 Accident replay: fidx 0..5 -> st=0 -> +500ms st=3 -> st=1 -> idx 1,2,3 HIT */
        memset(&S, 0, sizeof S);
        g_test_mono_ms = 1000u;
        rg_handle_5201(&S, 0, st1, (uint32_t)sizeof st1); /* active route */
        for (idx = 0; idx < 6; idx++) {
            memcpy(card, c_tpl, sizeof c_tpl);
            card[11] = (uint8_t)idx;
            rg_handle_5204(&S, 0, card, (uint32_t)sizeof card);
        }
        rg_handle_5201(&S, 0, st0, (uint32_t)sizeof st0); /* arms 400ms hide */
        g_test_mono_ms = 1500u; /* +500ms: st=3 commits hide -> arms 10s flush defer */
        rg_handle_5201(&S, 0, st3, (uint32_t)sizeof st3);
        CHECK(S.visible == 0 && S.lc_flush_at == 1500u && S.c_lc_clear == 0,
              "f5-9.1: st=3 commits hide but defers flush (vis=%u flush_at=%u clear=%u)",
              (unsigned)S.visible, (unsigned)S.lc_flush_at, (unsigned)S.c_lc_clear);
        g_test_mono_ms = 1508u; /* +8ms: st=1 recovers and spares cache */
        rg_handle_5201(&S, 0, st1, (uint32_t)sizeof st1);
        CHECK(S.c_lc_spare >= 1 && S.c_lc_clear == 0 && S.lc_flush_at == 0,
              "f5-9.1: st=1 spares cache (spare=%u clear=%u)",
              (unsigned)S.c_lc_spare, (unsigned)S.c_lc_clear);
        for (idx = 1; idx <= 3; idx++) {
            show_p[10] = (uint8_t)idx;
            g_capture_count = 0;
            rg_handle_5201(&S, 0, show_p, (uint32_t)sizeof show_p);
            CHECK((g_capture.flags & RG_F_LANE_VALID) != 0 && S.c_lc_miss == 0,
                  "f5-9.1: window idx=%d HIT (flags=0x%02x miss=%u)",
                  idx, (unsigned)g_capture.flags, (unsigned)S.c_lc_miss);
        }

        /* 9.2 True end: st=0 -> committed hide -> >10s silence -> cleared, window misses */
        g_test_mono_ms = 2000u;
        rg_handle_5201(&S, 0, st0, (uint32_t)sizeof st0);
        g_test_mono_ms = 2500u;
        rg_handle_5201(&S, 0, st0, (uint32_t)sizeof st0); /* commits hide */
        CHECK(S.visible == 0 && S.lc_flush_at == 2500u && S.c_lc_clear == 0,
              "f5-9.2: hide committed, flush armed at 2500");
        g_test_mono_ms = 12500u; /* +10s */
        rg_on_tick(0);
        CHECK(S.c_lc_clear == 1 && S.c_lc_clear_defer == 1 && S.lc_flush_at == 0,
              "f5-9.2: 10s expiry flushes cache (clear=%u dclr=%u)",
              (unsigned)S.c_lc_clear, (unsigned)S.c_lc_clear_defer);
        show_p[10] = 2;
        rg_handle_5201(&S, 0, show_p, (uint32_t)sizeof show_p);
        CHECK(S.c_lc_miss >= 1, "f5-9.2: post-expiry window misses (miss=%u)",
              (unsigned)S.c_lc_miss);

        /* 9.3 Hard end (0x14==0): immediate clear, no second clear */
        memset(&S, 0, sizeof S);
        g_test_mono_ms = 5000u;
        rg_handle_5201(&S, 0, st1, (uint32_t)sizeof st1);
        memcpy(card, c_tpl, sizeof c_tpl);
        card[11] = 2;
        rg_handle_5204(&S, 0, card, (uint32_t)sizeof card);
        rg_handle_5201(&S, 0, end, (uint32_t)sizeof end);
        CHECK(S.c_lc_clear == 1 && S.c_lc_clear_hard == 1 && S.lc_flush_at == 0 &&
              S.lane_cache[2].valid == 0,
              "f5-9.3: 0x14==0 clears immediately (clear=%u hclr=%u)",
              (unsigned)S.c_lc_clear, (unsigned)S.c_lc_clear_hard);
        g_test_mono_ms = 20000u;
        rg_on_tick(0);
        CHECK(S.c_lc_clear == 1, "f5-9.3: no second clear after 15s");

        /* 9.4 New route within 10s: +5s new 5204 spares & overwrites slot */
        memset(&S, 0, sizeof S);
        g_test_mono_ms = 1000u;
        rg_handle_5201(&S, 0, st1, (uint32_t)sizeof st1);
        S.lane_cache[0].valid = 1;
        S.lane_cache[0].lane8[0] = 0x16;
        S.lane_cache[0].lane8[1] = 0x16;
        rg_hide(&S, 0, 2); /* arms flush at 1000 */
        g_test_mono_ms = 6000u; /* +5s (<10s) */
        memcpy(card, c_tpl, sizeof c_tpl);
        card[11] = 0; /* stores 0x01 in lane 0 */
        rg_handle_5204(&S, 0, card, (uint32_t)sizeof card);
        CHECK(S.c_lc_spare == 1 && S.c_lc_clear == 0 && S.lc_flush_at == 0,
              "f5-9.4: +5s new 5204 spares pending flush (spare=%u clear=%u)",
              (unsigned)S.c_lc_spare, (unsigned)S.c_lc_clear);
        CHECK(S.lane_cache[0].lane8[0] == 0x01 && S.lane_cache[0].lane8[1] == 0x00,
              "f5-9.4: slot 0 holds new route pattern, not old");

        /* 9.6 Silent trap: true end -> 2 min silence -> new route pushes 5204 then 5201
         * (a) with rg_on_tick running during silence */
        memset(&S, 0, sizeof S);
        g_test_mono_ms = 1000u;
        rg_handle_5201(&S, 0, st1, (uint32_t)sizeof st1);
        S.lane_cache[7].valid = 1;
        S.lane_cache[7].lane8[0] = 0x01;
        rg_hide(&S, 0, 2); /* arms at 1000 */
        g_test_mono_ms = 11000u; /* +10s during silence */
        rg_on_tick(0);
        CHECK(S.c_lc_clear == 1 && S.lane_cache[7].valid == 0,
              "f5-9.6a: rg_on_tick clears stale cache at +10s during silence");
        g_test_mono_ms = 121000u; /* +2 min: new route pushes 5204 then 5201 */
        memcpy(card, c_tpl, sizeof c_tpl);
        card[11] = 0;
        rg_handle_5204(&S, 0, card, (uint32_t)sizeof card);
        show_p[10] = 0;
        rg_handle_5201(&S, 0, show_p, (uint32_t)sizeof show_p);
        CHECK(S.lane_cache[0].valid == 1 && (g_capture.flags & RG_F_LANE_VALID) != 0 &&
              S.c_lc_clear == 1,
              "f5-9.6a: new route cards survive and first window HITs");

        /* 9.6 (b) worst-case: NO rg_on_tick ran during 2 min silence, 5204 arrives first */
        memset(&S, 0, sizeof S);
        g_test_mono_ms = 1000u;
        rg_handle_5201(&S, 0, st1, (uint32_t)sizeof st1);
        S.lane_cache[7].valid = 1;
        S.lane_cache[7].lane8[0] = 0x01;
        rg_hide(&S, 0, 2); /* arms at 1000 */
        g_test_mono_ms = 121000u; /* jump straight +2 min with NO on_tick */
        memcpy(card, c_tpl, sizeof c_tpl);
        card[11] = 0;
        rg_handle_5204(&S, 0, card, (uint32_t)sizeof card);
        CHECK(S.c_lc_clear == 1 && S.lane_cache[7].valid == 0 && S.lane_cache[0].valid == 1,
              "f5-9.6b: 5204 expires old cache FIRST, then stores new card (clear=%u old=%u new=%u)",
              (unsigned)S.c_lc_clear, (unsigned)S.lane_cache[7].valid,
              (unsigned)S.lane_cache[0].valid);
        show_p[10] = 0;
        rg_handle_5201(&S, 0, show_p, (uint32_t)sizeof show_p);
        CHECK((g_capture.flags & RG_F_LANE_VALID) != 0 && S.c_lc_clear == 1,
              "f5-9.6b: first 5201 does NOT wipe new card, window HITs");
        g_test_mono_ms = 0u;
    }

    /* ---- 10. v3func5 Feature 3: t=8 split by first-frame 0x03 ---- */
    {
        /* 5202: idx=2, type=8 (MT_OFF_RAMP) */
        static const uint8_t m2_t8[] = {
            0x00, 0x06, 0x00, 0x01, 0x00, 0x02,
            0x00, 0x05, 0x00, 0x03, 0x08,
        };
        /* 5202: idx=3, type=8 */
        static const uint8_t m3_t8[] = {
            0x00, 0x06, 0x00, 0x01, 0x00, 0x03,
            0x00, 0x05, 0x00, 0x03, 0x08,
        };
        /* 5202: idx=4, type=8 */
        static const uint8_t m4_t8[] = {
            0x00, 0x06, 0x00, 0x01, 0x00, 0x04,
            0x00, 0x05, 0x00, 0x03, 0x08,
        };
        /* 5201: st=1, 0x03="匝道\0", 0x0A=500m, 0x0D=[2] */
        static const uint8_t p_ramp[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x0B, 0x00, 0x03, 0xE5, 0x8C, 0x9D, 0xE9, 0x81, 0x93, 0x00,
            0x00, 0x08, 0x00, 0x0A, 0x00, 0x00, 0x01, 0xF4,
            0x00, 0x06, 0x00, 0x0D, 0x00, 0x02,
        };
        /* 5201: st=1, 0x03="S11海滨大道辅路\0", 0x0A=17851m, 0x0D=[3] */
        static const uint8_t p_named[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x1A, 0x00, 0x03,
            0x53, 0x31, 0x31, 0xE6, 0xB5, 0xB7, 0xE6, 0xBB, 0xA8,
            0xE5, 0xA4, 0xA7, 0xE9, 0x81, 0x93, 0xE8, 0xBE, 0x85,
            0xE8, 0xB7, 0xAF, 0x00,
            0x00, 0x08, 0x00, 0x0A, 0x00, 0x00, 0x45, 0xBB,
            0x00, 0x06, 0x00, 0x0D, 0x00, 0x03,
        };
        /* 5201: same maneuver 3, 9s later 0x03 flips to "匝道\0" -> MUST NOT flip icon! */
        static const uint8_t p_named_flip[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x0B, 0x00, 0x03, 0xE5, 0x8C, 0x9D, 0xE9, 0x81, 0x93, 0x00,
            0x00, 0x08, 0x00, 0x0A, 0x00, 0x00, 0x44, 0x00,
            0x00, 0x06, 0x00, 0x0D, 0x00, 0x03,
        };
        /* 5201: st=1, NO 0x03 TLV, 0x0A=300m, 0x0D=[4] -> fallback 7 */
        static const uint8_t p_no03[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x08, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x2C,
            0x00, 0x06, 0x00, 0x0D, 0x00, 0x04,
        };
        int k, n18;

        memset(&S, 0, sizeof S);
        rg_handle_5202(&S, 0, m2_t8, (uint32_t)sizeof m2_t8);
        rg_handle_5202(&S, 0, m3_t8, (uint32_t)sizeof m3_t8);
        rg_handle_5202(&S, 0, m4_t8, (uint32_t)sizeof m4_t8);

        /* (a) 0x03 == "匝道" -> glyph 7 */
        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, p_ramp, (uint32_t)sizeof p_ramp);
        n18 = 0;
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 18) n18++;
        CHECK(g_capture.icon == 7u && n18 == 1,
              "f3-t8: 0x03='匝道' -> icon=7, 1x T8 diag (got icon=%u n18=%d)",
              (unsigned)g_capture.icon, n18);

        /* (b) 0x03 == "S11海滨大道辅路" -> glyph 5 */
        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, p_named, (uint32_t)sizeof p_named);
        n18 = 0;
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 18) n18++;
        CHECK(g_capture.icon == 5u && n18 == 1,
              "f3-t8: 0x03='S11海滨大道辅路' -> icon=5, 1x T8 diag (got icon=%u n18=%d)",
              (unsigned)g_capture.icon, n18);

        /* (c) subsequent 0x03 flip to "匝道" inside same maneuver MUST keep icon=5 */
        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, p_named_flip, (uint32_t)sizeof p_named_flip);
        n18 = 0;
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 18) n18++;
        CHECK(g_capture.icon == 5u && n18 == 0,
              "f3-t8: flip to '匝道' inside same maneuver stays icon=5, 0 new T8 (got icon=%u n18=%d)",
              (unsigned)g_capture.icon, n18);

        /* (d) missing 0x03 on new maneuver -> fallback glyph 7 */
        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, p_no03, (uint32_t)sizeof p_no03);
        n18 = 0;
        for (k = 0; k < g_diag_capture_n; k++)
            if (g_diag_capture[k].stage == 18) n18++;
        CHECK(g_capture.icon == 7u && n18 == 1,
              "f3-t8: missing 0x03 -> fallback icon=7, 1x T8 diag (got icon=%u n18=%d)",
              (unsigned)g_capture.icon, n18);
    }

    /* ==================================================================
     * v3func6 Item 1: keyed maneuver ring (40-maneuver route + Baidu
     * 2026-11-23 replay past idx 31 + new-route clear + START_ROUTE skip
     * + t=8 lock above idx 32).
     * ================================================================== */
    {
        uint8_t m_pkt[11];
        uint8_t u_pkt[24];
        static const uint8_t types[5] = { 1u, 2u, 3u, 8u, 53u };
        static const uint8_t want_ic[5] = { 2u, 3u, 1u, 7u, 5u }; /* v3func6c: t=53 default 20->5 */
        int idx, ok_all = 1;

        memset(&S, 0, sizeof S);
        g_test_mono_ms = 50000u;

        /* 1a: 40-maneuver synthetic route (idx 0..39) */
        for (idx = 0; idx < 40; idx++) {
            uint8_t mt = types[idx % 5];
            uint8_t exp = want_ic[idx % 5];
            /* 5202: TLV 0x01 (idx u16 BE) + TLV 0x03 (mtype u8) */
            m_pkt[0]=0x00; m_pkt[1]=0x06; m_pkt[2]=0x00; m_pkt[3]=0x01;
            m_pkt[4]=(uint8_t)(idx >> 8); m_pkt[5]=(uint8_t)(idx & 0xFF);
            m_pkt[6]=0x00; m_pkt[7]=0x05; m_pkt[8]=0x00; m_pkt[9]=0x03; m_pkt[10]=mt;
            rg_handle_5202(&S, 0, m_pkt, 11u);
            /* 5201: st=1, 0x0A=500m, 0x0D=[idx] */
            u_pkt[0]=0x00; u_pkt[1]=0x05; u_pkt[2]=0x00; u_pkt[3]=0x01; u_pkt[4]=0x01;
            u_pkt[5]=0x00; u_pkt[6]=0x08; u_pkt[7]=0x00; u_pkt[8]=0x0A;
            u_pkt[9]=0; u_pkt[10]=0; u_pkt[11]=0x01; u_pkt[12]=0xF4;
            u_pkt[13]=0x00; u_pkt[14]=0x06; u_pkt[15]=0x00; u_pkt[16]=0x0D;
            u_pkt[17]=(uint8_t)(idx >> 8); u_pkt[18]=(uint8_t)(idx & 0xFF);
            rg_handle_5201(&S, 0, u_pkt, 19u);
            if (g_capture.icon != exp) ok_all = 0;
        }
        CHECK(ok_all && S.cur_index == 39,
              "v6-i1a: 40-maneuver route idx 0..39 all icons match, no freeze at 32 (cur=%d)",
              (int)S.cur_index);

        /* 1b: Baidu 2026-11-23 replay: idx 28..31 t=53 (v3func6c: icon=5), then 32 t=1 (icon=2),
         * 33 t=8 (icon=7), 34 t=2 (icon=3) */
        memset(&S, 0, sizeof S);
        {
            static const struct { uint16_t idx; uint8_t mt; uint8_t ic; } seq[] = {
                {28, 53, 5},  {29, 53, 5},  {30, 53, 5},  {31, 53, 5},
                {32, 1, 2},   {33, 8, 7},   {34, 2, 3}
            };
            unsigned k;
            int baidu_ok = 1;
            for (k = 0; k < sizeof seq / sizeof seq[0]; k++) {
                m_pkt[0]=0; m_pkt[1]=6; m_pkt[2]=0; m_pkt[3]=1;
                m_pkt[4]=(uint8_t)(seq[k].idx >> 8); m_pkt[5]=(uint8_t)(seq[k].idx & 0xFF);
                m_pkt[6]=0; m_pkt[7]=5; m_pkt[8]=0; m_pkt[9]=3; m_pkt[10]=seq[k].mt;
                rg_handle_5202(&S, 0, m_pkt, 11u);
                u_pkt[0]=0; u_pkt[1]=5; u_pkt[2]=0; u_pkt[3]=1; u_pkt[4]=1;
                u_pkt[5]=0; u_pkt[6]=8; u_pkt[7]=0; u_pkt[8]=0x0A;
                u_pkt[9]=0; u_pkt[10]=0; u_pkt[11]=0x01; u_pkt[12]=0x2C;
                u_pkt[13]=0; u_pkt[14]=6; u_pkt[15]=0; u_pkt[16]=0x0D;
                u_pkt[17]=(uint8_t)(seq[k].idx >> 8); u_pkt[18]=(uint8_t)(seq[k].idx & 0xFF);
                rg_handle_5201(&S, 0, u_pkt, 19u);
                if (g_capture.icon != seq[k].ic) baidu_ok = 0;
            }
            CHECK(baidu_ok && g_capture.icon == 3u && S.cur_index == 34,
                  "v6-i1b: Baidu 17:41 replay idx 28..34 transitions 5->2->7->3 (last icon=%u cur=%d)",
                  (unsigned)g_capture.icon, (int)S.cur_index);
        }

        /* 1c: START_ROUTE skip & unknown fallback above idx 32 */
        {
            /* idx 50 = START_ROUTE(11), idx 51 = LEFT(1) */
            m_pkt[0]=0; m_pkt[1]=6; m_pkt[2]=0; m_pkt[3]=1; m_pkt[4]=0; m_pkt[5]=50;
            m_pkt[6]=0; m_pkt[7]=5; m_pkt[8]=0; m_pkt[9]=3; m_pkt[10]=MT_START_ROUTE;
            rg_handle_5202(&S, 0, m_pkt, 11u);
            m_pkt[5]=51; m_pkt[10]=1;
            rg_handle_5202(&S, 0, m_pkt, 11u);
            /* 5201 with 0x0D=[50, 51] -> must skip 50 and pick 51 (icon=2) */
            u_pkt[0]=0; u_pkt[1]=5; u_pkt[2]=0; u_pkt[3]=1; u_pkt[4]=1;
            u_pkt[5]=0; u_pkt[6]=8; u_pkt[7]=0; u_pkt[8]=0x0A;
            u_pkt[9]=0; u_pkt[10]=0; u_pkt[11]=0x01; u_pkt[12]=0x2C;
            u_pkt[13]=0; u_pkt[14]=8; u_pkt[15]=0; u_pkt[16]=0x0D;
            u_pkt[17]=0; u_pkt[18]=50; u_pkt[19]=0; u_pkt[20]=51;
            rg_handle_5201(&S, 0, u_pkt, 21u);
            CHECK(S.cur_index == 51 && g_capture.icon == 2u,
                  "v6-i1c: START_ROUTE skip above 32 picks 51 icon=2 (cur=%d icon=%u)",
                  (int)S.cur_index, (unsigned)g_capture.icon);

            /* unknown idx 60 before 5202 -> fallback HUD_ICON_STRAIGHT (1) */
            u_pkt[14]=6; u_pkt[17]=0; u_pkt[18]=60;
            rg_handle_5201(&S, 0, u_pkt, 19u);
            CHECK(S.cur_index == 60 && g_capture.icon == HUD_ICON_STRAIGHT,
                  "v6-i1d: unknown idx 60 falls back to STRAIGHT (cur=%d icon=%u)",
                  (int)S.cur_index, (unsigned)g_capture.icon);
        }

        /* 1e: hard end (0x14==0) clears maneuver ring */
        {
            static const uint8_t p_hard[] = {
                0x00, 0x05, 0x00, 0x01, 0x01,
                0x00, 0x05, 0x00, 0x14, 0x00
            };
            uint8_t dummy = 0;
            rg_handle_5201(&S, 0, p_hard, (uint32_t)sizeof p_hard);
            CHECK(!rg_m_find(&S, 51, &dummy) && S.cur_index == -1,
                  "v6-i1e: hard end 0x14==0 clears maneuver ring (cur=%d)", (int)S.cur_index);
        }
    }

    /* ==================================================================
     * v3func6 Item 3: LC10 emitted immediately on spare / dclr / hclr
     * transitions (without waiting for the next 0x5204).
     * ================================================================== */
    {
        static const uint8_t p_st1[] = { 0x00, 0x05, 0x00, 0x01, 0x01 };
        static const uint8_t p_st0[] = { 0x00, 0x05, 0x00, 0x01, 0x00 };
        static const uint8_t p_st3[] = { 0x00, 0x05, 0x00, 0x01, 0x03 };
        static const uint8_t p_hard[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,
            0x00, 0x05, 0x00, 0x14, 0x00
        };
        int k, n10;
        uint32_t last_c2 = 0, last_c4 = 0;

        /* 3a: spare in 5201 -> immediate LC10 without any 5204 */
        memset(&S, 0, sizeof S);
        g_test_mono_ms = 1000u;
        rg_handle_5201(&S, 0, p_st1, (uint32_t)sizeof p_st1);
        rg_handle_5201(&S, 0, p_st0, (uint32_t)sizeof p_st0);
        g_test_mono_ms = 1500u;
        rg_handle_5201(&S, 0, p_st3, (uint32_t)sizeof p_st3); /* commits hide, arms defer */
        g_diag_capture_n = 0;
        g_test_mono_ms = 1508u;
        rg_handle_5201(&S, 0, p_st1, (uint32_t)sizeof p_st1); /* spares defer! */
        n10 = 0;
        for (k = 0; k < g_diag_capture_n; k++) {
            if (g_diag_capture[k].stage == 10u) {
                n10++; last_c2 = g_diag_capture[k].c2; last_c4 = g_diag_capture[k].c4;
            }
        }
        CHECK(n10 == 1 && last_c2 == 1u,
              "v6-i3a: spare in 5201 emits immediate LC10 (n10=%d spare=%u)",
              n10, (unsigned)last_c2);

        /* 3b: dclr in rg_on_tick after 10 s expiry -> immediate LC10 */
        rg_handle_5201(&S, 0, p_st0, (uint32_t)sizeof p_st0);
        g_test_mono_ms = 2100u;
        rg_handle_5201(&S, 0, p_st3, (uint32_t)sizeof p_st3); /* arms defer at 2100 */
        g_diag_capture_n = 0;
        g_test_mono_ms = 12500u;
        rg_on_tick(0); /* triggers dclr */
        n10 = 0;
        for (k = 0; k < g_diag_capture_n; k++) {
            if (g_diag_capture[k].stage == 10u) {
                n10++; last_c4 = g_diag_capture[k].c4;
            }
        }
        CHECK(n10 == 1 && ((last_c4 >> 16) & 0xFFFFu) == 1u,
              "v6-i3b: dclr in rg_on_tick emits immediate LC10 (n10=%d dclr=%u)",
              n10, (unsigned)((last_c4 >> 16) & 0xFFFFu));

        /* 3c: hclr on TLV 0x14 == 0 -> immediate LC10 */
        rg_handle_5201(&S, 0, p_st1, (uint32_t)sizeof p_st1);
        g_diag_capture_n = 0;
        rg_handle_5201(&S, 0, p_hard, (uint32_t)sizeof p_hard);
        n10 = 0;
        for (k = 0; k < g_diag_capture_n; k++) {
            if (g_diag_capture[k].stage == 10u) {
                n10++; last_c4 = g_diag_capture[k].c4;
            }
        }
        CHECK(n10 == 1 && (last_c4 & 0xFFFFu) == 1u,
              "v6-i3c: hclr on 0x14==0 emits immediate LC10 (n10=%d hclr=%u)",
              n10, (unsigned)(last_c4 & 0xFFFFu));
    }

    /* ==================================================================
     * v3func6a Item 1: lane status remapping -- only PREFERRED (2) renders
     * solid 0x01; GOOD (1) and NOT_GOOD (0) render hollow 0x16.
     * Existing single-hollow suppression downstream & raw LG13 unchanged.
     * ================================================================== */
    {
        struct v6a_case {
            const char *tag;
            int nlanes;
            uint8_t st[8];
            uint8_t want[8];
        };
        static const struct v6a_case cases[] = {
            { "v6a-i1a [2,1,0]->[01,16,16]", 3, {2, 1, 0, 0, 0, 0, 0, 0}, {0x01, 0x16, 0x16, 0, 0, 0, 0, 0} },
            { "v6a-i1b [1,1]->[16,16]",       2, {1, 1, 0, 0, 0, 0, 0, 0}, {0x16, 0x16, 0,    0, 0, 0, 0, 0} },
            { "v6a-i1c [2,2,1]->[01,01,16]",  3, {2, 2, 1, 0, 0, 0, 0, 0}, {0x01, 0x01, 0x16, 0, 0, 0, 0, 0} },
            { "v6a-i1d [0,2]->[16,01]",       2, {0, 2, 0, 0, 0, 0, 0, 0}, {0x16, 0x01, 0,    0, 0, 0, 0, 0} },
            { "v6a-i1e [2,2]->[01,01]",       2, {2, 2, 0, 0, 0, 0, 0, 0}, {0x01, 0x01, 0,    0, 0, 0, 0, 0} },
            { "v6a-i1g [2]->[01] (lone solid kept)", 1, {2, 0, 0, 0, 0, 0, 0, 0}, {0x01, 0, 0, 0, 0, 0, 0, 0} },
        };
        /* 5201: state=1 (active), lane_showing=1, lane_index=0, dist=500 */
        static const uint8_t p5201_show[] = {
            0x00, 0x05, 0x00, 0x01, 0x01,             /* state=1 */
            0x00, 0x08, 0x00, 0x04, 0x00, 0x00, 0x01, 0xF4, /* dist=500 */
            0x00, 0x05, 0x00, 0x12, 0x01,             /* lane_showing=1 */
            0x00, 0x06, 0x00, 0x11, 0x00, 0x00        /* lane_index=0 */
        };
        size_t ci;
        for (ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
            uint8_t body[256];
            uint32_t pos = 0;
            int li;
            /* fidx = 0 (TLV 0x0001, len=6) */
            body[pos++] = 0x00; body[pos++] = 0x06;
            body[pos++] = 0x00; body[pos++] = 0x01;
            body[pos++] = 0x00; body[pos++] = 0x00;
            for (li = 0; li < cases[ci].nlanes; li++) {
                /* LaneInformation TLV 0x0002, len=15:
                 *   sub-TLV 0x0000 (index, len=6, u16 BE)
                 *   sub-TLV 0x0001 (status, len=5, u8) */
                body[pos++] = 0x00; body[pos++] = 0x0F;
                body[pos++] = 0x00; body[pos++] = 0x02;
                body[pos++] = 0x00; body[pos++] = 0x06;
                body[pos++] = 0x00; body[pos++] = 0x00;
                body[pos++] = 0x00; body[pos++] = (uint8_t)li;
                body[pos++] = 0x00; body[pos++] = 0x05;
                body[pos++] = 0x00; body[pos++] = 0x01;
                body[pos++] = cases[ci].st[li];
            }
            memset(&S, 0, sizeof S);
            g_capture_count = 0;
            memset(&g_capture, 0, sizeof g_capture);
            rg_handle_5201(&S, 0, p5201_show, (uint32_t)sizeof p5201_show);
            rg_handle_5204(&S, 0, body, pos);
            CHECK(g_capture_count >= 1 &&
                  (g_capture.flags & RG_F_LANE_VALID) &&
                  memcmp(g_capture.lane8, cases[ci].want, 8) == 0,
                  "%s (got %02x %02x %02x %02x)",
                  cases[ci].tag,
                  g_capture.lane8[0], g_capture.lane8[1],
                  g_capture.lane8[2], g_capture.lane8[3]);
            if (ci == 0) {
                /* Verify LG13 still records raw status values [2,1,0] */
                uint8_t s0 = (uint8_t)((S.c_lg13_lane[0] >> 8) & 0xFFu);
                uint8_t s1 = (uint8_t)((S.c_lg13_lane[1] >> 8) & 0xFFu);
                uint8_t s2 = (uint8_t)((S.c_lg13_lane[2] >> 8) & 0xFFu);
                CHECK(s0 == 2u && s1 == 1u && s2 == 0u,
                      "v6a-i1f: LG13 preserves raw status [2,1,0] (got [%u,%u,%u])",
                      (unsigned)s0, (unsigned)s1, (unsigned)s2);
            }
        }
        /* v6a-i1h: lone-hollow suppression on single-lane [1] -> cache stores
         * [16], emit suppresses lane_valid=0 (identical to [0] lone-hollow) */
        {
            static const uint8_t card_lone1[] = {
                0x00, 0x06, 0x00, 0x01, 0x00, 0x00,
                0x00, 0x0F, 0x00, 0x02,
                0x00, 0x06, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x05, 0x00, 0x01, 0x01
            };
            memset(&S, 0, sizeof S);
            g_capture_count = 0;
            memset(&g_capture, 0, sizeof g_capture);
            rg_handle_5201(&S, 0, p5201_show, (uint32_t)sizeof p5201_show);
            rg_handle_5204(&S, 0, card_lone1, (uint32_t)sizeof card_lone1);
            CHECK(S.lane_cache[0].valid == 1 && S.lane_cache[0].lane8[0] == 0x16 &&
                  !(g_capture.flags & RG_F_LANE_VALID),
                  "v6a-i1h: lone-hollow [1] -> cached 16, suppressed (lane_valid=%u)",
                  (unsigned)(g_capture.flags & RG_F_LANE_VALID));
        }
    }

    /* ==================================================================
     * v3func6c Item 1: glyph updates (52->04, 53->05 default, 53 with
     * 0x5202 TLV 0x02 containing UTF-8 "匝道" or "去往" -> 07).
     * ================================================================== */
    {
        /* Helper lambdas via local blocks: build 0x5202 (optional desc) + 0x5201 */
        uint8_t m_buf[160], u_buf[32];
        uint32_t mpos;
        int k;

        /* 1. Struct size invariant: v3func6e adds int16_t exit_angle (4 B -> 6 B) */
        CHECK(sizeof(struct rg_maneuver_slot) == 6u,
              "v6c-i1-sz: sizeof(struct rg_maneuver_slot) == 6 (got %u)",
              (unsigned)sizeof(struct rg_maneuver_slot));

        /* Helper macro to build 0x5202 with optional desc (TLV 0x02) + mtype (TLV 0x03) */
        #define BUILD_5202(IDX, MTYPE, DESC_PTR, DESC_LEN) do { \
            mpos = 0; \
            /* TLV 0x01: ManeuverIndex (len=6) */ \
            m_buf[mpos++] = 0x00; m_buf[mpos++] = 0x06; \
            m_buf[mpos++] = 0x00; m_buf[mpos++] = 0x01; \
            m_buf[mpos++] = (uint8_t)(((IDX) >> 8) & 0xFFu); \
            m_buf[mpos++] = (uint8_t)((IDX) & 0xFFu); \
            if ((DESC_PTR) != 0 && (DESC_LEN) > 0u) { \
                uint16_t tl = (uint16_t)(4u + (DESC_LEN)); \
                m_buf[mpos++] = (uint8_t)((tl >> 8) & 0xFFu); \
                m_buf[mpos++] = (uint8_t)(tl & 0xFFu); \
                m_buf[mpos++] = 0x00; m_buf[mpos++] = 0x02; \
                memcpy(m_buf + mpos, (DESC_PTR), (DESC_LEN)); \
                mpos += (DESC_LEN); \
            } \
            /* TLV 0x03: ManeuverType (len=5) */ \
            m_buf[mpos++] = 0x00; m_buf[mpos++] = 0x05; \
            m_buf[mpos++] = 0x00; m_buf[mpos++] = 0x03; \
            m_buf[mpos++] = (uint8_t)(MTYPE); \
        } while (0)

        #define SEND_5201_IDX(IDX, DIST) do { \
            u_buf[0] = 0x00; u_buf[1] = 0x05; u_buf[2] = 0x00; u_buf[3] = 0x01; u_buf[4] = 0x01; \
            u_buf[5] = 0x00; u_buf[6] = 0x08; u_buf[7] = 0x00; u_buf[8] = 0x0A; \
            u_buf[9]  = (uint8_t)(((uint32_t)(DIST) >> 24) & 0xFFu); \
            u_buf[10] = (uint8_t)(((uint32_t)(DIST) >> 16) & 0xFFu); \
            u_buf[11] = (uint8_t)(((uint32_t)(DIST) >> 8) & 0xFFu); \
            u_buf[12] = (uint8_t)((uint32_t)(DIST) & 0xFFu); \
            u_buf[13] = 0x00; u_buf[14] = 0x06; u_buf[15] = 0x00; u_buf[16] = 0x0D; \
            u_buf[17] = (uint8_t)(((IDX) >> 8) & 0xFFu); \
            u_buf[18] = (uint8_t)((IDX) & 0xFFu); \
            rg_handle_5201(&S, 0, u_buf, 19u); \
        } while (0)

        /* UTF-8 payloads (exact bytes observed on car) */
        static const uint8_t d_hb[]   = "进入 海滨大道";
        static const uint8_t d_cjd[]  = "进入 长江道立交";
        static const uint8_t d_zd[]   = "进入 匝道";
        /* 62-byte value -> TLV len = 66 B (0x0042), exceeding c_d5202[64] clamp! */
        static const uint8_t d_qw62[62] =
            "去往 海旭道 中新天津生态城 国家海洋博物馆 ";

        memset(&S, 0, sizeof S);
        S.cur_index = -1;

        /* 1a: t=52 -> 0x04 (HUD_ICON_LEFT_B) */
        BUILD_5202(43, 52, d_hb, (uint32_t)sizeof d_hb);
        rg_handle_5202(&S, 0, m_buf, mpos);
        SEND_5201_IDX(43, 966);
        CHECK(g_capture.icon == 0x04u,
              "v6c-i1a: t=52 '进入 海滨大道' -> icon=0x04 (got %u)",
              (unsigned)g_capture.icon);

        /* 1b: t=53 + "进入 匝道" -> 0x07 (HUD_ICON_FORK_RIGHT) */
        BUILD_5202(62, 53, d_zd, (uint32_t)sizeof d_zd);
        rg_handle_5202(&S, 0, m_buf, mpos);
        SEND_5201_IDX(62, 4900);
        CHECK(g_capture.icon == 0x07u,
              "v6c-i1b: t=53 '进入 匝道' -> icon=0x07 (got %u)",
              (unsigned)g_capture.icon);

        /* 1c: t=53 + "进入 长江道立交" -> 0x05 (HUD_ICON_RIGHT_A) */
        BUILD_5202(35, 53, d_cjd, (uint32_t)sizeof d_cjd);
        rg_handle_5202(&S, 0, m_buf, mpos);
        SEND_5201_IDX(35, 1400);
        CHECK(g_capture.icon == 0x05u,
              "v6c-i1c: t=53 '进入 长江道立交' -> icon=0x05 (got %u)",
              (unsigned)g_capture.icon);

        /* 1d: t=53 with no TLV 0x02 desc -> 0x05 */
        BUILD_5202(36, 53, (const uint8_t *)0, 0u);
        rg_handle_5202(&S, 0, m_buf, mpos);
        SEND_5201_IDX(36, 1200);
        CHECK(g_capture.icon == 0x05u,
              "v6c-i1d: t=53 no desc -> icon=0x05 (got %u)",
              (unsigned)g_capture.icon);

        /* 1e: t=53 + 66 B full TLV "去往 海旭道 中新天津生态城 国家海洋博物馆 " -> 0x07 */
        BUILD_5202(67, 53, d_qw62, (uint32_t)sizeof d_qw62);
        CHECK(mpos > 64u, "v6c-i1e-len: full 0x5202 body > 64 B (got %u B)", (unsigned)mpos);
        rg_handle_5202(&S, 0, m_buf, mpos);
        SEND_5201_IDX(67, 2900);
        CHECK(g_capture.icon == 0x07u,
              "v6c-i1e: t=53 66B TLV '去往 ...' -> icon=0x07 (got %u)",
              (unsigned)g_capture.icon);

        /* 1f: two-segment off-ramp continuity: idx 66 ("进入 匝道" 3100m) ->
         * idx 67 (66B "去往 ..." 2900m -> 235m) stays 0x07 with zero jump to 0x05 */
        BUILD_5202(66, 53, d_zd, (uint32_t)sizeof d_zd);
        rg_handle_5202(&S, 0, m_buf, mpos);
        SEND_5201_IDX(66, 3100);
        {
            uint8_t ic1 = g_capture.icon;
            BUILD_5202(68, 53, d_qw62, (uint32_t)sizeof d_qw62);
            rg_handle_5202(&S, 0, m_buf, mpos);
            SEND_5201_IDX(68, 2900);
            uint8_t ic2 = g_capture.icon;
            SEND_5201_IDX(68, 235);
            uint8_t ic3 = g_capture.icon;
            CHECK(ic1 == 0x07u && ic2 == 0x07u && ic3 == 0x07u,
                  "v6c-i1f: two-segment off-ramp 3100m->2900m->235m stays 0x07 (%u/%u/%u)",
                  (unsigned)ic1, (unsigned)ic2, (unsigned)ic3);
        }

        /* 1g: t=3 + "进入 匝道" and t=3 + "去往 ..." must still emit 0x01 (unaffected) */
        BUILD_5202(55, 3, d_zd, (uint32_t)sizeof d_zd);
        rg_handle_5202(&S, 0, m_buf, mpos);
        SEND_5201_IDX(55, 8700);
        {
            uint8_t ic_zd = g_capture.icon;
            BUILD_5202(56, 3, d_qw62, (uint32_t)sizeof d_qw62);
            rg_handle_5202(&S, 0, m_buf, mpos);
            SEND_5201_IDX(56, 6300);
            uint8_t ic_qw = g_capture.icon;
            CHECK(ic_zd == 0x01u && ic_qw == 0x01u,
                  "v6c-i1g: t=3 with '匝道'/'去往' unaffected -> icon=0x01 (%u/%u)",
                  (unsigned)ic_zd, (unsigned)ic_qw);
        }

        /* 1h: 40-maneuver synthetic route (ring wrap regression with t=52/53 past 32) */
        memset(&S, 0, sizeof S);
        S.cur_index = -1;
        {
            int ok_ring = 1;
            for (k = 0; k < 40; k++) {
                uint8_t mt = (k == 35) ? 52u : (k == 37 || k == 38 || k == 39) ? 53u : ((k % 2) ? 1u : 2u);
                const uint8_t *dp = (k == 37) ? d_cjd : (k == 38) ? d_zd : (k == 39) ? d_qw62 : (const uint8_t *)0;
                uint32_t dl = (k == 37) ? (uint32_t)sizeof d_cjd
                            : (k == 38) ? (uint32_t)sizeof d_zd
                            : (k == 39) ? (uint32_t)sizeof d_qw62 : 0u;
                uint8_t want = (k == 35) ? 0x04u : (k == 37) ? 0x05u
                             : (k == 38 || k == 39) ? 0x07u : ((k % 2) ? 0x02u : 0x03u);
                BUILD_5202(k, mt, dp, dl);
                rg_handle_5202(&S, 0, m_buf, mpos);
                SEND_5201_IDX(k, 500 - k);
                if (g_capture.icon != want) ok_ring = 0;
            }
            CHECK(ok_ring,
                  "v6c-i1h: 40-maneuver synthetic route ring regression (idx 0..39 incl 52/53)");
        }

        /* 1i: new route clears old fork flag (hard end 0x14==0 AND deferred 10s flush) */
        {
            static const uint8_t p_hard[] = {
                0x00, 0x05, 0x00, 0x01, 0x01,
                0x00, 0x05, 0x00, 0x14, 0x00
            };
            static const uint8_t p_st0[] = { 0x00, 0x05, 0x00, 0x01, 0x00 };
            static const uint8_t p_st3[] = { 0x00, 0x05, 0x00, 0x01, 0x03 };
            uint8_t ic_before, ic_after_hard, ic_after_defer;

            memset(&S, 0, sizeof S);
            S.cur_index = -1;
            g_test_mono_ms = 1000u;
            BUILD_5202(5, 53, d_zd, (uint32_t)sizeof d_zd);
            rg_handle_5202(&S, 0, m_buf, mpos);
            SEND_5201_IDX(5, 1500);
            ic_before = g_capture.icon;

            /* Hard end -> same idx 5 with t=53 and no ramp desc -> must be 0x05 */
            rg_handle_5201(&S, 0, p_hard, (uint32_t)sizeof p_hard);
            BUILD_5202(5, 53, d_cjd, (uint32_t)sizeof d_cjd);
            rg_handle_5202(&S, 0, m_buf, mpos);
            SEND_5201_IDX(5, 1400);
            ic_after_hard = g_capture.icon;

            /* Re-mark idx 5 with 66B "去往", then deferred 10s flush -> same idx 5 no desc -> 0x05 */
            BUILD_5202(5, 53, d_qw62, (uint32_t)sizeof d_qw62);
            rg_handle_5202(&S, 0, m_buf, mpos);
            SEND_5201_IDX(5, 1300);
            rg_handle_5201(&S, 0, p_st0, (uint32_t)sizeof p_st0);
            g_test_mono_ms = 1600u;
            rg_handle_5201(&S, 0, p_st3, (uint32_t)sizeof p_st3);
            g_test_mono_ms = 12000u;
            rg_on_tick(0);
            BUILD_5202(5, 53, (const uint8_t *)0, 0u);
            rg_handle_5202(&S, 0, m_buf, mpos);
            SEND_5201_IDX(5, 1100);
            ic_after_defer = g_capture.icon;

            CHECK(ic_before == 0x07u && ic_after_hard == 0x05u && ic_after_defer == 0x05u,
                  "v6c-i1i: new route clears fork flag (before=%u hard=%u defer=%u)",
                  (unsigned)ic_before, (unsigned)ic_after_hard, (unsigned)ic_after_defer);
        }

        /* 1j: t=22/23 untouched (still 21/20) */
        CHECK(rg_icon_for_type(22) == 21u && rg_icon_for_type(23) == 20u,
              "v6c-i1j: t=22/23 untouched (22->%u 23->%u)",
              (unsigned)rg_icon_for_type(22), (unsigned)rg_icon_for_type(23));

        #undef BUILD_5202
        #undef SEND_5201_IDX
    }

    /* ---- v3func6d (2026-12-18): 5202 roundabout angle diag (stage 19) ----
     * Verifies:
     *   6d-a: synthetic roundabout 5202 WITH 0x08/0x09/multiple 0x0A/0x0B
     *         (Apple source hard criterion, ordered TLV list, raw values, icon unchanged=1)
     *   6d-b: synthetic 5202 WITHOUT 0x08..0x0B (absent flags, Baidu & unknown source)
     *   6d-c: truncated 5202 boundary safety (mid-TLV overrun & 2-byte stub header)
     *   6d-d: >24 TLVs (28 TLVs w/ 16x 0x0A + tail 0x0B + tail 0x01/0x03) unbounded
     *         multi-chunk stream, zero silent drop
     *   6d-e: keyed dedup ring (same idx+type+list suppressed; changed value re-emitted;
     *         cleared on hard end) */
    {
        uint8_t sbuf[2048];
        uint32_t slen;
        int jcnt;

        #define ADD_TLV(dst, p, id, vptr, vl) do { \
            uint32_t _tl = 4u + (uint32_t)(vl); \
            (dst)[(p)++] = (uint8_t)(_tl >> 8); (dst)[(p)++] = (uint8_t)(_tl & 0xFFu); \
            (dst)[(p)++] = (uint8_t)((id) >> 8); (dst)[(p)++] = (uint8_t)((id) & 0xFFu); \
            if ((vl) > 0u) { memcpy((dst) + (p), (vptr), (vl)); (p) += (vl); } \
        } while (0)

        #define REASSEMBLE_STAGE19(out_buf, out_len, out_cnt, last_dg) do { \
            int _k; (out_len) = 0u; (out_cnt) = 0; \
            for (_k = 0; _k < g_diag_capture_n; _k++) { \
                const struct rg_diag *_d = &g_diag_capture[_k]; \
                if (_d->stage != RG_JUNC_STAGE) continue; \
                const uint8_t *_p1 = (const uint8_t *)_d + 32u; \
                const uint8_t *_p2 = (const uint8_t *)_d + 104u; \
                uint32_t _n = _d->ok, _j; \
                for (_j = 0u; _j < _n && (out_len) < sizeof(out_buf); _j++) \
                    (out_buf)[(out_len)++] = (_j < 70u) ? _p1[_j] : _p2[_j - 70u]; \
                (last_dg) = *_d; \
                (out_cnt)++; \
            } \
        } while (0)

        /* 6d-a: Apple source (2x 5201 with 0x13, no 65535) + roundabout 5202 with 0x0A/0x0B */
        {
            static const uint8_t apple_5201[] = {
                0x00, 0x05, 0x00, 0x01, 0x01,
                0x00, 0x06, 0x00, 0x0D, 0x00, 0x0F,
                0x00, 0x0F, 0x00, 0x13, 'A','p','p','l','e',' ','M','a','p','s', 0x00
            };
            uint8_t b5202[256];
            uint32_t bp = 0u;
            static const uint8_t v_cid[2]  = { 0x00, 0x10 };
            static const uint8_t v_idx[2]  = { 0x00, 0x0F }; /* idx 15 */
            static const uint8_t v_desc[]  = { 0xE4, 0xB8, 0x9C, 0xE6, 0xB5, 0xB7, 0xE8, 0xB7, 0xAF, 0x00 }; /* "东海路" */
            static const uint8_t v_mt[1]   = { 29u };        /* ROUNDABOUT_EXIT_2 */
            static const uint8_t v_side[1] = { 0x00 };       /* DrivingSide right */
            static const uint8_t v_jt[1]   = { 0x01 };       /* JunctionType roundabout */
            static const uint8_t v_a1[2]   = { 0xFF, 0xA6 }; /* -90 (raw) */
            static const uint8_t v_a2[2]   = { 0x00, 0x00 }; /*   0 (raw) */
            static const uint8_t v_a3[2]   = { 0x00, 0x5A }; /* +90 (raw) */
            static const uint8_t v_ex[2]   = { 0x00, 0x00 }; /* exit angle raw */
            struct rg_diag ld;
            memset(&ld, 0, sizeof ld);
            memset(&S, 0, sizeof S);
            S.cur_index = -1;

            rg_handle_5201(&S, 0, apple_5201, (uint32_t)sizeof apple_5201);
            rg_handle_5201(&S, 0, apple_5201, (uint32_t)sizeof apple_5201);

            ADD_TLV(b5202, bp, 0x00, v_cid,  2u);
            ADD_TLV(b5202, bp, 0x01, v_idx,  2u);
            ADD_TLV(b5202, bp, 0x02, v_desc, sizeof v_desc);
            ADD_TLV(b5202, bp, 0x03, v_mt,   1u);
            ADD_TLV(b5202, bp, 0x08, v_side, 1u);
            ADD_TLV(b5202, bp, 0x09, v_jt,   1u);
            ADD_TLV(b5202, bp, 0x0A, v_a1,   2u);
            ADD_TLV(b5202, bp, 0x0A, v_a2,   2u);
            ADD_TLV(b5202, bp, 0x0A, v_a3,   2u);
            ADD_TLV(b5202, bp, 0x0B, v_ex,   2u);

            g_diag_capture_n = 0;
            g_capture_count = 0;
            rg_handle_5202(&S, 0, b5202, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jcnt, ld);

            /* Verify: 1 chunk, 10 TLVs, src=1(apple), 0x08..0x0B all present, 3x 0x0A,
             * not truncated, stream bytes = 10*4 + (4+4+5+5+5+5) = 68 B,
             * v3func6e: t=29 w/ 0x0B=0 deg -> compass glyph 43 (12 o'clock) */
            CHECK(jcnt == 1 && (ld.c1 >> 16) == 15u && (ld.c1 & 0xFFFFu) == bp &&
                  (ld.c2 >> 16) == 10u && ((ld.c2 >> 8) & 0xFFu) == 29u &&
                  (ld.c2 & 0xFFu) == 1u && ld.pkt == 0u &&
                  (ld.err & 0x0Fu) == 0x0Fu && ((ld.err >> 8) & 0xFFu) == 3u &&
                  slen == 68u && sbuf[0] == 0x00u && sbuf[36] == 0x0Bu &&
                  g_capture.icon == 43u,
                  "v6d-a: synthetic roundabout 5202 w/ 0x0A/0x0B (cnt=%d ntlv=%u src=%u err=0x%x slen=%u icon=%u)",
                  jcnt, (unsigned)(ld.c2 >> 16), (unsigned)(ld.c2 & 0xFFu),
                  (unsigned)ld.err, (unsigned)slen, (unsigned)g_capture.icon);
        }

        /* 6d-b: synthetic 5202 WITHOUT 0x08..0x0B + unknown/Baidu source criteria */
        {
            static const uint8_t baidu_first[] = {
                0x00, 0x05, 0x00, 0x01, 0x03,
                0x00, 0x0B, 0x00, 0x13, 'B','a','i','d','u','M', 0x00
            };
            static const uint8_t baidu_sent[] = {
                0x00, 0x05, 0x00, 0x01, 0x01,
                0x00, 0x06, 0x00, 0x0D, 0xFF, 0xFF
            };
            uint8_t b5202[64];
            uint32_t bp = 0u;
            static const uint8_t v_cid[2] = { 0x00, 0x10 };
            static const uint8_t v_idx[2] = { 0x00, 0x02 };
            static const uint8_t v_mt[1]  = { 2u };
            struct rg_diag ld1, ld2;
            int jc1, jc2;
            memset(&ld1, 0, sizeof ld1);
            memset(&ld2, 0, sizeof ld2);
            memset(&S, 0, sizeof S);
            S.cur_index = -1;

            ADD_TLV(b5202, bp, 0x00, v_cid, 2u);
            ADD_TLV(b5202, bp, 0x01, v_idx, 2u);
            ADD_TLV(b5202, bp, 0x03, v_mt,  1u);

            /* Only 1x 5201 -> src MUST be 0 (blank, never guess) */
            rg_handle_5201(&S, 0, baidu_first, (uint32_t)sizeof baidu_first);
            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b5202, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jc1, ld1);

            /* 2x Baidu sentinel 5201 -> src MUST be 2 (baidu); new idx=3 */
            rg_handle_5201(&S, 0, baidu_sent, (uint32_t)sizeof baidu_sent);
            rg_handle_5201(&S, 0, baidu_sent, (uint32_t)sizeof baidu_sent);
            b5202[11] = 0x03u; /* idx 3 */
            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b5202, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jc2, ld2);

            CHECK(jc1 == 1 && (ld1.c2 & 0xFFu) == 0u && (ld1.err & 0x0Fu) == 0u &&
                  jc2 == 1 && (ld2.c2 & 0xFFu) == 2u && (ld2.err & 0x0Fu) == 0u &&
                  (ld2.c2 >> 16) == 3u && slen == 12u,
                  "v6d-b: no 0x08..0x0B absent + src blank@1sample(%u) then baidu(%u) ntlv=%u",
                  (unsigned)(ld1.c2 & 0xFFu), (unsigned)(ld2.c2 & 0xFFu),
                  (unsigned)(ld2.c2 >> 16));
        }

        /* 6d-c: truncated 5202 boundary safety (2-byte stub + len-overrun) */
        {
            uint8_t b_stub[20];
            uint32_t bp = 0u;
            static const uint8_t v_idx[2] = { 0x00, 0x12 };
            static const uint8_t v_mt[1]  = { 29u };
            struct rg_diag ld1, ld2;
            int jc1, jc2;
            memset(&ld1, 0, sizeof ld1);
            memset(&ld2, 0, sizeof ld2);
            memset(&S, 0, sizeof S);
            S.cur_index = -1;

            ADD_TLV(b_stub, bp, 0x01, v_idx, 2u); /* 6 B -> off 6 */
            ADD_TLV(b_stub, bp, 0x03, v_mt,  1u); /* 5 B -> off 11 */
            /* 2-byte trailing stub at off 11 (like real 64 B cut 00 05) */
            b_stub[bp++] = 0x00; b_stub[bp++] = 0x05;
            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b_stub, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jc1, ld1);

            /* Full 4B header whose tl=12 overruns blen at off 11 */
            b_stub[11] = 0x00; b_stub[12] = 0x0C;
            b_stub[13] = 0x00; b_stub[14] = 0x0B;
            b_stub[15] = 0x12; b_stub[16] = 0x34;
            b_stub[5] = 0x13u; /* idx 19 */
            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b_stub, 17u);
            REASSEMBLE_STAGE19(sbuf, slen, jc2, ld2);

            CHECK(jc1 == 1 && (ld1.c2 >> 16) == 2u && ld1.pkt == (0x80000000u | 11u) &&
                  jc2 == 1 && (ld2.c2 >> 16) == 2u && ld2.pkt == (0x80000000u | 11u),
                  "v6d-c: truncated 5202 stops safely (stub pkt=0x%x overrun pkt=0x%x)",
                  (unsigned)ld1.pkt, (unsigned)ld2.pkt);
        }

        /* 6d-d: >24 TLVs (28 TLVs: 16x 0x0A + tail 0x0B + tail 0x01/0x03) unbounded multi-chunk */
        {
            uint8_t b_big[512];
            uint32_t bp = 0u;
            uint32_t k;
            static const uint8_t v_cid[2]  = { 0x00, 0x10 };
            static const uint8_t v_side[1] = { 0x00 };
            static const uint8_t v_jt[1]   = { 0x01 };
            static const uint8_t v_ex[2]   = { 0x00, 0xB4 }; /* 180 raw */
            static const uint8_t v_idx[2]  = { 0x00, 0x2A }; /* idx 42 at TAIL */
            static const uint8_t v_mt[1]   = { 31u };        /* EXIT_4 at TAIL */
            uint8_t dummy[1] = { 0x00 };
            uint8_t out_mt = 0xFFu;
            struct rg_diag ld;
            memset(&ld, 0, sizeof ld);
            memset(&S, 0, sizeof S);
            S.cur_index = -1;

            ADD_TLV(b_big, bp, 0x00, v_cid, 2u);            /* #1 */
            for (k = 0u; k < 7u; k++)                       /* #2..#8: dummy 0x20..0x26 */
                ADD_TLV(b_big, bp, (uint16_t)(0x20u + k), dummy, 1u);
            ADD_TLV(b_big, bp, 0x08, v_side, 1u);           /* #9 */
            ADD_TLV(b_big, bp, 0x09, v_jt,   1u);           /* #10 */
            for (k = 0u; k < 15u; k++) {                    /* #11..#25: 15x 0x0A */
                uint8_t ang[2] = { 0x00, (uint8_t)(k * 15u) };
                ADD_TLV(b_big, bp, 0x0A, ang, 2u);
            }
            ADD_TLV(b_big, bp, 0x0B, v_ex,  2u);            /* #26 */
            ADD_TLV(b_big, bp, 0x01, v_idx, 2u);            /* #27 (past old 12 & 24 caps!) */
            ADD_TLV(b_big, bp, 0x03, v_mt,  1u);            /* #28 (past old 12 & 24 caps!) */

            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b_big, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jcnt, ld);

            /* 28*4 = 112 B inventory + (4 + 4 + 15*5 + 5) = 88 B raw = 200 B -> 2 chunks */
            CHECK(jcnt == 2 && (ld.c2 >> 16) == 28u &&
                  (ld.c1 >> 16) == 42u && ((ld.c2 >> 8) & 0xFFu) == 31u &&
                  ((ld.err >> 8) & 0xFFu) == 15u && (ld.err & 0x0Fu) == 0x0Fu &&
                  slen == 200u && rg_m_find(&S, 42u, &out_mt) && out_mt == 31u,
                  "v6d-d: 28 TLVs unbounded multi-chunk (chunks=%d ntlv=%u slen=%u tail_idx=%u tail_mt=%u)",
                  jcnt, (unsigned)(ld.c2 >> 16), (unsigned)slen,
                  (unsigned)(ld.c1 >> 16), (unsigned)out_mt);
        }

        /* 6d-e: keyed dedup ring suppresses exact repeats, emits on change & after clear */
        {
            uint8_t b5202[64];
            uint32_t bp = 0u;
            static const uint8_t v_idx[2] = { 0x00, 0x07 };
            static const uint8_t v_mt[1]  = { 29u };
            static const uint8_t v_ex1[2] = { 0x00, 0x5A };
            struct rg_diag ld;
            int jc1, jc2, jc3, jc4;
            memset(&S, 0, sizeof S);
            S.cur_index = -1;

            ADD_TLV(b5202, bp, 0x01, v_idx, 2u);
            ADD_TLV(b5202, bp, 0x03, v_mt,  1u);
            ADD_TLV(b5202, bp, 0x0B, v_ex1, 2u);

            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b5202, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jc1, ld);

            /* Identical repeat -> suppressed (0 records) */
            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b5202, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jc2, ld);

            /* Change 0x0B value -> re-emitted (1 record) */
            b5202[bp - 1u] = 0xB4u;
            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b5202, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jc3, ld);

            /* Clear route (rg_m_clear) -> same frame re-emitted (1 record) */
            rg_m_clear(&S);
            g_diag_capture_n = 0;
            rg_handle_5202(&S, 0, b5202, bp);
            REASSEMBLE_STAGE19(sbuf, slen, jc4, ld);

            CHECK(jc1 == 1 && jc2 == 0 && jc3 == 1 && jc4 == 1,
                  "v6d-e: keyed dedup ring (first=%d repeat=%d changed=%d after_clear=%d)",
                  jc1, jc2, jc3, jc4);
        }

        /* ---- v3func6e (2026-12-18): roundabout exit angle -> 38..49 & 6d fixes ---- */

        /* Helper: emit synthetic 5202 with optional 0x0B, then 5201 selecting idx */
        #define SEND_RB_5202(ix, mtv, has_b, angv) do { \
            uint8_t _b[64]; uint32_t _p = 0u; \
            uint8_t _vi[2] = { (uint8_t)((ix) >> 8), (uint8_t)((ix) & 0xFFu) }; \
            uint8_t _vt[1] = { (uint8_t)(mtv) }; \
            uint8_t _va[2] = { (uint8_t)(((uint16_t)(int16_t)(angv)) >> 8), \
                               (uint8_t)(((uint16_t)(int16_t)(angv)) & 0xFFu) }; \
            ADD_TLV(_b, _p, 0x01, _vi, 2u); \
            ADD_TLV(_b, _p, 0x03, _vt, 1u); \
            if (has_b) ADD_TLV(_b, _p, 0x0B, _va, 2u); \
            rg_handle_5202(&S, 0, _b, _p); \
        } while (0)

        #define SELECT_5201(ix, dm) do { \
            uint8_t _p1[] = { \
                0x00, 0x05, 0x00, 0x01, 0x01, \
                0x00, 0x08, 0x00, 0x0A, 0x00, 0x00, (uint8_t)((dm) >> 8), (uint8_t)((dm) & 0xFFu), \
                0x00, 0x06, 0x00, 0x0D, (uint8_t)((ix) >> 8), (uint8_t)((ix) & 0xFFu) \
            }; \
            rg_handle_5201(&S, 0, _p1, (uint32_t)sizeof _p1); \
        } while (0)

        /* 6e-a: 4 attested Donghai roundabout exit angles (-179/-58/0/+113 -> 49/45/43/39) */
        {
            static const int16_t  angs[4] = { -179, -58, 0, 113 };
            static const uint8_t  mts[4]  = {   31,  30, 29,  28 };
            static const uint8_t  want[4] = {   49,  45, 43,  39 };
            uint8_t got[4];
            int k, all_ok = 1;
            memset(&S, 0, sizeof S);
            S.cur_index = -1;
            for (k = 0; k < 4; k++) {
                SEND_RB_5202(10 + k, mts[k], 1, angs[k]);
                SELECT_5201(10 + k, 200 - k * 20);
                got[k] = g_capture.icon;
                if (got[k] != want[k]) all_ok = 0;
            }
            CHECK(all_ok,
                  "v6e-a: Donghai 4 exits -179/-58/0/+113 -> %u/%u/%u/%u (want 49/45/43/39)",
                  (unsigned)got[0], (unsigned)got[1], (unsigned)got[2], (unsigned)got[3]);
        }

        /* 6e-b: all 12 calibrated sectors + +-15 deg sector boundaries */
        {
            static const struct { int16_t a; uint8_t w; } cases[] = {
                /* 12 sector centers */
                { -180, 49 }, { +180, 49 },
                { +150, 38 }, { +120, 39 }, {  +90, 40 },
                {  +60, 41 }, {  +30, 42 }, {    0, 43 },
                {  -30, 44 }, {  -60, 45 }, {  -90, 46 },
                { -120, 47 }, { -150, 48 },
                /* +-15 deg boundaries around 12 o'clock (0 deg -> 43) */
                {  +14, 43 }, {  +15, 43 }, {  +16, 42 },
                {  -14, 43 }, {  -15, 44 }, {  -16, 44 },
                /* +-15 deg boundaries around 3 o'clock (+90 deg -> 40: alpha in [+76,+105]) */
                {  +76, 40 }, {  +75, 41 }, { +105, 40 }, { +106, 39 },
                /* +-15 deg boundaries around 9 o'clock (-90 deg -> 46: alpha in [-104,-75]) */
                {  -75, 46 }, {  -74, 45 }, { -105, 47 }, { -104, 46 },
                /* +-15 deg boundaries around 6 o'clock (+-180 deg -> 49: [-180,-165] U [+166,+180]) */
                { +166, 49 }, { +165, 38 }, { -165, 49 }, { -164, 48 },
            };
            int k, bad = 0;
            for (k = 0; k < (int)(sizeof cases / sizeof cases[0]); k++) {
                uint8_t g = rg_rb_icon_from_angle(cases[k].a);
                if (g != cases[k].w) {
                    printf("  FAIL boundary alpha=%d got=%u want=%u\n",
                           (int)cases[k].a, (unsigned)g, (unsigned)cases[k].w);
                    bad++;
                }
            }
            CHECK(bad == 0,
                  "v6e-b: all 12 sectors + +-15 deg boundaries (%d cases, bad=%d)",
                  (int)(sizeof cases / sizeof cases[0]), bad);
        }

        /* 6e-c: fallback to 1 when 0x0B absent or sentinel 1000; normal t=1/2 untouched */
        {
            uint8_t ic_no_b, ic_sent, ic_t1, ic_t2;
            memset(&S, 0, sizeof S);
            S.cur_index = -1;
            SEND_RB_5202(1, 31, 0, 0);      /* t=31 without 0x0B -> 1 */
            SELECT_5201(1, 250);
            ic_no_b = g_capture.icon;

            SEND_RB_5202(2, 29, 1, 1000);   /* t=29 with sentinel 1000 -> 1 */
            SELECT_5201(2, 220);
            ic_sent = g_capture.icon;

            SEND_RB_5202(3, 1, 1, -99);     /* normal left turn w/ 0x0B -> still 2 */
            SELECT_5201(3, 200);
            ic_t1 = g_capture.icon;

            SEND_RB_5202(4, 2, 1, 93);      /* normal right turn w/ 0x0B -> still 3 */
            SELECT_5201(4, 180);
            ic_t2 = g_capture.icon;

            CHECK(ic_no_b == 1u && ic_sent == 1u && ic_t1 == 2u && ic_t2 == 3u,
                  "v6e-c: fallback no_0x0B=%u sentinel1000=%u normal_t1=%u normal_t2=%u",
                  (unsigned)ic_no_b, (unsigned)ic_sent, (unsigned)ic_t1, (unsigned)ic_t2);
        }

        /* 6e-d: exact 2026-12-18 Donghai replay: idx3/4 t=6 -> idx5 t=31(no 0x0B) -> idx6 t=31(-179) -> idx7 t=14 */
        {
            uint8_t ic_idx4, ic_idx6, ic_idx7;
            memset(&S, 0, sizeof S);
            S.cur_index = -1;
            SEND_RB_5202(3, 6,  0,    0);
            SEND_RB_5202(4, 6,  0,    0);
            SEND_RB_5202(5, 31, 0,    0);   /* angle-less placeholder */
            SEND_RB_5202(6, 31, 1, -179);   /* real Donghai exit 4 */
            SEND_RB_5202(7, 14, 1,   13);   /* post-roundabout keep right */

            SELECT_5201(4, 231);            /* entering roundabout -> preview idx6 = 49 */
            ic_idx4 = g_capture.icon;
            SELECT_5201(6, 277);            /* on exit 4 -> 49 */
            ic_idx6 = g_capture.icon;
            SELECT_5201(7, 2899);           /* post-roundabout -> 5 (keep right) */
            ic_idx7 = g_capture.icon;

            CHECK(ic_idx4 == 49u && ic_idx6 == 49u && ic_idx7 == 5u,
                  "v6e-d: Donghai replay t=6 preview skips angle-less idx5 -> 49/49/5 (got %u/%u/%u)",
                  (unsigned)ic_idx4, (unsigned)ic_idx6, (unsigned)ic_idx7);
        }

        /* 6e-e: t=6 stops on non-roundabout maneuver (never borrows across junctions/routes) */
        {
            uint8_t ic_blocked, ic_after_clear;
            memset(&S, 0, sizeof S);
            S.cur_index = -1;
            SEND_RB_5202(10, 6,  0,    0);  /* t=6 */
            SEND_RB_5202(11, 2,  1,   90);  /* non-roundabout right turn -> barrier! */
            SEND_RB_5202(12, 31, 1, -179);  /* next roundabout -> must NOT be borrowed */
            SELECT_5201(10, 150);
            ic_blocked = g_capture.icon;

            /* Hard clear -> fresh route with lone t=6 -> must stay 1 */
            rg_m_clear(&S);
            SEND_RB_5202(10, 6, 0, 0);
            SELECT_5201(10, 140);
            ic_after_clear = g_capture.icon;

            CHECK(ic_blocked == 1u && ic_after_clear == 1u,
                  "v6e-e: t=6 preview stops at non-roundabout (%u) and after clear (%u)",
                  (unsigned)ic_blocked, (unsigned)ic_after_clear);
        }

        /* 6e-f: two 6d bugfixes: (1) state=0 does not veto Apple src; (2) rg_handle total-6 no false truncated@ */
        {
            static const uint8_t st0_no13[] = {
                0x00, 0x06, 0x00, 0x00, 0x00, 0x10,
                0x00, 0x05, 0x00, 0x01, 0x00
            };
            static const uint8_t st1_apple[] = {
                0x00, 0x05, 0x00, 0x01, 0x01,
                0x00, 0x06, 0x00, 0x0D, 0x00, 0x06,
                0x00, 0x0F, 0x00, 0x13, 'A','p','p','l','e',' ','M','a','p','s', 0x00
            };
            uint8_t wire5202[64];
            uint32_t wp = 4u; /* [0..1]=total(incl 0x4040), [2..3]=0x5202, [4..]=body */
            static const uint8_t v_idx[2] = { 0x00, 0x06 };
            static const uint8_t v_mt[1]  = { 31u };
            static const uint8_t v_ex[2]  = { 0xFF, 0x4D };
            struct rg_diag ld;
            int jc;
            memset(&ld, 0, sizeof ld);
            memset(&S, 0, sizeof S);
            S.cur_index = -1;

            /* 2x state=0 init frames without 0x13, then 2x state=1 Apple frames */
            rg_handle_5201(&S, 0, st0_no13, (uint32_t)sizeof st0_no13);
            rg_handle_5201(&S, 0, st0_no13, (uint32_t)sizeof st0_no13);
            rg_handle_5201(&S, 0, st1_apple, (uint32_t)sizeof st1_apple);
            rg_handle_5201(&S, 0, st1_apple, (uint32_t)sizeof st1_apple);

            ADD_TLV(wire5202, wp, 0x01, v_idx, 2u);
            ADD_TLV(wire5202, wp, 0x03, v_mt,  1u);
            ADD_TLV(wire5202, wp, 0x0B, v_ex,  2u);
            /* iAP2 MessageLength = 2 (0x4040) + 2 (len) + 2 (id) + body_len = wp + 2 */
            {
                uint32_t msg_len = wp + 2u;
                wire5202[0] = (uint8_t)(msg_len >> 8);
                wire5202[1] = (uint8_t)(msg_len & 0xFFu);
                wire5202[2] = 0x52u;
                wire5202[3] = 0x02u;
                /* 2 trailing garbage bytes outside real body, simulating old total-4 bug */
                wire5202[wp] = 0x03u;
                wire5202[wp + 1u] = 0x48u;
            }
            g_diag_capture_n = 0;
            rg_handle(0, 0, wire5202);
            REASSEMBLE_STAGE19(sbuf, slen, jc, ld);

            CHECK(jc == 1 && (ld.c2 & 0xFFu) == 1u && ld.pkt == 0u &&
                  (ld.c1 & 0xFFFFu) == (wp - 4u) && g_capture.icon == 49u,
                  "v6e-f: state=0 ignored -> src=apple(%u), rg_handle total-6 -> pkt=0x%x blen=%u icon=%u",
                  (unsigned)(ld.c2 & 0xFFu), (unsigned)ld.pkt,
                  (unsigned)(ld.c1 & 0xFFFFu), (unsigned)g_capture.icon);
        }

        /* 6f-a: Baidu Donghai roundabout t=19 (no 0x0B) -> icon=49; normal U-turns t=4/18/26 -> 13 */
        {
            uint8_t ic19, ic4, ic18, ic26;
            memset(&S, 0, sizeof S);
            S.cur_index = -1;
            SEND_RB_5202(62, 19, 0, 0);
            SELECT_5201(62, 210);
            ic19 = g_capture.icon;

            SEND_RB_5202(63, 4, 0, 0);
            SELECT_5201(63, 180);
            ic4 = g_capture.icon;

            SEND_RB_5202(64, 18, 0, 0);
            SELECT_5201(64, 160);
            ic18 = g_capture.icon;

            SEND_RB_5202(65, 26, 0, 0);
            SELECT_5201(65, 140);
            ic26 = g_capture.icon;

            CHECK(ic19 == 49u && ic4 == 13u && ic18 == 13u && ic26 == 13u,
                  "v6f-a: t=19 -> 49 (got %u), normal U-turns t=4/18/26 -> 13/13/13 (got %u/%u/%u)",
                  (unsigned)ic19, (unsigned)ic4, (unsigned)ic18, (unsigned)ic26);
        }

        /* 6f-b: 54-byte rg_maneuver_icon byte-for-byte check vs v3func6e (only [19]: 0x0d -> 0x31) */
        {
            static const uint8_t map6e[54] = {
                0x01,0x02,0x03,0x01,0x0d,0x01,0x01,0x01,0x07,0x01,0x0c,0x01,0x0c,0x04,0x05,0x01,
                0x01,0x01,0x0d,0x0d,0x02,0x03,0x15,0x14,0x61,0x62,0x0d,0x0c,0x01,0x01,0x01,0x01,
                0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x0b,
                0x09,0x04,0x05,0x01,0x04,0x05
            };
            int k, diffs = 0, diff_idx = -1;
            for (k = 0; k < 54; k++) {
                if (rg_maneuver_icon[k] != map6e[k]) {
                    diffs++;
                    diff_idx = k;
                }
            }
            CHECK(diffs == 1 && diff_idx == 19 && rg_maneuver_icon[19] == 0x31u,
                  "v6f-b: 54B icon_map diff vs 6e: diffs=%d idx=%d val=0x%02x (want 1, 19, 0x31)",
                  diffs, diff_idx, (unsigned)rg_maneuver_icon[19]);
        }

        #undef SEND_RB_5202
        #undef SELECT_5201
        #undef ADD_TLV
        #undef REASSEMBLE_STAGE19
    }

    printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "ALL PASS",
           failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
