/*
 * cphudd_host_test.c -- host acceptance harness compiling REAL cphudd.c
 * (v3func6a Item 2: mirror logic removed; #define RG_HOST_TEST 1 + #include "cphudd.c",
 * matching rg_dump_test.c's pattern on the blob side).
 *
 * Build:
 *   .venv/bin/python -m ziglang cc -O2 -Wall -Wextra -Werror -Wno-unused-function \
 *     -Ipkg -o pkg/cphudd_host_test pkg/cphudd_host_test.c
 *
 * Exercises the ACTUAL production functions in cphudd.c:
 *   - Feature 2: apply_frame(), lane_resend_tick() (14-window fix1 replay)
 *   - Feature 4: rp_try_arm(), rp_record(), rp_rec_tick(), rp_rec_on_new_session()
 *   - v3func6 Item 2: sdcopy_file() incremental tail append
 *   - v3func6 Item 4: send_hide_ex() redundant zero8 725d suppression
 *   - v3func6 Item 5: settle_wait_ready() TCP readiness probe fast-path & timeout
 *   - v3func6 Item 7: 725e knock rule (lane_valid==1 && dist>1000 -> 900)
 */
#define RG_HOST_TEST 1
#include "cphudd.c"

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                   printf(__VA_ARGS__); printf("\n"); g_fail++; } \
    else { printf("ok: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---- Host test hooks referenced by cphudd.c under RG_HOST_TEST ---- */
unsigned g_host_lane_n = 0;
static long g_sim_ms = 1000000L;
static long g_sim_up_s = 10L;
static char g_mock_mounts[512];

static char g_log_lines[512][1024];
static int  g_log_n = 0;

static void host_dlog_v(const char *fmt, va_list ap)
{
    if (g_log_n >= 512) return;
    vsnprintf(g_log_lines[g_log_n++], sizeof g_log_lines[0], fmt, ap);
}

static long host_ms(void) { return g_sim_ms; }
static long host_uptime_s(void) { return g_sim_up_s; }
static void host_sleep_ms(long ms) { g_sim_ms += ms; }

struct wire_lane_ev { long ms; uint8_t lane8[8]; };
static struct wire_lane_ev g_wire_lanes[2048];
static int g_wire_lane_n = 0;
static uint16_t g_wire_dists[2048];
static int g_wire_dist_n = 0;
static int g_wire_arrow_n = 0;

static void host_send_arrow(uint16_t icon) { (void)icon; g_wire_arrow_n++; }
static void host_send_distance(uint16_t d)
{
    if (g_wire_dist_n < 2048) g_wire_dists[g_wire_dist_n++] = d;
}
static void host_send_lane(const uint8_t l[8])
{
    if (g_wire_lane_n < 2048) {
        g_wire_lanes[g_wire_lane_n].ms = g_sim_ms;
        memcpy(g_wire_lanes[g_wire_lane_n].lane8, l, 8);
        g_wire_lane_n++;
    }
}

static int host_find_mount(char *out, size_t outlen)
{
    FILE *m = fopen(g_mock_mounts, "r");
    char line[512], first[512];
    int have_first = 0;
    if (!m) return 0;
    first[0] = '\0';
    while (fgets(line, sizeof line, m)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        nl = strchr(line, '\r');
        if (nl) *nl = '\0';
        if (!line[0]) continue;
        if (strstr(line, "usbstorage")) {
            snprintf(out, outlen, "%s", line);
            fclose(m);
            return 1;
        }
        if (!have_first) {
            snprintf(first, sizeof first, "%s", line);
            have_first = 1;
        }
    }
    fclose(m);
    if (have_first) { snprintf(out, outlen, "%s", first); return 1; }
    return 0;
}

static int host_mount_is_live(const char *dir)
{
    FILE *m = fopen(g_mock_mounts, "r");
    char line[512];
    int ok = 0;
    if (!m || !dir || !dir[0]) return 0;
    while (fgets(line, sizeof line, m)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = '\0';
        nl = strchr(line, '\r'); if (nl) *nl = '\0';
        if (strcmp(line, dir) == 0) { ok = 1; break; }
    }
    fclose(m);
    return ok;
}

static int g_probe_attempt = 0;
static int g_probe_ready_at = 1;
static int host_devicemgr_port_ready(uint16_t port)
{
    (void)port;
    g_probe_attempt++;
    return (g_probe_attempt >= g_probe_ready_at) ? 1 : 0;
}

static void write_mounts(const char *content)
{
    FILE *f = fopen(g_mock_mounts, "w");
    if (f) { fputs(content, f); fclose(f); }
}

static void reset_rec_state(void)
{
    g_rec_state = REC_IDLE;
    g_rec_n = 0;
    g_rec_full = 0;
    g_rec_last = 0;
    g_rec_retry_last = 0;
    g_rec_retry_until = 0;
    g_rec_path[0] = '\0';
    g_rec_dir[0] = '\0';
    g_rec_prev_dir[0] = '\0';
    g_ls_dir[0] = '\0';
}

int main(void)
{
    /* Verify compiled production build tag */
    CHECK(strstr(CPHUDD_BUILD, "+v3func6e") != NULL &&
          strstr(CPHUDD_BUILD, "v3diag2kfb") == NULL,
          "v6e-build: compiled real cphudd.c build tag=%s (no v3diag2kfb)", CPHUDD_BUILD);

    /* ==== PART 1: Feature 2 replay of all 14 fix1 windows (real apply_frame + lane_resend_tick) ==== */
    {
        static const int durs[14] = { 30, 10, 46, 14, 89, 17, 17, 29, 17, 35, 68, 11, 11, 14 };
        struct shown_state sh;
        struct rg_pkt p;
        int w, s, t_ms, clear_logs = 0, show_logs = 0, wire_clears = 0, wire_shows = 0;
        int expected_shows = 0;

        reset_rec_state();
        memset(&sh, 0, sizeof sh);
        g_wire_lane_n = 0; g_log_n = 0; g_host_lane_n = 0;
        g_sim_ms = 10000L;

        for (w = 0; w < 14; w++) {
            for (t_ms = 0; t_ms < 5000; t_ms += 250) {
                g_sim_ms += 250;
                lane_resend_tick(&sh);
            }
            memset(&p, 0, sizeof p);
            p.magic0 = 'R'; p.magic1 = 'G'; p.version = 1;
            p.flags = RG_F_VISIBLE | RG_F_LANE_VALID;
            p.icon = 2; p.distance_m = 500;
            p.lane8[0] = 0x16; p.lane8[1] = 0x01; p.lane8[2] = (uint8_t)(w + 1);
            apply_frame(&p, &sh);
            for (s = 0; s < durs[w] * 4; s++) {
                g_sim_ms += 250;
                if (s == durs[w] * 4 - 1) {
                    p.flags = RG_F_VISIBLE;
                    apply_frame(&p, &sh);
                }
                lane_resend_tick(&sh);
            }
            expected_shows += durs[w];
        }
        p.flags = 0;
        apply_frame(&p, &sh);

        for (w = 0; w < g_log_n; w++) {
            if (strstr(g_log_lines[w], " clear")) clear_logs++;
            else if (strncmp(g_log_lines[w], "lane #", 6) == 0) show_logs++;
        }
        for (w = 0; w < g_wire_lane_n; w++) {
            int z = 1, k;
            for (k = 0; k < 8; k++) if (g_wire_lanes[w].lane8[k]) z = 0;
            if (z) wire_clears++; else wire_shows++;
        }
        CHECK(show_logs == 14, "f2-replay: 14 forward lane # log lines (got %d)", show_logs);
        CHECK(clear_logs == 14, "f2-replay: 14 `lane #... clear` log lines, none for hide (got %d)", clear_logs);
        CHECK(g_host_lane_n == 28, "f2-replay: shared counter lane_n == 28 (got %u)", g_host_lane_n);
        CHECK(wire_clears == 14, "f2-replay: 14 window clears + 0 redundant route-end hide zero8 == 14 (got %d)", wire_clears);
        CHECK(wire_shows == expected_shows, "f2-replay: 1 Hz resends exact match %d == %d",
              wire_shows, expected_shows);
    }

    /* ==== PART 2: Feature 4 rgframes re-arm (real rp_try_arm / rp_record / rp_rec_tick) ==== */
    {
        const char *base = "rearm_sim_tmp";
        char d_usb0[256], d_usb1[256], d_sd[256], f_usb0[300], f_usb1[300], f_sd[300];
        struct rg_pkt p;
        struct stat st;
        char mtxt[1024];

        mkdir(base, 0755);
        snprintf(g_mock_mounts, sizeof g_mock_mounts, "%s/mounts.txt", base);
        snprintf(d_usb0, sizeof d_usb0, "%s/hub_usbstorage0", base);
        snprintf(d_usb1, sizeof d_usb1, "%s/hub_usbstorage1", base);
        snprintf(d_sd,   sizeof d_sd,   "%s/hub_sdcard0",     base);
        snprintf(f_usb0, sizeof f_usb0, "%s/%s", d_usb0, RP_FRAMES);
        snprintf(f_usb1, sizeof f_usb1, "%s/%s", d_usb1, RP_FRAMES);
        snprintf(f_sd,   sizeof f_sd,   "%s/%s", d_sd,   RP_FRAMES);

        remove(f_usb0); remove(f_usb1); remove(f_sd);
        rmdir(d_usb0); rmdir(d_usb1); rmdir(d_sd);
        mkdir(d_usb0, 0755); mkdir(d_sd, 0755);

        /* (a) Arm on usb0, write 2 frames, delete usb0 -> re-arm to sd in 5 s */
        snprintf(mtxt, sizeof mtxt, "%s\n%s\n", d_sd, d_usb0);
        write_mounts(mtxt);
        reset_rec_state();
        g_sim_up_s = 10;
        CHECK(rp_try_arm(0) == 1 && strcmp(g_rec_dir, d_usb0) == 0,
              "f4-del: initially armed on usb0");
        memset(&p, 0, sizeof p); p.magic0 = 'R'; p.magic1 = 'G'; p.version = 1;
        rp_record(&p); rp_record(&p);
        CHECK(g_rec_n == 2, "f4-del: recorded 2 frames on usb0 (got %u)", g_rec_n);

        remove(f_usb0); rmdir(d_usb0);
        snprintf(mtxt, sizeof mtxt, "%s\n", d_sd);
        write_mounts(mtxt);
        rp_record(&p);
        CHECK(g_rec_state == REC_REARM, "f4-del: write failure enters REC_REARM (not REC_STOP)");
        g_sim_up_s = 15;
        rp_rec_tick();
        CHECK(g_rec_state == REC_ON && strcmp(g_rec_dir, d_sd) == 0,
              "f4-del: re-armed on fallback sd within 5 s (state=%d dir=%s)", g_rec_state, g_rec_dir);
        rp_record(&p);
        CHECK(stat(f_sd, &st) == 0 && st.st_size == 38,
              "f4-del: appended 38 B frame on fallback sd (size=%ld)", (long)st.st_size);

        /* (b) Rename mount (usb0 -> usb1) -> re-arm to usb1 in 5 s */
        mkdir(d_usb0, 0755);
        snprintf(mtxt, sizeof mtxt, "%s\n%s\n", d_sd, d_usb0);
        write_mounts(mtxt);
        reset_rec_state();
        g_sim_up_s = 20;
        CHECK(rp_try_arm(0) == 1 && strcmp(g_rec_dir, d_usb0) == 0,
              "f4-ren: armed on usb0");
        rp_record(&p);
        CHECK(rename(d_usb0, d_usb1) == 0, "f4-ren: renamed usb0 -> usb1");
        snprintf(mtxt, sizeof mtxt, "%s\n%s\n", d_sd, d_usb1);
        write_mounts(mtxt);
        rp_record(&p);
        CHECK(g_rec_state == REC_REARM, "f4-ren: old usb0 fails -> REC_REARM");
        g_sim_up_s = 25;
        rp_rec_tick();
        CHECK(g_rec_state == REC_ON && strcmp(g_rec_dir, d_usb1) == 0,
              "f4-ren: re-armed onto renamed usb1 in 5 s (dir=%s)", g_rec_dir);
        rp_record(&p);
        CHECK(stat(f_usb1, &st) == 0 && st.st_size == 76 && g_rec_n == 2,
              "f4-ren: O_APPEND preserved existing 38 B + added 38 B = 76 B (size=%ld n=%u)",
              (long)st.st_size, g_rec_n);

        /* (c) Exhaust >10 min window -> REC_SLEEP -> new RG session retries immediately */
        write_mounts("");
        remove(f_usb1); rmdir(d_usb1);
        g_sim_up_s = 595;
        rp_record(&p);
        g_sim_up_s = 605;
        rp_rec_tick();
        CHECK(g_rec_state == REC_SLEEP, "f4-sess: exhausted window enters REC_SLEEP (state=%d)", g_rec_state);
        snprintf(mtxt, sizeof mtxt, "%s\n", d_sd);
        write_mounts(mtxt);
        rp_rec_on_new_session();
        CHECK(g_rec_state == REC_ON && strcmp(g_rec_dir, d_sd) == 0,
              "f4-sess: new RG session re-arms from REC_SLEEP");

        reset_rec_state();
        remove(f_sd); remove(g_mock_mounts);
        rmdir(d_sd); rmdir(base);
    }

    /* ==== PART 3: v3func6 Item 2 sdcopy incremental tail append (real sdcopy_file) ==== */
    {
        const char *fsrc = "./_v6_sdcopy_src.txt";
        const char *fdst = "./_v6_sdcopy_dst.txt";
        FILE *f;
        char chunk[518];
        long written_after_p1 = 0, b = 0;
        int pass;

        remove(fsrc); remove(fdst);
        f = fopen(fsrc, "wb");
        if (f) {
            char blk[1024];
            memset(blk, 'A', sizeof blk);
            for (pass = 0; pass < 987; pass++) fwrite(blk, 1, sizeof blk, f);
            fclose(f);
        }
        /* Pass 1: full initial copy via real sdcopy_file() */
        (void)sdcopy_file(fsrc, fdst, &b);
        memset(chunk, 'B', sizeof chunk);
        for (pass = 0; pass < 66; pass++) {
            f = fopen(fsrc, "ab");
            if (f) { fwrite(chunk, 1, sizeof chunk, f); fclose(f); }
            b = 0;
            if (sdcopy_file(fsrc, fdst, &b))
                written_after_p1 += b;
        }
        {
            struct stat st_s, st_d;
            int eq = (stat(fsrc, &st_s) == 0 && stat(fdst, &st_d) == 0 && st_s.st_size == st_d.st_size);
            CHECK(written_after_p1 == 66L * 518L && eq,
                  "v6-i2: real sdcopy_file 66 passes wrote %ld B (34 KB vs ~65 MB full rewrite), dst==src",
                  written_after_p1);
        }
        remove(fsrc); remove(fdst);
    }

    /* ==== PART 4: v3func6 Item 4 hide redundant zero8 725d suppression (real apply_frame) ==== */
    {
        struct shown_state sh;
        struct rg_pkt p;
        memset(&sh, 0, sizeof sh);
        g_wire_lane_n = 0; g_wire_dist_n = 0; g_wire_arrow_n = 0;

        memset(&p, 0, sizeof p);
        p.magic0 = 'R'; p.magic1 = 'G'; p.version = 1;
        p.flags = RG_F_VISIBLE; p.icon = 2; p.distance_m = 400;
        apply_frame(&p, &sh);
        p.flags = 0;
        apply_frame(&p, &sh);
        CHECK(g_wire_lane_n == 0,
              "v6-i4a: hide while already cleared emits 0 redundant zero8 725d (got %d)",
              g_wire_lane_n);

        p.flags = RG_F_VISIBLE | RG_F_LANE_VALID; p.icon = 2; p.distance_m = 400;
        p.lane8[0] = 0x01; p.lane8[1] = 0x16;
        apply_frame(&p, &sh);
        g_wire_lane_n = 0;
        p.flags = 0;
        apply_frame(&p, &sh);
        CHECK(g_wire_lane_n == 1 && g_wire_lanes[0].lane8[0] == 0x00,
              "v6-i4b: hide while lane on screen emits exactly 1 zero8 725d (got %d)",
              g_wire_lane_n);
    }

    /* ==== PART 5: v3func6 Item 5 settle readiness probe (real settle_wait_ready) ==== */
    {
        int probe_hits[3] = { 1, 3, 999 };
        long elapsed_ms[3];
        int rc[3];
        int ci;
        for (ci = 0; ci < 3; ci++) {
            long t0 = g_sim_ms;
            g_probe_attempt = 0;
            g_probe_ready_at = probe_hits[ci];
            rc[ci] = settle_wait_ready(DEVICEMGR_TCP_PORT, SETTLE_MAX_SEC);
            elapsed_ms[ci] = g_sim_ms - t0;
        }
        CHECK(rc[0] == 1 && rc[1] == 1 && rc[2] == 0 &&
              elapsed_ms[0] == 0 && elapsed_ms[1] == 1000 && elapsed_ms[2] == 20000,
              "v6-i5: real settle_wait_ready ready@1=%ldms ready@3=%ldms timeout=%ldms",
              elapsed_ms[0], elapsed_ms[1], elapsed_ms[2]);
    }

    /* ==== PART 6: v3func6 Item 7 725e knock rule (real apply_frame) ==== */
    {
        struct shown_state sh;
        struct rg_pkt p;
        int k, knock_on = 0, knock_off = 0;

        memset(&sh, 0, sizeof sh);
        g_wire_lane_n = 0; g_wire_dist_n = 0; g_log_n = 0;

        memset(&p, 0, sizeof p);
        p.magic0 = 'R'; p.magic1 = 'G'; p.version = 1;
        p.flags = RG_F_VISIBLE | RG_F_LANE_VALID; p.icon = 2; p.distance_m = 8800;
        p.lane8[0] = 0x01; p.lane8[1] = 0x01; p.lane8[2] = 0x16;
        apply_frame(&p, &sh);
        CHECK(g_wire_dist_n == 1 && g_wire_dists[0] == 900u &&
              g_wire_lane_n == 1 && memcmp(g_wire_lanes[0].lane8, p.lane8, 8) == 0,
              "v6-i7a: lane_valid=1 dist=8800 knocks 725e->900, lane8 unchanged (got %u)",
              (unsigned)g_wire_dists[0]);

        p.distance_m = 8750;
        apply_frame(&p, &sh);
        CHECK(g_wire_dist_n == 1,
              "v6-i7b: staying >1000m keeps 900 without redundant 725e (n=%d)", g_wire_dist_n);

        p.flags = RG_F_VISIBLE; p.distance_m = 8670;
        apply_frame(&p, &sh);
        CHECK(g_wire_dist_n == 2 && g_wire_dists[1] == 8670u && sh.lane_knock == 0,
              "v6-i7c: lane clear immediately restores real dist 8670 (got %u)",
              (unsigned)g_wire_dists[1]);

        p.flags = RG_F_VISIBLE | RG_F_LANE_VALID; p.distance_m = 1050;
        apply_frame(&p, &sh);
        p.distance_m = 995;
        apply_frame(&p, &sh);
        CHECK(g_wire_dist_n == 4 && g_wire_dists[2] == 900u && g_wire_dists[3] == 995u,
              "v6-i7d: crossing <=1000m restores real dist 995 immediately (got %u->%u)",
              (unsigned)g_wire_dists[2], (unsigned)g_wire_dists[3]);

        for (k = 0; k < g_log_n; k++) {
            if (strstr(g_log_lines[k], "lane: knock ON")) knock_on++;
            if (strstr(g_log_lines[k], "lane: knock OFF")) knock_off++;
        }
        CHECK(knock_on == 2 && knock_off == 2,
              "v6-i7e: knock ON/OFF logs paired (on=%d off=%d)", knock_on, knock_off);

        /* 7f: v3func5 2026-11-24 Boot 2 17-window commute replay */
        {
            static const uint16_t d_start[17] = {
                599, 386, 13626, 453, 8789, 8435, 7860, 6254,
                4131, 3077, 394, 699, 387, 394, 1580, 1210, 430
            };
            static const uint16_t d_end[17] = {
                483, 4, 13456, 0, 8670, 8253, 7682, 6063,
                3951, 2900, 0, 506, 21, 3, 1398, 1020, 245
            };
            int wi, knocked_wins = 0, direct_wins = 0, restored_ok = 1;
            memset(&sh, 0, sizeof sh);
            g_wire_lane_n = 0; g_wire_dist_n = 0;
            for (wi = 0; wi < 17; wi++) {
                int dn0 = g_wire_dist_n;
                p.flags = RG_F_VISIBLE | RG_F_LANE_VALID;
                p.icon = 2; p.distance_m = d_start[wi];
                p.lane8[0] = 0x01; p.lane8[1] = 0x16;
                apply_frame(&p, &sh);
                if (d_start[wi] > 1000u) {
                    if (g_wire_dists[dn0] == 900u) knocked_wins++;
                } else {
                    if (g_wire_dists[dn0] == d_start[wi]) direct_wins++;
                }
                p.flags = RG_F_VISIBLE;
                p.distance_m = d_end[wi];
                apply_frame(&p, &sh);
                if (g_wire_dists[g_wire_dist_n - 1] != d_end[wi]) restored_ok = 0;
            }
            CHECK(knocked_wins == 9 && direct_wins == 8 && restored_ok,
                  "v6-i7f: Boot2 17-win replay knocked=%d/9 direct=%d/8 all_restored=%d",
                  knocked_wins, direct_wins, restored_ok);
        }
    }

    /* ==== PART 7: v3func6c Item 2 sdcopy_from_dir allows rgframes.bin only (+ cphudd*) ==== */
    {
        const char *sd_dir = "./_v6c_sd_src";
        const char *us_dir = "./_v6c_sd_dst";
        char s_log[128], s_rg[128], s_oth[128];
        char d_log[128], d_rg[128], d_oth[128];
        FILE *f;
        long tot = 0;
        int n1, n2;
        struct stat st;

        snprintf(s_log, sizeof s_log, "%s/cphudd.log", sd_dir);
        snprintf(s_rg,  sizeof s_rg,  "%s/rgframes.bin", sd_dir);
        snprintf(s_oth, sizeof s_oth, "%s/other.bin", sd_dir);
        snprintf(d_log, sizeof d_log, "%s/cphudd.log", us_dir);
        snprintf(d_rg,  sizeof d_rg,  "%s/rgframes.bin", us_dir);
        snprintf(d_oth, sizeof d_oth, "%s/other.bin", us_dir);

        remove(s_log); remove(s_rg); remove(s_oth);
        remove(d_log); remove(d_rg); remove(d_oth);
        rmdir(sd_dir); rmdir(us_dir);
        mkdir(sd_dir, 0755); mkdir(us_dir, 0755);

        f = fopen(s_log, "wb"); if (f) { fwrite("LOG1\n", 1, 5, f); fclose(f); }
        f = fopen(s_rg,  "wb"); if (f) { uint8_t z[38]; memset(z, 0x5A, 38); fwrite(z, 1, 38, f); fclose(f); }
        f = fopen(s_oth, "wb"); if (f) { fwrite("SKIPME", 1, 6, f); fclose(f); }

        g_sdcopy_runs = 0;
        n1 = sdcopy_from_dir(sd_dir, us_dir, &tot);
        CHECK(n1 == 2 && tot == 43L &&
              stat(d_log, &st) == 0 && st.st_size == 5 &&
              stat(d_rg,  &st) == 0 && st.st_size == 38 &&
              stat(d_oth, &st) != 0,
              "v6c-i2a: sdcopy_from_dir copies cphudd.log + rgframes.bin (n=%d tot=%ld), skips other.bin",
              n1, tot);

        /* Append 1 frame (38 B) to rgframes.bin -> incremental pass copies only +38 B */
        f = fopen(s_rg, "ab"); if (f) { uint8_t z[38]; memset(z, 0xA5, 38); fwrite(z, 1, 38, f); fclose(f); }
        g_sdcopy_runs = 1;
        tot = 0;
        n2 = sdcopy_from_dir(sd_dir, us_dir, &tot);
        CHECK(n2 == 1 && tot == 38L &&
              stat(d_rg, &st) == 0 && st.st_size == 76,
              "v6c-i2b: sdcopy_from_dir incremental rgframes.bin append (n=%d +bytes=%ld dst=%ld)",
              n2, tot, (long)st.st_size);

        remove(s_log); remove(s_rg); remove(s_oth);
        remove(d_log); remove(d_rg); remove(d_oth);
        rmdir(sd_dir); rmdir(us_dir);
    }

    /* ==== PART 8: v3func6d stage-19 JUNC formatter & multi-chunk reassembly (real log_diag) ==== */
    {
        /* Helper macro to pack a stage-19 chunk into struct rg_diag without stepping on [102..103] */
        #define FEED_JUNC_STREAM(seqv, midx, blen, ntlv, mt, src, msg_id, pktv, errv, strm, slen) do { \
            unsigned _tot = ((slen) == 0u) ? 1u : (((slen) + 125u) / 126u); \
            unsigned _ci; \
            for (_ci = 0u; _ci < _tot; _ci++) { \
                struct rg_diag _dg; \
                unsigned _off = _ci * 126u; \
                unsigned _n = ((slen) > _off) ? ((slen) - _off) : 0u; \
                unsigned _k; \
                if (_n > 126u) _n = 126u; \
                memset(&_dg, 0, sizeof _dg); \
                _dg.magic = RG_DIAG_MAGIC; \
                _dg.seq = (seqv) + _ci; \
                _dg.c1 = ((uint32_t)(midx) << 16) | ((uint32_t)(blen) & 0xFFFFu); \
                _dg.c2 = ((uint32_t)(ntlv) << 16) | ((uint32_t)(mt) << 8) | ((uint32_t)(src) & 0xFFu); \
                _dg.c4 = ((uint32_t)(msg_id) << 16) | ((uint32_t)_tot << 8) | _ci; \
                _dg.pkt = (pktv); \
                _dg.ok = _n; \
                _dg.err = (errv); \
                for (_k = 0u; _k < _n && _k < 70u; _k++) ((uint8_t *)&_dg + 32u)[_k] = (strm)[_off + _k]; \
                for (; _k < _n; _k++) ((uint8_t *)&_dg + 104u)[_k - 70u] = (strm)[_off + _k]; \
                _dg.stage = 19u; \
                _dg.flags = (_ci + 1u == _tot) ? 1u : 0u; \
                log_diag(&_dg); \
            } \
        } while (0)

        #define PUSH_INV(buf, p, id, tl) do { \
            (buf)[(p)++] = (uint8_t)((id) & 0xFFu); (buf)[(p)++] = (uint8_t)(((id) >> 8) & 0xFFu); \
            (buf)[(p)++] = (uint8_t)((tl) & 0xFFu); (buf)[(p)++] = (uint8_t)(((tl) >> 8) & 0xFFu); \
        } while (0)

        #define PUSH_VAL(buf, p, id, vptr, vl) do { \
            (buf)[(p)++] = (uint8_t)(id); \
            (buf)[(p)++] = (uint8_t)((vl) & 0xFFu); (buf)[(p)++] = (uint8_t)(((vl) >> 8) & 0xFFu); \
            if ((vl) > 0u) { memcpy((buf) + (p), (vptr), (vl)); (p) += (vl); } \
        } while (0)

        /* 8a: Synthetic roundabout WITH 0x08/0x09/3x 0x0A/0x0B + Apple source */
        {
            uint8_t strm[256];
            unsigned sp = 0u;
            static const uint8_t v08[1] = { 0x00 };
            static const uint8_t v09[1] = { 0x01 };
            static const uint8_t va1[2] = { 0xFF, 0xA6 };
            static const uint8_t va2[2] = { 0x00, 0x00 };
            static const uint8_t va3[2] = { 0x00, 0x5A };
            static const uint8_t v0b[2] = { 0x00, 0x00 };
            PUSH_INV(strm, sp, 0x00, 6);
            PUSH_INV(strm, sp, 0x01, 6);
            PUSH_INV(strm, sp, 0x02, 14);
            PUSH_INV(strm, sp, 0x03, 5);
            PUSH_INV(strm, sp, 0x08, 5);
            PUSH_INV(strm, sp, 0x09, 5);
            PUSH_INV(strm, sp, 0x0A, 6);
            PUSH_INV(strm, sp, 0x0A, 6);
            PUSH_INV(strm, sp, 0x0A, 6);
            PUSH_INV(strm, sp, 0x0B, 6);
            PUSH_VAL(strm, sp, 0x08, v08, 1);
            PUSH_VAL(strm, sp, 0x09, v09, 1);
            PUSH_VAL(strm, sp, 0x0A, va1, 2);
            PUSH_VAL(strm, sp, 0x0A, va2, 2);
            PUSH_VAL(strm, sp, 0x0A, va3, 2);
            PUSH_VAL(strm, sp, 0x0B, v0b, 2);

            g_log_n = 0;
            FEED_JUNC_STREAM(100u, 15u, 65u, 10u, 29u, 1u, 1u, 0u, 0x030Fu, strm, sp);
            CHECK(g_log_n == 1 &&
                  strstr(g_log_lines[0], "rgdiag: JUNC seq=100 idx=15 t=29 blen=65 ntlv=10 src=apple ") != NULL &&
                  strstr(g_log_lines[0], "tlvs=00:6,01:6,02:14,03:5,08:5,09:5,0a:6,0a:6,0a:6,0b:6 ") != NULL &&
                  strstr(g_log_lines[0], "t08=1:00 t09=1:01 t0a=2:ffa6,2:0000,2:005a t0b=2:0000") != NULL &&
                  strstr(g_log_lines[0], "truncated@") == NULL,
                  "v6d-cphudd-a: JUNC with 0x0A/0x0B -> %s", g_log_n ? g_log_lines[0] : "(none)");
        }

        /* 8b: Synthetic 5202 WITHOUT 0x08..0x0B -> explicit absent markers + blank src */
        {
            uint8_t strm[64];
            unsigned sp = 0u;
            PUSH_INV(strm, sp, 0x00, 6);
            PUSH_INV(strm, sp, 0x01, 6);
            PUSH_INV(strm, sp, 0x02, 17);
            PUSH_INV(strm, sp, 0x03, 5);
            PUSH_INV(strm, sp, 0x05, 8);
            PUSH_INV(strm, sp, 0x06, 8);
            PUSH_INV(strm, sp, 0x07, 5);

            g_log_n = 0;
            FEED_JUNC_STREAM(101u, 2u, 55u, 7u, 2u, 0u, 2u, 0u, 0u, strm, sp);
            CHECK(g_log_n == 1 &&
                  strstr(g_log_lines[0], "rgdiag: JUNC seq=101 idx=2 t=2 blen=55 ntlv=7 src= ") != NULL &&
                  strstr(g_log_lines[0], "tlvs=00:6,01:6,02:17,03:5,05:8,06:8,07:5 ") != NULL &&
                  strstr(g_log_lines[0], "t08=absent t09=absent t0a=absent t0b=absent") != NULL,
                  "v6d-cphudd-b: JUNC absent markers + blank src -> %s", g_log_n ? g_log_lines[0] : "(none)");
        }

        /* 8c: Truncated 5202 -> truncated@62 marker + partial 0x08 preserved, 0x09..0x0B absent */
        {
            uint8_t strm[64];
            unsigned sp = 0u;
            static const uint8_t v08[1] = { 0x00 };
            PUSH_INV(strm, sp, 0x00, 6);
            PUSH_INV(strm, sp, 0x01, 6);
            PUSH_INV(strm, sp, 0x02, 14);
            PUSH_INV(strm, sp, 0x03, 5);
            PUSH_INV(strm, sp, 0x08, 5);
            PUSH_VAL(strm, sp, 0x08, v08, 1);

            g_log_n = 0;
            FEED_JUNC_STREAM(102u, 18u, 64u, 5u, 29u, 1u, 3u, 0x80000000u | 62u, 0x01u, strm, sp);
            CHECK(g_log_n == 1 &&
                  strstr(g_log_lines[0], "t08=1:00 t09=absent t0a=absent t0b=absent truncated@62") != NULL,
                  "v6d-cphudd-c: JUNC truncated@62 -> %s", g_log_n ? g_log_lines[0] : "(none)");
        }

        /* 8d: 28-TLV multi-chunk (>126 B stream, 2 chunks) reassembled into one JUNC line */
        {
            uint8_t strm[512];
            unsigned sp = 0u, k;
            static const uint8_t v08[1] = { 0x00 };
            static const uint8_t v09[1] = { 0x01 };
            static const uint8_t v0b[2] = { 0x00, 0xB4 };
            PUSH_INV(strm, sp, 0x00, 6);
            for (k = 0u; k < 7u; k++) PUSH_INV(strm, sp, 0x20u + k, 5);
            PUSH_INV(strm, sp, 0x08, 5);
            PUSH_INV(strm, sp, 0x09, 5);
            for (k = 0u; k < 15u; k++) PUSH_INV(strm, sp, 0x0A, 6);
            PUSH_INV(strm, sp, 0x0B, 6);
            PUSH_INV(strm, sp, 0x01, 6);
            PUSH_INV(strm, sp, 0x03, 5);
            PUSH_VAL(strm, sp, 0x08, v08, 1);
            PUSH_VAL(strm, sp, 0x09, v09, 1);
            for (k = 0u; k < 15u; k++) {
                uint8_t ang[2] = { 0x00, (uint8_t)(k * 15u) };
                PUSH_VAL(strm, sp, 0x0A, ang, 2);
            }
            PUSH_VAL(strm, sp, 0x0B, v0b, 2);

            g_log_n = 0;
            FEED_JUNC_STREAM(110u, 42u, 158u, 28u, 31u, 1u, 4u, 0u, 0x0F0Fu, strm, sp);
            CHECK(g_log_n == 1 &&
                  strstr(g_log_lines[0], "idx=42 t=31 blen=158 ntlv=28 src=apple ") != NULL &&
                  strstr(g_log_lines[0], ",0b:6,01:6,03:5 ") != NULL &&
                  strstr(g_log_lines[0], "t0b=2:00b4") != NULL &&
                  strstr(g_log_lines[0], "overflow") == NULL &&
                  strstr(g_log_lines[0], "chunk_gap") == NULL,
                  "v6d-cphudd-d: 28-TLV 2-chunk reassembly -> %s", g_log_n ? g_log_lines[0] : "(none)");
        }

        #undef FEED_JUNC_STREAM
        #undef PUSH_INV
        #undef PUSH_VAL
    }

    printf("\n%s (%d failure%s)\n", g_fail ? "FAILED" : "ALL PASS",
           g_fail, g_fail == 1 ? "" : "s");
    return g_fail ? 1 : 0;
}
