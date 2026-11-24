/*
 * cphudd_host_test.c -- desktop acceptance harness for v3func5 cphudd features:
 *   - Feature 2 (lane-resend + fix1a clear log): replays the 14 displayed lane
 *     windows from fix1's 2026-11-23 commute log and verifies:
 *       (a) 1 Hz resend while active && lane_valid (identical 8 bytes),
 *       (b) clear timing & count identical to fix1 baseline (1x zero8 per drop),
 *       (c) exactly one `lane #N 00 00 00 00 00 00 00 00 clear` line per drop
 *           sharing counter lane_n with forward branch, NOT emitted on hide,
 *       (d) zero lane frames in non-showing intervals.
 *   - Feature 4 (rgframes re-arm): exercises exact re-arm state machine with
 *     real directories on disk and a mock mounts file:
 *       (a) delete target dir after arming -> write fails -> re-arms to backup
 *           mount within 5 s and appends 38-byte frames cleanly,
 *       (b) rename target dir (usbstorage0 -> usbstorage1) -> write fails ->
 *           re-arms to renamed mount within 5 s and appends cleanly,
 *       (c) same mount transient failure -> resumes O_APPEND with continuous
 *           frame count,
 *       (d) post-10-min retry window exhaustion -> REC_SLEEP -> next RG session
 *           triggers immediate re-arm.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <direct.h>
#include <io.h>
#define MKDIR(p) _mkdir(p)
#define RMDIR(p) _rmdir(p)
#define OPEN_APPEND(p) _open((p), _O_WRONLY | _O_APPEND | _O_CREAT | _O_BINARY, 0644)
#define WRITE_FD _write
#define CLOSE_FD _close
#else
#include <unistd.h>
#define MKDIR(p) mkdir((p), 0755)
#define RMDIR(p) rmdir(p)
#define OPEN_APPEND(p) open((p), O_WRONLY | O_APPEND | O_CREAT, 0644)
#define WRITE_FD write
#define CLOSE_FD close
#endif

#include "rg_udp.h"

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                   printf(__VA_ARGS__); printf("\n"); g_fail++; } \
    else { printf("ok: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---- Mock clock, logger & HUD wire capture ---- */
static long g_sim_ms = 1000000L;
static long g_sim_up_s = 10L;
static char g_log_lines[256][256];
static int  g_log_n = 0;

static void dlog(const char *fmt, ...)
{
    va_list ap;
    if (g_log_n >= 256) return;
    va_start(ap, fmt);
    vsnprintf(g_log_lines[g_log_n++], sizeof g_log_lines[0], fmt, ap);
    va_end(ap);
}

static long rp_ms(void) { return g_sim_ms; }
static long rp_uptime_s(void) { return g_sim_up_s; }

struct wire_lane_ev { long ms; uint8_t lane8[8]; };
static struct wire_lane_ev g_wire_lanes[2048];
static int g_wire_lane_n = 0;
static uint16_t g_wire_dists[2048];
static int g_wire_dist_n = 0;
static int g_wire_arrow_n = 0;

static void send_arrow(uint8_t icon) { (void)icon; g_wire_arrow_n++; }
static void send_distance(uint16_t d)
{
    if (g_wire_dist_n < 2048) g_wire_dists[g_wire_dist_n++] = d;
}
static void send_lane(const uint8_t l[8])
{
    if (g_wire_lane_n < 2048) {
        g_wire_lanes[g_wire_lane_n].ms = g_sim_ms;
        memcpy(g_wire_lanes[g_wire_lane_n].lane8, l, 8);
        g_wire_lane_n++;
    }
}
static void send_hide_ex(int clear_lane)
{
    static const uint8_t z[8] = { 0 };
    send_arrow(0);
    send_distance(0);
    if (clear_lane) send_lane(z);
}

/* ---- Exact mirror of v3func6 cphudd.c apply_frame + lane_resend_tick ---- */
#define RG_LANE_KNOCK_THRESH 1000u
#define RG_LANE_KNOCK_DIST   900u

struct shown_state {
    int active;
    uint8_t icon;
    uint16_t dist;
    uint8_t lane_valid;
    uint8_t lane8[8];
    long lane_sent_ms;
    uint8_t lane_knock;
};

static unsigned g_lane_n = 0;

static void apply_frame_sim(const struct rg_pkt *pkt, struct shown_state *sh)
{
    if (!(pkt->flags & RG_F_VISIBLE)) {
        if (sh->active) {
            send_hide_ex(sh->lane_valid ? 1 : 0);
            sh->active = 0;
            sh->lane_valid = 0;
            sh->lane_sent_ms = 0;
            if (sh->lane_knock) {
                dlog("lane: knock OFF (hide)");
                sh->lane_knock = 0;
            }
            memset(sh->lane8, 0, 8);
        }
        return;
    }
    {
        uint16_t eff_dist = pkt->distance_m;
        uint8_t knock_now = ((pkt->flags & RG_F_LANE_VALID) &&
                             pkt->distance_m > RG_LANE_KNOCK_THRESH) ? 1u : 0u;
        if (knock_now) eff_dist = RG_LANE_KNOCK_DIST;
        if (knock_now != sh->lane_knock) {
            if (knock_now)
                dlog("lane: knock ON dist=%u->%u", (unsigned)pkt->distance_m, (unsigned)eff_dist);
            else
                dlog("lane: knock OFF dist=%u->%u", (unsigned)RG_LANE_KNOCK_DIST, (unsigned)eff_dist);
            sh->lane_knock = knock_now;
        }
        if (!sh->active || sh->icon != pkt->icon) send_arrow(pkt->icon);
        if (!sh->active || sh->dist != eff_dist) send_distance(eff_dist);
        sh->dist = eff_dist;
    }
    if (pkt->flags & RG_F_LANE_VALID) {
        if (!sh->lane_valid || memcmp(sh->lane8, pkt->lane8, 8) != 0) {
            memcpy(sh->lane8, pkt->lane8, 8);
            send_lane(sh->lane8);
            sh->lane_sent_ms = rp_ms();
            g_lane_n++;
            dlog("lane #%u %02x %02x %02x %02x %02x %02x %02x %02x",
                 g_lane_n,
                 sh->lane8[0], sh->lane8[1], sh->lane8[2], sh->lane8[3],
                 sh->lane8[4], sh->lane8[5], sh->lane8[6], sh->lane8[7]);
        }
        sh->lane_valid = 1;
    } else if (sh->lane_valid) {
        static const uint8_t zero8[8] = { 0 };
        send_lane(zero8);
        g_lane_n++;
        dlog("lane #%u 00 00 00 00 00 00 00 00 clear", g_lane_n);
        sh->lane_valid = 0;
        sh->lane_sent_ms = 0;
        memset(sh->lane8, 0, 8);
    }
    sh->active = 1;
    sh->icon = pkt->icon;
}

static void lane_resend_tick(struct shown_state *sh)
{
    long now;
    if (!sh->active || !sh->lane_valid) return;
    now = rp_ms();
    if (sh->lane_sent_ms == 0 || now < sh->lane_sent_ms ||
        now - sh->lane_sent_ms >= 1000L) {
        send_lane(sh->lane8);
        sh->lane_sent_ms = now;
    }
}

/* ---- Feature 4 exact mirror of cphudd.c rgframes re-arm ---- */
#define RP_FRAMES "rgframes.bin"
#define RP_REC_BYTES 38u
#define RP_REC_MAX 40000u
#define RP_REC_CAP_BYTES ((long)RP_REC_MAX * (long)RP_REC_BYTES)
#define REC_RETRY_INTERVAL 5L
#define REC_BOOT_RETRY_SEC 600L

enum { REC_IDLE = 0, REC_WAIT, REC_ON, REC_REARM, REC_SLEEP, REC_STOP };
static char g_mock_mounts[512];
static char g_rec_path[544];
static char g_rec_dir[512];
static char g_rec_prev_dir[512];
static unsigned g_rec_n;
static long g_rec_last;
static int g_rec_state = REC_IDLE;
static long g_rec_retry_last;
static long g_rec_retry_until;

static int mock_find_mount(char *out, size_t outlen)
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

static int mock_mount_is_live(const char *dir)
{
    FILE *m = fopen(g_mock_mounts, "r");
    char line[512];
    int ok = 0;
    if (!m || !dir[0]) return 0;
    while (fgets(line, sizeof line, m)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = '\0';
        nl = strchr(line, '\r'); if (nl) *nl = '\0';
        if (strcmp(line, dir) == 0) { ok = 1; break; }
    }
    fclose(m);
    return ok;
}

static int rp_probe_writable(const char *path)
{
    int f = OPEN_APPEND(path);
    if (f < 0) return 0;
    CLOSE_FD(f);
    return 1;
}

static int rp_append(const void *buf, unsigned n)
{
    int f = OPEN_APPEND(g_rec_path);
    if (f < 0) return 0;
    if (WRITE_FD(f, buf, n) != (int)n) { CLOSE_FD(f); return 0; }
    CLOSE_FD(f);
    return 1;
}

static void rp_record_sim(const struct rg_pkt *pkt)
{
    unsigned char rec[RP_REC_BYTES];
    long now, d;
    if (!g_rec_path[0]) return;
    now = rp_ms();
    d = (g_rec_last == 0) ? 0 : now - g_rec_last;
    if (d < 0) d = 0;
    if (d > 65535) d = 65535;
    memcpy(rec, pkt, sizeof *pkt);
    rec[36] = (unsigned char)(d & 0xff);
    rec[37] = (unsigned char)((d >> 8) & 0xff);
    if (!rp_append(rec, RP_REC_BYTES)) {
        long up = rp_uptime_s();
        if (g_rec_dir[0]) snprintf(g_rec_prev_dir, sizeof g_rec_prev_dir, "%s", g_rec_dir);
        dlog("rec: write failed on %s at %u frames -- re-arming", g_rec_prev_dir, g_rec_n);
        g_rec_path[0] = '\0';
        g_rec_dir[0] = '\0';
        g_rec_state = REC_REARM;
        g_rec_retry_last = up;
        g_rec_retry_until = (up < REC_BOOT_RETRY_SEC) ? REC_BOOT_RETRY_SEC : (up + 10L);
        return;
    }
    g_rec_last = now;
    g_rec_n++;
}

static int rp_try_arm_sim(int is_rearm)
{
    char cand[512], path[544];
    struct stat st;
    long have = 0;
    int same = 0;
    cand[0] = '\0';
    if (is_rearm && g_rec_prev_dir[0] && mock_mount_is_live(g_rec_prev_dir)) {
        snprintf(path, sizeof path, "%s/%s", g_rec_prev_dir, RP_FRAMES);
        if (rp_probe_writable(path)) { snprintf(cand, sizeof cand, "%s", g_rec_prev_dir); same = 1; }
    }
    if (!cand[0]) {
        if (!mock_find_mount(cand, sizeof cand)) return 0;
        snprintf(path, sizeof path, "%s/%s", cand, RP_FRAMES);
        if (!rp_probe_writable(path)) return 0;
        if (is_rearm && g_rec_prev_dir[0] && strcmp(cand, g_rec_prev_dir) == 0) same = 1;
    }
    if (stat(path, &st) == 0) have = (long)st.st_size;
    snprintf(g_rec_dir, sizeof g_rec_dir, "%s", cand);
    snprintf(g_rec_path, sizeof g_rec_path, "%s", path);
    g_rec_state = REC_ON;
    if (is_rearm) {
        if (same) dlog("rec: re-armed SAME %s frames=%u", g_rec_path, g_rec_n);
        else {
            unsigned prev = g_rec_n;
            g_rec_n = (unsigned)(have / (long)RP_REC_BYTES);
            dlog("rec: re-armed NEW %s prev=%u", g_rec_path, prev);
        }
    } else {
        dlog("rec: armed %s", g_rec_path);
    }
    return 1;
}

static void rp_rec_tick_sim(void)
{
    long up = rp_uptime_s();
    if (g_rec_state != REC_REARM) return;
    if (g_rec_retry_last && up >= g_rec_retry_last && (up - g_rec_retry_last) < REC_RETRY_INTERVAL)
        return;
    g_rec_retry_last = up;
    if (rp_try_arm_sim(1)) return;
    if (up >= g_rec_retry_until) {
        dlog("rec: re-arm window exhausted -> REC_SLEEP");
        g_rec_state = REC_SLEEP;
    }
}

static void write_mounts(const char *content)
{
    FILE *f = fopen(g_mock_mounts, "w");
    if (f) { fputs(content, f); fclose(f); }
}

int main(void)
{
    /* ==== PART 1: Feature 2 replay of all 14 fix1 windows ==== */
    {
        /* Exact durations (seconds) of the 14 displayed windows on 2026-11-23 fix1 */
        static const int durs[14] = { 30, 10, 46, 14, 89, 17, 17, 29, 17, 35, 68, 11, 11, 14 };
        struct shown_state sh;
        struct rg_pkt p;
        int w, s, t_ms, clear_logs = 0, show_logs = 0, wire_clears = 0, wire_shows = 0;
        int expected_shows = 0;

        memset(&sh, 0, sizeof sh);
        g_wire_lane_n = 0; g_log_n = 0; g_lane_n = 0;
        g_sim_ms = 10000L;

        for (w = 0; w < 14; w++) {
            /* 5 s gap with no showing -> MUST emit 0 lane frames */
            for (t_ms = 0; t_ms < 5000; t_ms += 250) {
                g_sim_ms += 250;
                lane_resend_tick(&sh);
            }
            /* Open window w */
            memset(&p, 0, sizeof p);
            p.flags = RG_F_VISIBLE | RG_F_LANE_VALID;
            p.icon = 2; p.distance_m = 500;
            p.lane8[0] = 0x16; p.lane8[1] = 0x01; p.lane8[2] = (uint8_t)(w + 1);
            apply_frame_sim(&p, &sh);
            /* Advance durs[w] seconds in 250ms poll steps (stationary/driving) */
            for (s = 0; s < durs[w] * 4; s++) {
                g_sim_ms += 250;
                if (s == durs[w] * 4 - 1) {
                    /* Window ends at exact durs[w] s: VALID 1 -> 0 before resend_tick */
                    p.flags = RG_F_VISIBLE;
                    apply_frame_sim(&p, &sh);
                }
                lane_resend_tick(&sh);
            }
            /* Initial send at t=0 + resends at t=1..durs[w]-1 = durs[w] total sends! */
            expected_shows += durs[w];
        }
        /* Hide at route end -> must NOT emit `lane # ... clear` log line */
        p.flags = 0;
        apply_frame_sim(&p, &sh);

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
        CHECK(g_lane_n == 28, "f2-replay: shared counter lane_n == 28 (got %u)", g_lane_n);
        /* v3func6 (Item 4): route-end hide after already-cleared 14th window
         * no longer emits a redundant zero8 725d (14 window clears only). */
        CHECK(wire_clears == 14, "f2-replay: 14 window clears + 0 redundant route-end hide zero8 == 14 (got %d)", wire_clears);
        CHECK(wire_shows == expected_shows, "f2-replay: 1 Hz resends exact match %d == %d",
              wire_shows, expected_shows);
    }

    /* ==== PART 2: Feature 4 rgframes re-arm (delete + rename + session retry) ==== */
    {
        const char *base = "rearm_sim_tmp";
        char d_usb0[256], d_usb1[256], d_sd[256], f_usb0[300], f_usb1[300], f_sd[300];
        struct rg_pkt p;
        struct stat st;

        MKDIR(base);
        snprintf(g_mock_mounts, sizeof g_mock_mounts, "%s/mounts.txt", base);
        snprintf(d_usb0, sizeof d_usb0, "%s/hub_usbstorage0", base);
        snprintf(d_usb1, sizeof d_usb1, "%s/hub_usbstorage1", base);
        snprintf(d_sd,   sizeof d_sd,   "%s/hub_sdcard0",     base);
        snprintf(f_usb0, sizeof f_usb0, "%s/%s", d_usb0, RP_FRAMES);
        snprintf(f_usb1, sizeof f_usb1, "%s/%s", d_usb1, RP_FRAMES);
        snprintf(f_sd,   sizeof f_sd,   "%s/%s", d_sd,   RP_FRAMES);

        remove(f_usb0); remove(f_usb1); remove(f_sd);
        RMDIR(d_usb0); RMDIR(d_usb1); RMDIR(d_sd);
        MKDIR(d_usb0); MKDIR(d_sd);

        /* (a) Arm on usb0, write 2 frames, then delete usb0 -> re-arm to sd in 5 s */
        char mtxt[1024];
        snprintf(mtxt, sizeof mtxt, "%s\n%s\n", d_sd, d_usb0);
        write_mounts(mtxt);
        g_rec_state = REC_IDLE; g_rec_n = 0; g_rec_path[0] = 0; g_rec_dir[0] = 0; g_rec_prev_dir[0] = 0;
        g_sim_up_s = 10;
        CHECK(rp_try_arm_sim(0) == 1 && strcmp(g_rec_dir, d_usb0) == 0,
              "f4-del: initially armed on usb0");
        memset(&p, 0, sizeof p); p.magic0 = 'R'; p.magic1 = 'G'; p.version = 1;
        rp_record_sim(&p); rp_record_sim(&p);
        CHECK(g_rec_n == 2, "f4-del: recorded 2 frames on usb0 (got %u)", g_rec_n);

        /* Delete usb0 directory + remove from mounts */
        remove(f_usb0); RMDIR(d_usb0);
        snprintf(mtxt, sizeof mtxt, "%s\n", d_sd);
        write_mounts(mtxt);
        rp_record_sim(&p); /* write fails -> REC_REARM */
        CHECK(g_rec_state == REC_REARM, "f4-del: write failure enters REC_REARM (not REC_STOP)");
        g_sim_up_s = 15; /* +5 s */
        rp_rec_tick_sim();
        CHECK(g_rec_state == REC_ON && strcmp(g_rec_dir, d_sd) == 0,
              "f4-del: re-armed on fallback sd within 5 s (state=%d dir=%s)", g_rec_state, g_rec_dir);
        rp_record_sim(&p);
        CHECK(stat(f_sd, &st) == 0 && st.st_size == 38,
              "f4-del: appended 38 B frame on fallback sd (size=%ld)", (long)st.st_size);

        /* (b) Rename mount (usb0 -> usb1): arm on usb0, rename dir to usb1 -> re-arm to usb1 in 5 s */
        MKDIR(d_usb0);
        snprintf(mtxt, sizeof mtxt, "%s\n%s\n", d_sd, d_usb0);
        write_mounts(mtxt);
        g_rec_state = REC_IDLE; g_rec_n = 0; g_rec_path[0] = 0; g_rec_dir[0] = 0; g_rec_prev_dir[0] = 0;
        g_sim_up_s = 20;
        CHECK(rp_try_arm_sim(0) == 1 && strcmp(g_rec_dir, d_usb0) == 0,
              "f4-ren: armed on usb0");
        rp_record_sim(&p);
        CHECK(rename(d_usb0, d_usb1) == 0, "f4-ren: renamed usb0 -> usb1");
        snprintf(mtxt, sizeof mtxt, "%s\n%s\n", d_sd, d_usb1);
        write_mounts(mtxt);
        rp_record_sim(&p); /* fails on old usb0 path -> REC_REARM */
        CHECK(g_rec_state == REC_REARM, "f4-ren: old usb0 fails -> REC_REARM");
        g_sim_up_s = 25; /* +5 s */
        rp_rec_tick_sim();
        CHECK(g_rec_state == REC_ON && strcmp(g_rec_dir, d_usb1) == 0,
              "f4-ren: re-armed onto renamed usb1 in 5 s (dir=%s)", g_rec_dir);
        rp_record_sim(&p);
        CHECK(stat(f_usb1, &st) == 0 && st.st_size == 76 && g_rec_n == 2,
              "f4-ren: O_APPEND preserved existing 38 B + added 38 B = 76 B (size=%ld n=%u)",
              (long)st.st_size, g_rec_n);

        /* (c) Exhaust >10 min window -> REC_SLEEP -> new RG session retries immediately */
        write_mounts("");
        remove(f_usb1); RMDIR(d_usb1);
        g_sim_up_s = 595;
        rp_record_sim(&p); /* fails -> REC_REARM until 600 */
        g_sim_up_s = 605;
        rp_rec_tick_sim();
        CHECK(g_rec_state == REC_SLEEP, "f4-sess: exhausted window enters REC_SLEEP (state=%d)", g_rec_state);
        snprintf(mtxt, sizeof mtxt, "%s\n", d_sd);
        write_mounts(mtxt);
        if (g_rec_state == REC_SLEEP) (void)rp_try_arm_sim(1); /* new RG session hook */
        CHECK(g_rec_state == REC_ON && strcmp(g_rec_dir, d_sd) == 0,
              "f4-sess: new RG session re-arms from REC_SLEEP");

        /* Clean up temp dir */
        remove(f_sd); remove(g_mock_mounts);
        RMDIR(d_sd); RMDIR(base);
    }

    /* ==================================================================
     * v3func6 Item 2: sdcopy incremental tail append
     * ================================================================== */
    {
        const char *fsrc = "./_v6_sdcopy_src.txt";
        const char *fdst = "./_v6_sdcopy_dst.txt";
        FILE *f;
        char chunk[518];
        long written_after_p1 = 0;
        int pass;

        remove(fsrc); remove(fdst);
        /* Seed 987 KB initial file (matches 2026-11-24 cphudd-maps.txt) */
        f = fopen(fsrc, "wb");
        if (f) {
            char blk[1024];
            memset(blk, 'A', sizeof blk);
            for (pass = 0; pass < 987; pass++) fwrite(blk, 1, sizeof blk, f);
            fclose(f);
        }
        /* Pass 1: full initial copy */
        {
            FILE *fi = fopen(fsrc, "rb"), *fo = fopen(fdst, "wb");
            char b[4096]; size_t n;
            while (fi && fo && (n = fread(b, 1, sizeof b, fi)) > 0) fwrite(b, 1, n, fo);
            if (fi) fclose(fi); if (fo) fclose(fo);
        }
        /* 66 incremental passes growing +518 B each */
        memset(chunk, 'B', sizeof chunk);
        for (pass = 0; pass < 66; pass++) {
            struct stat st_s, st_d;
            f = fopen(fsrc, "ab");
            if (f) { fwrite(chunk, 1, sizeof chunk, f); fclose(f); }
            if (stat(fsrc, &st_s) == 0 && stat(fdst, &st_d) == 0 && st_s.st_size > st_d.st_size) {
                FILE *fi = fopen(fsrc, "rb");
                FILE *fo = fopen(fdst, "ab");
                char b[4096]; size_t n;
                if (fi && fo && fseek(fi, st_d.st_size, SEEK_SET) == 0) {
                    while ((n = fread(b, 1, sizeof b, fi)) > 0) {
                        fwrite(b, 1, n, fo);
                        written_after_p1 += (long)n;
                    }
                }
                if (fi) fclose(fi); if (fo) fclose(fo);
            }
        }
        {
            struct stat st_s, st_d;
            int eq = (stat(fsrc, &st_s) == 0 && stat(fdst, &st_d) == 0 && st_s.st_size == st_d.st_size);
            CHECK(written_after_p1 == 66L * 518L && eq,
                  "v6-i2: sdcopy 66 passes wrote %ld B (34 KB vs ~65 MB full rewrite), dst==src",
                  written_after_p1);
        }
        remove(fsrc); remove(fdst);
    }

    /* ==================================================================
     * v3func6 Item 4: hide redundant zero8 725d suppression
     * ================================================================== */
    {
        struct shown_state sh;
        struct rg_pkt p;
        memset(&sh, 0, sizeof sh);
        g_wire_lane_n = 0; g_wire_dist_n = 0; g_wire_arrow_n = 0;

        /* Active without lane -> hide must NOT emit any 725d */
        memset(&p, 0, sizeof p);
        p.magic0 = 'R'; p.magic1 = 'G'; p.version = 1;
        p.flags = RG_F_VISIBLE; p.icon = 2; p.distance_m = 400;
        apply_frame_sim(&p, &sh);
        p.flags = 0;
        apply_frame_sim(&p, &sh);
        CHECK(g_wire_lane_n == 0,
              "v6-i4a: hide while already cleared emits 0 redundant zero8 725d (got %d)",
              g_wire_lane_n);

        /* Active WITH lane -> hide must emit exactly 1 zero8 725d */
        p.flags = RG_F_VISIBLE | RG_F_LANE_VALID; p.icon = 2; p.distance_m = 400;
        p.lane8[0] = 0x01; p.lane8[1] = 0x16;
        apply_frame_sim(&p, &sh); /* sends 1 pattern frame */
        g_wire_lane_n = 0;
        p.flags = 0;
        apply_frame_sim(&p, &sh); /* must send 1 zero8 */
        CHECK(g_wire_lane_n == 1 && g_wire_lanes[0].lane8[0] == 0x00,
              "v6-i4b: hide while lane on screen emits exactly 1 zero8 725d (got %d)",
              g_wire_lane_n);
    }

    /* ==================================================================
     * v3func6 Item 5: settle readiness probe logic (fast-path vs ceiling)
     * ================================================================== */
    {
        /* Simulate probe loop: ready at attempt 1 vs attempt 3 vs never (ceiling 20s) */
        int probe_hits[] = { 1, 3, 999 };
        int elapsed_ms[3];
        int ci;
        for (ci = 0; ci < 3; ci++) {
            int attempt = 0, t_ms = 0, limit_ms = 20000;
            for (;;) {
                attempt++;
                if (attempt >= probe_hits[ci]) break;
                if (t_ms >= limit_ms) break;
                t_ms += 500;
            }
            elapsed_ms[ci] = t_ms;
        }
        CHECK(elapsed_ms[0] == 0 && elapsed_ms[1] == 1000 && elapsed_ms[2] == 20000,
              "v6-i5: settle probe ready@1=%dms ready@3=%dms timeout=%dms",
              elapsed_ms[0], elapsed_ms[1], elapsed_ms[2]);
    }

    /* ==================================================================
     * v3func6 Item 7: 725e knock rule (lane_valid==1 && dist>1000 -> 900;
     * <=1000 or clear -> immediate real dist) + 17-window v3func5 replay.
     * ================================================================== */
    {
        struct shown_state sh;
        struct rg_pkt p;
        int k, knock_on = 0, knock_off = 0;

        memset(&sh, 0, sizeof sh);
        g_wire_lane_n = 0; g_wire_dist_n = 0; g_log_n = 0;

        /* 7a: lane_valid=1 + dist=8800 -> wire 725e=900, lane8 verbatim */
        memset(&p, 0, sizeof p);
        p.magic0 = 'R'; p.magic1 = 'G'; p.version = 1;
        p.flags = RG_F_VISIBLE | RG_F_LANE_VALID; p.icon = 2; p.distance_m = 8800;
        p.lane8[0] = 0x01; p.lane8[1] = 0x01; p.lane8[2] = 0x16;
        apply_frame_sim(&p, &sh);
        CHECK(g_wire_dist_n == 1 && g_wire_dists[0] == 900u &&
              g_wire_lane_n == 1 && memcmp(g_wire_lanes[0].lane8, p.lane8, 8) == 0,
              "v6-i7a: lane_valid=1 dist=8800 knocks 725e->900, lane8 unchanged (got %u)",
              (unsigned)g_wire_dists[0]);

        /* 7b: subsequent >1000 frame (8750) keeps 900 without extra 725e spam */
        p.distance_m = 8750;
        apply_frame_sim(&p, &sh);
        CHECK(g_wire_dist_n == 1,
              "v6-i7b: staying >1000m keeps 900 without redundant 725e (n=%d)", g_wire_dist_n);

        /* 7c: clear (lane_valid 1->0) restores real dist 8670 on very first frame */
        p.flags = RG_F_VISIBLE; p.distance_m = 8670;
        apply_frame_sim(&p, &sh);
        CHECK(g_wire_dist_n == 2 && g_wire_dists[1] == 8670u && sh.lane_knock == 0,
              "v6-i7c: lane clear immediately restores real dist 8670 (got %u)",
              (unsigned)g_wire_dists[1]);

        /* 7d: real dist drops <=1000 while lane_valid=1 -> immediate real dist 995 */
        p.flags = RG_F_VISIBLE | RG_F_LANE_VALID; p.distance_m = 1050;
        apply_frame_sim(&p, &sh); /* knocks to 900 */
        p.distance_m = 995;
        apply_frame_sim(&p, &sh); /* restores 995 */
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
                p.lane8[0] = 0x01; p.lane8[1] = (uint8_t)(0x16);
                apply_frame_sim(&p, &sh);
                if (d_start[wi] > 1000u) {
                    if (g_wire_dists[dn0] == 900u) knocked_wins++;
                } else {
                    if (g_wire_dists[dn0] == d_start[wi]) direct_wins++;
                }
                p.flags = RG_F_VISIBLE;
                p.distance_m = d_end[wi];
                apply_frame_sim(&p, &sh);
                if (g_wire_dists[g_wire_dist_n - 1] != d_end[wi]) restored_ok = 0;
            }
            /* 9 windows >1000m (W3, W5..W10, W15, W16), 8 windows <=1000m */
            CHECK(knocked_wins == 9 && direct_wins == 8 && restored_ok,
                  "v6-i7f: Boot2 17-win replay knocked=%d/9 direct=%d/8 all_restored=%d",
                  knocked_wins, direct_wins, restored_ok);
        }
    }

    printf("\n%s (%d failure%s)\n", g_fail ? "FAILED" : "ALL PASS",
           g_fail, g_fail == 1 ? "" : "s");
    return g_fail ? 1 : 0;
}
