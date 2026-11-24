/*
 * cphudd.c — CarPlay route-guidance -> HUD daemon for the Desay SV G5.
 *
 * Receives compact guidance state from the libiAP2 blob over loopback
 * UDP (see rg_udp.h) and forwards it to the vehicle bus in the stock
 * navi dialect via libremote's SVPRmtAdapter:
 *
 *   0x725c  arrow icon   : 1 x u16 LE (icon code; 0 = hide)
 *   0x725e  distance     : 1 x u16 LE (metres, raw value; 0 = hide)
 *   0x725d  lane guidance: 8 bytes, ONE byte per lane (per-lane glyph /
 *             category byte; semantics resolved by calibration — the
 *             "|%02X" ASCII form in navi is its debug-log string, NOT
 *             the wire format; corrected 2026-11-06 after re-reading
 *             HUD_ShowLane/HUD_HideLane: param length grows by 1 per
 *             lane and HideLane passes an 8-byte buffer)
 *
 * libremote ABI (analysis-03 §4, corrected 2026-11-06):
 *   - SVPRmtAdapter is constructed in-place (object size 0x34) with the
 *     exported ctor _ZN13SVPRmtAdapterC1Ev, and Init(0x4000) MUST be
 *     called afterwards: Init creates/registers the process-global
 *     RmtService object that SendCommand actually dispatches through.
 *     Without Init that global stays NULL and SendCommand silently
 *     drops every frame (its tail checks the pointer and just frees
 *     the frame). Every real consumer calls Init: navi's
 *     SVPCanService::InitInstance uses mask 0x4000, test.remote uses
 *     0x18000. (The earlier "no Init needed" reading only looked at
 *     carlife's immediate send helper and missed the framework-level
 *     Init — fixed after an external review flagged it.)
 *   - SendCommand(adapter, cmd u16, SVPRmtParameter*) reads only
 *     param+4 (u8 length) and param+5 (payload bytes); param+0 is a
 *     bookkeeping pointer SendCommand never dereferences. The replica
 *     struct below mirrors the header-defined layout exactly:
 *       { u32 rep; u8 len; u8 data[256]; }
 *     (stack instances in carlife's helper at sp+0x0c: +0 rep ptr,
 *      +4 length byte incremented by 2 per u16, +5.. 0x100-byte buffer,
 *      memset before use — same construction is replicated here.)
 *   - libremote is dlopen'ed and the two mangled symbols are resolved
 *     with dlsym, so no C++ headers or link-time ABI assumptions are
 *     needed beyond the two proven symbols.
 *
 * Watchdog: if no UDP frame arrives for 3 s while guidance is shown,
 * the hide triple is sent (protects against ipodservice dying mid-route
 * and leaving a stale arrow on the HUD).
 *
 * Modes:
 *   cphudd                     daemon mode
 *   cphudd calib <icon> [dist] parking calibration: re-send one arrow
 *                              (+distance) every second until killed
 *   cphudd lane <value>        parking calibration: send one lane frame
 *                              with all 8 lane bytes = <value>
 *   cphudd hide                send the hide triple once and exit
 *   cphudd cycle               no-shell calibration: loop forever over
 *                              all arrow codes and per-lane byte value
 *                              probes; every step is labelled on the HUD
 *                              itself by its distance value (see
 *                              run_cycle for the step table)
 *
 * Env: CPHUDD_NO_REGISTER=1 skips the one-time 0x7262 source-register
 * message that SVPCanService sends at construction. It is
 * sent by default to mirror the stock navi app's bus behaviour.
 *
 * ==================================================================
 * v1-rev (2026-11-07): package-7 on-car log back-filled into the v1
 * sender. The v1 architecture was NEVER disproved -- it never ran:
 * the launch line was in the DEAD script init-j71r.sh, and the v1
 * libiAP2 blob used socketcall(102) which is ENOSYS on this ARM EABI
 * head unit. The car log then exposed four concrete wire-format bugs:
 *   1. 0x725c is ONE byte (log: len=1). v1 sent u16 (len=2).
 *   2. 0x7262 is ONE byte 0x00. v1 sent u16 value 1 (01 00).
 *   3. Real boot handshake is
 *        Init(0x8000) -> 7271(00) -> 7d65(00) -> Init(0x4000) -> 7262(00)
 *      v1 only did Init(0x4000) + a late 7262.
 *   4. dlog() latched onto /media/hub_usbstorage1, which EXISTS and is
 *      writable as an empty tmpfs mount point before the stick mounts
 *      (the exact pkg-5 bug) -- explaining why no cphudd.log ever
 *      reached the USB stick. Logs now go to /tmp only; the boot
 *      collector mirrors them with append + sync + atomic mv.
 * ==================================================================
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <unistd.h>
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <time.h>
#include <sys/time.h>   /* v3func4: gettimeofday for the replay recorder's deltas
                         * (GLIBC_2.4; clock_gettime would pull GLIBC_2.17 and
                         * break the ceiling this whole build is pinned to) */
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <fcntl.h>

#include "rg_udp.h"
#include "md5.h"        /* header-only; only tags the hot-swap image */

/* ==================================================================
 * v3func4hot (2026-11-16 12:17) -- the synthetic-replay round ships as a
 * HOT cphudd.new only; the built-in copy inside the flash package is not
 * touched. Build it with -DRG_HOT_REPLAY_ONLY and the two func4 behaviour
 * changes compile out, leaving exactly "on-car baseline + replay engine".
 *
 * WHY THE LANE FORWARDING MUST BE OFF IN THIS BUILD
 * Hazard H-2 from the 11-14 baseline round is still open: an unattested
 * 0x725d byte may close the guidance overlay. The replay's whole job is to
 * answer "does the instrument accept code 4/5 across the 300 m wall". If
 * lane frames were also going out, a DARK seg1 would have two possible
 * causes -- 4/5 have no opening right, or the lane row closed the layer --
 * and the round would produce a confident wrong answer. One variable only.
 *
 * WHY S8 IS OFF TOO
 * It cannot fire: the on-car blob is func3u and never emits stage 8. Left
 * in, it would make this binary differ from baseline for no measurable
 * gain, and the audit would have to explain a difference that means
 * nothing. The probe stays in the func4 build where the blob supports it.
 *
 * NOTE: this switch only ever REMOVES code. The func4 build (no -D) is
 * byte-identical with or without these guards -- verified by MD5 after
 * every build, so the package already assembled stays valid.
 * ================================================================== */
#ifdef RG_HOT_REPLAY_ONLY
#define RG_NO_LANE_FWD 1
#define RG_NO_S8       1
#endif

/* ------------------------------------------------------------------ */
/* diagnostic stage log: appended to the first writable of the USB    */
/* stick path (readable by pulling the stick) or /tmp. Used to bisect */
/* startup failures on a head unit with no shell.                     */
/* ------------------------------------------------------------------ */
/* v3diag2k-fb: armed only after the phone has actually subscribed
 * (p3s >= 1). That keeps the fb dump from ever writing during a
 * flash boot, where no phone is attached. */
static int g_fb_armed;

#ifdef RG_HOST_TEST
static void host_dlog_v(const char *fmt, va_list ap);
static void dlog(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    host_dlog_v(fmt, ap);
    va_end(ap);
}
#else
static void dlog(const char *fmt, ...)
{
    /* v1-rev: /tmp ONLY. The old first candidate
     * /media/hub_usbstorage1/cphudd.log is a writable EMPTY tmpfs
     * mount point before the stick is mounted, so fopen("a") succeeded
     * and every byte died with the page cache at power-off. The boot
     * collector mirrors /tmp/cphudd.log to the stick (append + sync +
     * atomic mv), exactly as package 7 proved works. */
    FILE *f = fopen("/tmp/cphudd.log", "a");
    if (!f) return;
    /* time() only: clock_gettime would pull a GLIBC_2.17 symbol
     * version; keep this binary at the platform's 2.4 baseline. */
    fprintf(f, "[%lld pid %d] ", (long long)time(NULL), (int)getpid());
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}
#endif

/* ---- logsplit (2026-11-10): per-boot log mirror -------------------- *
 * Muse 规格 logsplit-brief: every boot's log goes to its OWN
 * <mount>/cphudd-<N>.log and later boots can never truncate, replace or
 * rename an earlier round's file. Implementation lives at EOF; this is
 * just the forward declaration so the two poll loops can call it.
 * It only touches the log path/naming -- UDP, selftest, daemon, loader
 * and the bind sequence are untouched. */
static void logsplit_tick(void);
/* v3func4: defined below main() (it walks /proc/mounts and prefers the USB
 * stick over the nav SD card); the replay harness needs it earlier. */
static int ls_find_mount(char *out, size_t outlen);

/* ------------------------------------------------------------------ */
/* libremote binding                                                   */
/* ------------------------------------------------------------------ */
typedef void (*adapter_ctor_t)(void *self);
typedef void (*adapter_init_t)(void *self, unsigned mask);
/* SendCommand is declared void in the real library: its epilogue runs
 * operator delete(buf) and returns whatever r0 happens to hold. The v2
 * log's ret=-2147483648 is that garbage, NOT an error code -- do not
 * read it as success/failure. Kept as int only to avoid UB on the call. */
typedef int  (*send_command_t)(void *self, uint16_t cmd, void *param);
typedef void *(*get_service_t)(void);
typedef void (*init_listener_t)(void *self);

static uint8_t         g_adapter[0x34];   /* SVPRmtAdapter object storage */
static send_command_t  g_send = NULL;
static get_service_t   g_get_svc = NULL;  /* SVP_GetRmtService, diagnostics */

struct rmt_param {                        /* SVPRmtParameter replica */
    uint32_t rep;                         /* +0: unused by SendCommand */
    uint8_t  len;                         /* +4: payload byte count */
    uint8_t  data[256];                   /* +5: payload buffer */
};

static void param_reset(struct rmt_param *p)
{
    p->rep = 0;
    p->len = 0;
    memset(p->data, 0, sizeof p->data);
}
static void param_u8(struct rmt_param *p, uint8_t v)
{
    /* pkg 7: 0x725c / 0x7262 / 0x7271 / 0x7d65 are all len=1. */
    p->data[p->len++] = v;
}
static void param_u16(struct rmt_param *p, uint16_t v)
{
    /* pkg 7: 0x725e is len=2, u16 LE metres. */
    p->data[p->len++] = (uint8_t)(v & 0xff);
    p->data[p->len++] = (uint8_t)(v >> 8);
}
static void param_bytes(struct rmt_param *p, const uint8_t *b, unsigned n)
{
    memcpy(p->data + p->len, b, n);
    p->len = (uint8_t)(p->len + n);
}

/* Restart-storm guard (Muse pkg9-fix brief, attached item).
 * Package 9 produced 1617 restarts / 365 KB of identical 5-line logs in
 * one boot. Only count consecutive starts that NEVER reach a successful
 * bind; a successful bind clears the counter, so a later unrelated
 * daemon restart still gets a fresh allowance. /tmp is tmpfs and is
 * wiped at power-off, so a normal cold boot always starts at 1. */
#define CPHUDD_START_FILE "/tmp/cphudd_starts"
#define CPHUDD_MAX_FAST_RESTARTS 8

static void storm_guard_clear(void)
{
    unlink(CPHUDD_START_FILE);
}

static void storm_guard(void)
{
    int n = 0;
    char buf[32];
    FILE *f = fopen(CPHUDD_START_FILE, "r");
    if (f) {
        /* fgets+atoi, NOT fscanf: zig emits __isoc99_fscanf which needs
         * GLIBC_2.7. This binary must stay at the platform's 2.4 baseline
         * (pkg 5 already died once from a version bump). */
        if (fgets(buf, sizeof buf, f)) n = atoi(buf);
        fclose(f);
    }
    n++;
    f = fopen(CPHUDD_START_FILE, "w");
    if (f) { fprintf(f, "%d\n", n); fclose(f); }
    if (n > CPHUDD_MAX_FAST_RESTARTS) {
        dlog("storm guard: %d failed starts this boot -> parking "
             "(no more bind attempts, no log storm)", n);
        for (;;) sleep(60);
    }
}

/* ------------------------------------------------------------------ */
/* U-stick hot-swap loader (SHIPPED since 2026-11-08 / fix3)
 *
 * /svp is a read-only ext4 mount, so changing cphudd normally means
 * reflashing the whole 323 MB svp.bin (~10 min). /tmp is writable tmpfs,
 * so once this package is flashed, every later cphudd iteration only
 * needs an ELF copied to the USB stick as "cphudd.new" plus a head-unit
 * reboot -- no reflash.
 *
 * Contract (Muse review checklist, 2026-11-08):
 *   1. only a REAL removable mount is trusted -- never a guessed path.
 *      /media/hub_usbstorage* are 16 MB tmpfs placeholder dirs when
 *      nothing is plugged in; pkg 5 lost its logs exactly that way.
 *   2. the image is copied to /tmp and exec'd from there (svp is ro).
 *   3. any defect falls back to the built-in image, silently.
 *   4. the log states which build is ACTUALLY running, and which file
 *      was swapped in (size + FNV-1a checksum).
 *
 * execv() replaces THIS process image, so the pid procguard supervises
 * is unchanged. CPHUDD_HOT=1 is inherited across exec and prevents the
 * swapped image from loading itself again (infinite exec loop).
 * ------------------------------------------------------------------ */
#ifndef CPHUDD_BUILD
/* "+ld" = this build carries the hot-swap loader (Muse brief 2026-11-08:
 * the boot tag must say so, otherwise a swapped-in image is
 * indistinguishable from a plain reflash). */
#ifdef RG_HOT_REPLAY_ONLY
/* The hot round must be identifiable from ONE line of the log. If the
 * operator forgets to delete cphudd.new, the next boot still says HOT
 * here -- which is how we catch "the baseline was never actually back".
 * Everything before "+HOTREPLAY" is identical to the shipped func4
 * string so a diff of the two lines reads as a suffix, not a rewrite. */
#define CPHUDD_BUILD "pkg-v1rev-fix3+ld+diag9+blobv2diag+logsplit+v3diag2kfb+usblog+sdcopy2+v3func3u+HOTREPLAY"
#else
#define CPHUDD_BUILD "pkg-v1rev-fix3+ld+diag9+blobv2diag+logsplit+v3diag2kfb+usblog+sdcopy2+v3func6a"
#endif
#endif
#define CPHUDD_HOT_DST  "/tmp/cphudd.hot"
#define CPHUDD_HOT_MIN  100000L
#define CPHUDD_HOT_MAX  4000000L

/* Returns 1 only if the file exists and looks like a usable image. */
static int hot_exec(const char *path, char **argv)
{
    unsigned char h[20];
    char buf[4096];
    size_t n;
    long sz;
    md5_ctx mc;
    unsigned char digest[16];
    int bad = 0;
    FILE *f = fopen(path, "rb");
    FILE *o;
    if (!f) return 0;
    if (fread(h, 1, sizeof h, f) != sizeof h ||
        memcmp(h, "\177ELF", 4) != 0 || h[4] != 1 ||
        h[18] != 40 || h[19] != 0) {
        fclose(f);
        return 0;                     /* not an ELF32/ARM image */
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
    sz = ftell(f);
    if (sz < CPHUDD_HOT_MIN || sz > CPHUDD_HOT_MAX) { fclose(f); return 0; }
    rewind(f);
    o = fopen(CPHUDD_HOT_DST, "wb");
    if (!o) { fclose(f); return 0; }
    md5_init(&mc);
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
        md5_update(&mc, buf, n);
        if (fwrite(buf, 1, n, o) != n) { bad = 1; break; }
    }
    if (fclose(o) != 0) bad = 1;
    fclose(f);
    if (bad) { unlink(CPHUDD_HOT_DST); return 0; }
    md5_final(&mc, digest);
    /* Re-open the copy and confirm the size: fwrite can fail silently
     * on a full tmpfs, and exec'ing a truncated ELF kills the process. */
    {
        FILE *v = fopen(CPHUDD_HOT_DST, "rb");
        if (!v) bad = 1;
        else {
            if (fseek(v, 0, SEEK_END) != 0 || ftell(v) != sz) bad = 1;
            fclose(v);
        }
    }
    if (bad) { unlink(CPHUDD_HOT_DST); return 0; }
    if (chmod(CPHUDD_HOT_DST, 0755) != 0) return 0;
    /* First 8 hex of the real MD5, so the owner can compare it against
     * `md5sum cphudd.new` on a PC. */
    dlog("hot: verified %s (%ld B, md5=%02x%02x%02x%02x) -> exec %s",
         path, sz, digest[0], digest[1], digest[2], digest[3],
         CPHUDD_HOT_DST);
    storm_guard_clear();              /* swapped image starts count at 1 */
    setenv("CPHUDD_HOT", "1", 1);
    execv(CPHUDD_HOT_DST, argv);      /* never returns on success */
    dlog("hot: execv failed: %s", strerror(errno));
    unsetenv("CPHUDD_HOT");
    return 0;
}

/* Only real removable-media filesystems are accepted. tfat is the head
 * unit's U-stick driver (pkg 7 log); vfat/exfat/msdos/ntfs cover SD cards
 * and PC-formatted sticks. This is the second half of "never be fooled
 * by the /media tmpfs placeholder" (pkg 5) -- the first half is the
 * "must start with /dev/" device test in the loop below. */
/* v3func3u: marker files are gone with the selftest subsystem. */

static int fs_is_removable(const char *fst)
{
    static const char *ok[] = {
        "tfat", "vfat", "exfat", "msdos", "ntfs", NULL
    };
    int i;
    for (i = 0; ok[i]; i++)
        if (strcmp(fst, ok[i]) == 0) return 1;
    return 0;
}

/* Look for <mount>/cphudd.new on a REAL writable removable mount.
 * fgets+strchr only: fscanf would pull __isoc99_fscanf / GLIBC_2.7. */
static int find_hot_image(char *out, size_t outlen,
                          char *fstype, size_t fstlen)
{
    char line[512];
    FILE *m = fopen("/proc/mounts", "r");
    int found = 0;
    if (!m) return 0;
    while (!found && fgets(line, sizeof line, m)) {
        /* /proc/mounts: <device> <mountpoint> <fstype> <options> ...
         * THREE fields must be walked: taking fstype as the option list
         * makes the read-only test below silently useless. */
        char *dev = line, *mp, *fst, *opt;
        if (strncmp(dev, "/dev/", 5) != 0) continue;
        mp = strchr(dev, ' ');
        if (!mp) continue;
        while (*mp == ' ') mp++;
        fst = strchr(mp, ' ');
        if (!fst) continue;
        *fst++ = '\0';
        while (*fst == ' ') fst++;
        opt = strchr(fst, ' ');
        if (!opt) continue;
        *opt++ = '\0';
        while (*opt == ' ') opt++;
        /* a read-only mount can never deliver a new image */
        if (opt[0] == 'r' && opt[1] == 'o' &&
            (opt[2] == ',' || opt[2] == ' ' || opt[2] == '\n' ||
             opt[2] == '\0'))
            continue;
        if (strncmp(mp, "/media/", 7) && strncmp(mp, "/mnt", 4) &&
            strncmp(mp, "/run/media", 10)) continue;
        if (!fs_is_removable(fst)) continue;
        snprintf(out, outlen, "%s/cphudd.new", mp);
        snprintf(fstype, fstlen, "%s", fst);
        if (access(out, R_OK) == 0) found = 1;
    }
    fclose(m);
    return found;
}

static void hot_loader(char **argv)
{
    char cand[576], fst[32];
    int round;
    if (getenv("CPHUDD_HOT")) {
        dlog("hot: already the swapped image, loader skipped");
        return;
    }
    /* 2026-11-11 18:40: was 3 rounds x 5 s = a 15 s window that ended at
     * boot+35 s. The 16:51 run shows the stick mounted at boot+~36 s and
     * `hot:` giving up at boot+35 s -- it missed by one or two seconds,
     * which is why a hot-swap that "should have worked" silently ran the
     * built-in image instead. 6 rounds = 30 s of polling, boot+50 s total,
     * which clears the observed enumeration time with margin. The cost is
     * 15 extra seconds of boot only when the stick carries no cphudd.new. */
    for (round = 0; round < 6; round++) {
        if (round) sleep(5);
        if (!find_hot_image(cand, sizeof cand, fst, sizeof fst)) continue;
        dlog("hot: candidate %s (fstype=%s, round %d)", cand, fst,
             round + 1);
        if (hot_exec(cand, argv)) return;   /* exec'd; unreachable */
        dlog("hot: %s rejected (bad/partial image), keeping built-in",
             cand);
        return;                    /* never retry a known-bad file */
    }
    dlog("hot: no writable removable mount with cphudd.new after 6 rounds");
    dlog("hot: running the built-in image %s", CPHUDD_BUILD);
}

/* Snapshot the service state. CORRECTED 2026-11-09 (Muse review):
 *
 *   service+0x38 is NOT a client-stub pointer. SVPRmtAdapter::Init does
 *   `str r0,[r4,#0x38]` with the return value of vt[0xc], and vt[0xc] is
 *   SVPRmtService_Client::InitInstance @libdevice 0x334ac, which does
 *   exactly one thing:
 *       return SVP_WaitService("svp.svc.device.remote", 5000);  // 1 / 0
 *   It creates nothing. The real RcfClient lives at client+0x54, built by
 *   the constructor, and SendMessage @0x338b4 uses that field and never
 *   reads +0x38. So ready==0 does NOT mean the frame is lost -- it only
 *   says the 5 s service wait did not succeed at bind time.
 */
/* The Rmt client is RCF::TcpEndpoint("0.0.0.0", 30101) -- 0x336cc in
 * SVPRmtService_Client::C1Ev is `movw r2,#0x7595`, and 0x7595 = 30101
 * (NOT 30021, which would be 0x7545). /proc/net/tcp prints ports as
 * host-order hex, so the remote side reads ":7595".
 *
 * /proc/net/tcp is SYSTEM-WIDE: navi also connects to 30101 during boot,
 * so a raw count proves nothing about cphudd. We therefore match socket
 * inodes taken from /proc/self/fd -- that is hard attribution, not an
 * increment guess. Only ESTABLISHED rows whose REMOTE port is 7595 are
 * counted; devicemgr's own LISTEN row (local port 7595) is excluded
 * because it never appears in the remote column of our sockets. */
static int tcp_30101_self(void)
{
    unsigned long ino[64];
    int nino = 0, n = 0;
    DIR *d;
    struct dirent *e;
    char line[256];

    d = opendir("/proc/self/fd");
    if (!d) return -1;
    while ((e = readdir(d)) != NULL && nino < 64) {
        char path[64], buf[128];
        ssize_t r;
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        snprintf(path, sizeof path, "/proc/self/fd/%s", e->d_name);
        r = readlink(path, buf, sizeof buf - 1);
        if (r <= 0) continue;
        buf[r] = '\0';
        if (strncmp(buf, "socket:[", 8) == 0)
            ino[nino++] = strtoul(buf + 8, NULL, 10);
    }
    closedir(d);
    if (!nino) return 0;

    {
        FILE *f = fopen("/proc/net/tcp", "r");
        if (!f) return -1;
        while (fgets(line, sizeof line, f)) {
            char *tok[12];
            int nt = 0;
            char *p = strtok(line, " \t\n");
            while (p && nt < 12) { tok[nt++] = p; p = strtok(NULL, " \t\n"); }
            if (nt < 10) continue;
            if (strcmp(tok[3], "01") != 0) continue;         /* ESTABLISHED */
            if (!strstr(tok[2], ":7595")) continue;          /* remote port */
            {
                unsigned long in = strtoul(tok[9], NULL, 10);
                int i;
                for (i = 0; i < nino; i++)
                    if (ino[i] == in) { n++; break; }
            }
        }
        fclose(f);
    }
    return n;
}

static void svc_state(void **svc_out, void **ready_out, void **vt_out)
{
    void *svc = g_get_svc ? g_get_svc() : NULL;
    *svc_out = svc;
    if (svc) {
        *vt_out    = *(void **)svc;
        *ready_out = *(void **)((char *)svc + 0x38);
    } else {
        *vt_out = NULL;
        *ready_out = NULL;
    }
}

/* ==================================================================
 * 2026-11-10 diag5: is the frame actually being CONSUMED?
 *
 * Everything up to SendCommand is now proven green on-car (ready=1,
 * tcp_self 2->3->4, six-step handshake, selftest completes). Yet the
 * HUD stays dark. The only remaining question is whether devicemgr
 * fans our frame out and whether vbusservice -- which subscribes to
 * group 0x4000 (Init(0x4000) + AddListener in its InitInstance) and
 * is the component that turns Rmt into CAN -- actually processes it.
 *
 * /proc/<pid>/stat utime+stime is the cheapest ground truth: a frame
 * that is parsed and forwarded costs the receiver measurable CPU. We
 * sample twice WITHOUT sending (idle baseline) and then twice across a
 * real 725c/725e burst, so ordinary CAN polling cannot be mistaken
 * for our frame.
 *
 * fgets+strtok only: sscanf would pull __isoc99_sscanf (GLIBC_2.7).
 * ================================================================== */
static int g_cpu_coarse;      /* 1 = fell back to 10 ms jiffies */

static long proc_cpu(const char *name, int *pid_out)
{
    DIR *d = opendir("/proc");
    struct dirent *e;
    long total = -1;
    if (!d) return -1;
    while ((e = readdir(d)) != NULL) {
        char p[64], buf[512];
        FILE *f;
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        snprintf(p, sizeof p, "/proc/%s/comm", e->d_name);
        f = fopen(p, "r");
        if (!f) continue;
        if (!fgets(buf, sizeof buf, f)) { fclose(f); continue; }
        {
            char *nl = strchr(buf, '\n');
            if (nl) *nl = '\0';
        }
        if (strcmp(buf, name) != 0) { fclose(f); continue; }
        fclose(f);
        if (pid_out) *pid_out = atoi(e->d_name);

        /* Preferred: schedstat field 1 = CPU time in NANOSECONDS.
         * /proc/<pid>/stat only has 10 ms jiffies, which cannot resolve
         * the cost of a handful of messages. schedstat needs
         * CONFIG_SCHEDSTATS, so fall back rather than report nothing. */
        snprintf(p, sizeof p, "/proc/%s/schedstat", e->d_name);
        f = fopen(p, "r");
        if (f) {
            if (fgets(buf, sizeof buf, f)) {
                char *sp = strchr(buf, ' ');
                if (sp) *sp = '\0';
                total = strtol(buf, NULL, 10);
                g_cpu_coarse = 0;
            }
            fclose(f);
            if (total >= 0) break;
        }

        snprintf(p, sizeof p, "/proc/%s/stat", e->d_name);
        f = fopen(p, "r");
        if (f) {
            if (fgets(buf, sizeof buf, f)) {
                char *rp = strrchr(buf, ')');       /* skip "pid (comm)" */
                if (rp) {
                    int idx = 3;                    /* state = field 3 */
                    char *tok = rp + 1;
                    total = 0;
                    while (tok && *tok) {
                        char *sp;
                        while (*tok == ' ') tok++;
                        if (!*tok) break;
                        sp = strchr(tok, ' ');
                        if (sp) *sp = '\0';
                        if (idx == 14 || idx == 15)     /* utime + stime */
                            total += strtol(tok, NULL, 10);
                        if (!sp) break;
                        idx++;
                        tok = sp + 1;
                        if (idx > 15) break;
                    }
                    if (total >= 0) {
                        total *= 10000000L;          /* 1 jiffy = 10 ms */
                        g_cpu_coarse = 1;
                    }
                }
            }
            fclose(f);
        }
        break;
    }
    closedir(d);
    return total;
}

/* One snapshot line. -1 means "process not present" (a valid finding:
 * navi is not running, or the comm name differs from what we expect).
 * The unit tag says whether the numbers are true nanoseconds (schedstat)
 * or 10 ms jiffies scaled up (stat fallback) -- with "coarse" a 50-frame
 * burst may legitimately show 0, so the delta logic must not be applied. */
static void diag_cpu(const char *tag)
{
    int pd = 0, pv = 0, pn = 0;
    long cd = proc_cpu("devicemgr", &pd);
    long cv = proc_cpu("vbusservice", &pv);
    long cn = proc_cpu("navi", &pn);
    dlog("diag: cpu[%s] unit=%s devicemgr=%ld(pid %d) vbusservice=%ld(pid %d) navi=%ld(pid %d)",
         tag, g_cpu_coarse ? "coarse-jiffies" : "ns",
         cd, pd, cv, pv, cn, pn);
}

/* Dump every process name we can read. The collector's `ps` only ever
 * printed the current process group (4 lines), so we still do not know
 * whether navi was running during the test -- and if it was, HUD could
 * be owned by it. This closes that blind spot and also tells us the
 * exact comm string to look for if a name lookup returned -1. */
static void diag_proc_list(void)
{
    DIR *d = opendir("/proc");
    struct dirent *e;
    char line[240];
    int n = 0;
    if (!d) { dlog("diag: ps /proc unreadable"); return; }
    line[0] = '\0';
    while ((e = readdir(d)) != NULL) {
        char p[64], buf[64];
        FILE *f;
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        snprintf(p, sizeof p, "/proc/%s/comm", e->d_name);
        f = fopen(p, "r");
        if (!f) continue;
        if (fgets(buf, sizeof buf, f)) {
            char *nl = strchr(buf, '\n');
            if (nl) *nl = '\0';
            if (strlen(line) + strlen(buf) + 14 > sizeof line - 2) {
                dlog("diag: ps %s", line);
                line[0] = '\0';
            }
            snprintf(line + strlen(line), sizeof line - strlen(line),
                     "%s:%s ", e->d_name, buf);
            n++;
        }
        fclose(f);
    }
    closedir(d);
    if (line[0]) dlog("diag: ps %s", line);
    dlog("diag: ps total %d processes", n);
}

/* 300 ms of dead time: the only wait primitive here is poll(). */
static void diag_wait(void)
{
    poll(NULL, 0, 300);
}

/* ==================================================================
 * 2026-11-10 diag7: the SPI interrupt counter.
 *
 * diag6 settled the upstream question: 300 frames raised devicemgr's
 * CPU time by 110-120 ms, twice, reproducibly -- the frames DO reach
 * devicemgr. But /proc/<pid>/schedstat does not exist on this kernel
 * (unit=coarse-jiffies, 10 ms granularity), so the CPU counter cannot
 * tell us whether devicemgr then handed the frames to
 * /dev/mcu_spi via libhal-remote.
 *
 * SPI transfers raise interrupts. /proc/interrupts lists the DRA7xx
 * SPI controllers by base address -- the same addresses that appear as
 * kernel threads (irq/322-4807000, spi1, spi2, mcu_spi_write). Summing
 * the per-CPU columns of every line whose name contains one of those
 * bases gives a monotonic counter with no granularity problem at all.
 *
 * Sampling twice without sending (idle) and twice across a burst lets
 * ordinary MCU-initiated traffic cancel out: only the delta that the
 * burst adds counts.
 * ================================================================== */
static long spi_irq_count(void)
{
    static const char *bases[] = {
        "4807000", "4807200", "4806000", "4807a00", "4807c00",
        "spi", NULL
    };
    char line[512];
    FILE *f = fopen("/proc/interrupts", "r");
    long total = 0;
    int i;
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) {
        char *p;
        int hit = 0;
        for (i = 0; bases[i]; i++)
            if (strstr(line, bases[i])) { hit = 1; break; }
        if (!hit) continue;
        p = strchr(line, ':');          /* skip the "322:" label */
        if (!p) continue;
        p++;
        while (*p) {
            while (*p == ' ' || *p == '\t') p++;
            if (*p < '0' || *p > '9') break;   /* ERR / MIS / name */
            total += strtol(p, &p, 10);
        }
    }
    fclose(f);
    return total;
}

static void diag_irq(const char *tag)
{
    long n = spi_irq_count();
    dlog("diag: irq[%s] spi_total=%ld (-1=unreadable)", tag, n);
    if (n == 0) {
        /* Zero means the match failed, not that no SPI exists -- the
         * kernel threads irq/322-4807000 and mcu_spi_write are right
         * there in the ps list. Dump the real format once so the next
         * build can parse it instead of burning another flash cycle. */
        static int dumped;
        if (!dumped) {
            char line[256];
            FILE *f = fopen("/proc/interrupts", "r");
            int i = 0;
            dumped = 1;
            if (f) {
                while (i < 24 && fgets(line, sizeof line, f)) {
                    char *nl = strchr(line, '\n');
                    if (nl) *nl = '\0';
                    dlog("diag: irqline %s", line);
                    i++;
                }
                fclose(f);
                dlog("diag: irqline (dumped %d lines)", i);
            } else {
                dlog("diag: /proc/interrupts unreadable");
            }
        }
    }
}

static int rmt_send(uint16_t cmd, struct rmt_param *p)
{
    static unsigned total = 0;
    static unsigned shown = 0;
    int r;
    total++;
    /* PRE line survives even if g_send() itself crashes: a "send PRE"
     * with no matching "send #" proves the fault is inside SendCommand. */
    if (total <= 3)
        dlog("send PRE #%u cmd=%04x len=%u", total, cmd, p->len);
    r = g_send(g_adapter, cmd, p);
    if (shown < 8) {
        void *svc, *ready, *vt;
        svc_state(&svc, &ready, &vt);
        /* ret is operator-delete garbage; ready is the only meaningful
         * field (1 = remote service was up at bind time, 0 = 5 s timeout). */
        dlog("send #%u cmd=%04x len=%u ready=%d",
             total, cmd, p->len, (int)(long)ready);
        shown++;
    }
    return r;
}
#ifdef RG_HOST_TEST
static void host_send_arrow(uint16_t icon);
static void host_send_distance(uint16_t metres);
static void host_send_lane(const uint8_t lane8[8]);
static void send_arrow(uint16_t icon) { host_send_arrow(icon); }
static void send_distance(uint16_t metres) { host_send_distance(metres); }
static void send_lane(const uint8_t lane8[8]) { host_send_lane(lane8); }
#else
static void send_arrow(uint16_t icon)
{
    /* pkg 7 ground truth: 0x725c len=1. v1 sent a u16 (len=2). */
    struct rmt_param p; param_reset(&p); param_u8(&p, (uint8_t)icon);
    rmt_send(0x725c, &p);
}
static void send_distance(uint16_t metres)
{
    struct rmt_param p; param_reset(&p); param_u16(&p, metres);
    rmt_send(0x725e, &p);
}
static void send_lane(const uint8_t lane8[8])
{
    struct rmt_param p; param_reset(&p); param_bytes(&p, lane8, 8);
    rmt_send(0x725d, &p);
}
#endif
/* v3func6 (Item 4): only emit all-zero 725d on hide when a lane was actually
 * on screen (clear_lane != 0). Startup/replay/cycle callers still use
 * send_hide() which passes clear_lane=1 to claim/clear the HUD layer. */
static void send_hide_ex(int clear_lane)
{
    static const uint8_t zero8[8] = { 0 };
    send_arrow(0);
    send_distance(0);
    if (clear_lane)
        send_lane(zero8);
}
static void send_hide(void)
{
    send_hide_ex(1);
}
static void send_u8_cmd(uint16_t cmd, uint8_t v)
{
    struct rmt_param p; param_reset(&p); param_u8(&p, v);
    rmt_send(cmd, &p);
}

/* ==================================================================
 * diag6 probe: one idle/burst pair, callable at several points in the
 * boot timeline.
 *
 * Why more than one call site: the first probe used to fire ~40 s
 * after bind. If vbusservice's own framework registration (publisher
 * creation in its InitInstance) is not complete by then, a zero delta
 * would be a FALSE NEGATIVE -- and we would have no way to tell that
 * apart from "the frame never arrived". Running the same probe late
 * (after the 173 s selftest) gives a second, definitely-warm window;
 * comparing early vs late answers the timing question directly.
 *
 * Why alternating 2/3 + ramping distance: if anything downstream
 * forwards on CHANGE only, identical frames collapse into one forward
 * and the probe reads zero for a perfectly working receiver.
 *
 * Why 150 pairs (300 messages): Muse's estimate is ~1 ms of receiver
 * CPU for 50 frames, while a busy CAN service can jitter by
 * milliseconds over a 300 ms window. 150 pairs raises the signal ~3x
 * to ~3 ms; combined with the two-window design that is enough to
 * separate signal from jitter. 300 messages is ~78 ms of bus time on
 * 500 kbit CAN -- noticeable but not a flood.
 * ================================================================== */
#define PROBE_PAIRS 150

static void probe_burst(const char *tag)
{
    char t0[28], t1[28], t2[28], tb[28];
    int i;
    snprintf(t0, sizeof t0, "%s-t0", tag);
    snprintf(t1, sizeof t1, "%s-idle", tag);
    snprintf(t2, sizeof t2, "%s-after", tag);
    snprintf(tb, sizeof tb, "%s-burstend", tag);

    diag_cpu(t0);
    diag_irq(t0);
    diag_wait();                     /* 300 ms of silence */
    diag_cpu(t1);
    diag_irq(t1);                    /* idle baseline, same window length */
    dlog("diag: probe[%s] %d x 725c=2/3 alternating, 725e ramp",
         tag, PROBE_PAIRS);
    for (i = 0; i < PROBE_PAIRS; i++) {
        send_arrow((uint16_t)((i & 1) ? 3 : 2));
        send_distance((uint16_t)(100 + (i % 40) * 10));
    }
    diag_irq(tb);                    /* right after the last write returns */
    diag_wait();                     /* 300 ms for the receiver to work */
    diag_cpu(t2);
    diag_irq(t2);
}
static void send_register_source(void)
{
    /* pkg 7 ground truth: SEND 7262 len=1 data=00.
     * v1 sent len=2 data=01 00 (analysis-03 §4.2 "0x7262=1"). */
    send_u8_cmd(0x7262, 0x00);
}

/* ==================================================================
 * 2026-11-10 diag8: replicate launcher's display-source pair.
 *
 * launcher @0x40510 (constructor tail) sends these two back to back:
 *   0x405dc  movw r2, #0x7262 ; r3 = 1        -> 7262 len=1 data=[01]
 *   0x405f4  movw r2, #0x7285 ; data=[01,09]  -> 7285 len=2 data=[01,09]
 * and @0x348e0 (inside the app-list focus handler) sends 7285[01,09]
 * alone, conditionally -- so 7285 is a UI-event-time command, not a
 * boot-time config, and it CAN be sent on its own.
 *
 * navi never sends 7285. That is the whole point: launcher is the
 * component that tells the MCU which source currently owns the display,
 * and pkg 7 could light the HUD because the owner was already using
 * navi at the time.
 *
 * Reproduced as a PAIR on purpose. If only 7285 were sent and the MCU
 * actually keys on the sequence, a negative result would be
 * indistinguishable from "wrong command". The pair costs one extra
 * frame and 7262 is already in our handshake -- only the data byte
 * differs (01 here vs 00 from navi).
 *
 * Risk: 7285 is a command the car sends on every app switch, so one
 * extra copy can at most flip the HMI state briefly; a reboot restores
 * it. Set CPHUDD_NO_SRC_PAIR=1 to skip it for an A/B run.
 * ================================================================== */
static void __attribute__((unused)) send_launcher_source_pair(void)
{
    struct rmt_param p;
    if (getenv("CPHUDD_NO_SRC_PAIR")) {
        dlog("diag: launcher pair SKIPPED (CPHUDD_NO_SRC_PAIR)");
        return;
    }
    param_reset(&p); param_u8(&p, 0x01);
    rmt_send(0x7262, &p);
    param_reset(&p); param_u8(&p, 0x01); param_u8(&p, 0x09);
    rmt_send(0x7285, &p);
    dlog("diag: sent launcher pair 7262[01] + 7285[01,09]");
}

typedef void (*rcf_init_t)(void *cfg);

/* Dump the framework libraries actually mapped into THIS process. If
 * RCF::init still fails next time, this line tells us immediately whether
 * libRCF was loaded at all or the loader refused it. Only fgets/strstr,
 * so the GLIBC_2.4 baseline is preserved. */
static void dlog_lib_maps(void)
{
    char line[256];
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) { dlog("bind: /proc/self/maps unreadable"); return; }
    while (fgets(line, sizeof line, f)) {
        char *p;
        if (!strstr(line, "libRCF") && !strstr(line, "libremote") &&
            !strstr(line, "libdevice") && !strstr(line, "libbasic"))
            continue;
        p = strchr(line, '\n');
        if (p) *p = '\0';
        dlog("bind: map %s", line);
    }
    fclose(f);
}

static int bind_libremote(void)
{
    dlog("bind: start");
    /* ==============================================================
     * 2026-11-08 ROOT CAUSE #2 (v2/fix2 on-car log, 20:27 CST).
     *
     * dlopen("libremote.so", RTLD_NOW) WITHOUT RTLD_GLOBAL puts
     * libremote AND its whole DT_NEEDED tree (libdevice / libbasic /
     * libRCF ...) in the LOCAL scope of that handle. dlsym(RTLD_DEFAULT)
     * searches the GLOBAL scope only, so RCF::init was invisible even
     * though the name was spelled correctly. v2 log, 8 restarts:
     *     bind: RCF::init symbol NOT found (all candidates)
     *     bind: ctor done
     *     bind: step 1/6 Init(0x8000)      <-- dies here, no step 2/5
     * SVPRmtAdapter::Init calls SVP_GetRmtService(), which constructs
     * an SVPRmtService_Client (RCF client stub); with RCF never
     * initialised that constructor dereferences a NULL runtime.
     *
     * Reference: the stock svp/bin/test.remote is itself a standalone
     * sender. It links the whole framework via DT_NEEDED (global scope)
     * and calls RCF::init(NULL) BEFORE GetInstance()/Init(0x18000).
     * ============================================================== */
    void *h = dlopen("libremote.so", RTLD_NOW | RTLD_GLOBAL);
    if (!h) h = dlopen("/svp/lib/libremote.so", RTLD_NOW | RTLD_GLOBAL);
    if (!h) {
        fprintf(stderr, "cphudd: cannot dlopen libremote.so: %s\n", dlerror());
        dlog("bind: dlopen libremote FAILED: %s", dlerror());
        return -1;
    }
    dlog("bind: libremote loaded (RTLD_GLOBAL)");
    dlog_lib_maps();

    /* Root cause #1 (pkg 9): the mangled name needs FOUR "Li0E"
     * template arguments. libRCF.so.2.2.0.0 exports four and the stock
     * test.remote imports four; v1 used three, so dlsym always failed. */
    static const char rcf_name[] =
        "_ZN3RCF4initEPNS_32RcfConfigurationDetectMismatchesILi0ELi0ELi0ELi0EEE";

    /* Three independent resolution paths, each logged. POSIX says a
     * dlopen handle searches that object plus its full dependency tree,
     * so path A alone must succeed now that libRCF is a DT_NEEDED of
     * libremote. B and C are belt-and-braces for odd loader behaviour. */
    rcf_init_t rcf_init = (rcf_init_t)dlsym(h, rcf_name);
    if (rcf_init) {
        dlog("bind: RCF::init resolved via libremote handle (dep tree)");
    } else {
        rcf_init = (rcf_init_t)dlsym(RTLD_DEFAULT, rcf_name);
        if (rcf_init)
            dlog("bind: RCF::init resolved via RTLD_DEFAULT (RTLD_GLOBAL)");
    }
    if (!rcf_init) {
        void *r = dlopen("libRCF.so.2.2.0.0", RTLD_NOW | RTLD_GLOBAL);
        dlog("bind: explicit libRCF dlopen %s", r ? "ok" : "failed");
        if (r) rcf_init = (rcf_init_t)dlsym(r, rcf_name);
        if (rcf_init)
            dlog("bind: RCF::init resolved via explicit libRCF dlopen");
    }
    if (!rcf_init) {
        /* Do NOT touch Init()/SendCommand(): with RCF uninitialised they
         * segfault, which produced the 1617-restart log storm in pkg 9.
         * Returning -1 makes main park quietly instead. */
        dlog("bind: FATAL RCF::init unresolved by all 3 paths -> parking "
             "(Init/SendCommand deliberately NOT called)");
        return -1;
    }
    dlog("bind: calling RCF::init(NULL)");
    rcf_init(NULL);
    dlog("bind: RCF::init(NULL) returned");
    adapter_ctor_t ctor =
        (adapter_ctor_t)dlsym(h, "_ZN13SVPRmtAdapterC1Ev");
    adapter_init_t init =
        (adapter_init_t)dlsym(h, "_ZN13SVPRmtAdapter4InitEj");
    g_send = (send_command_t)dlsym(h, "_ZN13SVPRmtAdapter11SendCommandEtP15SVPRmtParameter");
    /* Same singleton SVPRmtAdapter::Init assigns to its file-global, so
     * calling it here is idempotent and lets us inspect the live state. */
    g_get_svc = (get_service_t)dlsym(h, "_Z17SVP_GetRmtServicev");
    if (!g_get_svc)
        g_get_svc = (get_service_t)dlsym(RTLD_DEFAULT, "_Z17SVP_GetRmtServicev");
    if (!ctor || !init || !g_send) {
        fprintf(stderr, "cphudd: libremote symbol resolution failed\n");
        dlog("bind: symbol resolution FAILED (ctor=%p init=%p send=%p)",
             (void *)ctor, (void *)init, (void *)g_send);
        return -1;
    }
    dlog("bind: symbols ctor=%p init=%p send=%p",
         (void *)ctor, (void *)init, (void *)g_send);
    memset(g_adapter, 0, sizeof g_adapter);
    ctor(g_adapter);
    dlog("bind: ctor done");
    /* Step-by-step stage log: if the bare process still dies, the LAST
     * "bind: step N/5" line names the exact crashing call. */
    /* Init's only side effect that matters: the first call runs
     * SVPRmtService_Client::InitInstance, i.e. SVP_WaitService(name,5000).
     * Timing it tells us whether the 5 s wait was consumed (service not
     * up yet) or returned immediately. */
    dlog("bind: step 1/6 Init(0x8000)");
    {
        time_t t0 = time(NULL);
        init(g_adapter, 0x8000);
        dlog("diag: Init(0x8000) took %lds (5s => WaitService timed out)",
             (long)(time(NULL) - t0));
    }
    dlog("bind: step 2/6 SEND 7271");
    send_u8_cmd(0x7271, 0x00);
    dlog("bind: step 3/6 SEND 7d65");
    send_u8_cmd(0x7d65, 0x00);
    /* Baseline BEFORE InitListener: if this is already 1, the RcfClient
     * connected lazily on the earlier sends; if it flips 0->1 across
     * InitListener, the callback setup is what opened it. */
    dlog("diag: tcp_self=%d before InitListener", tcp_30101_self());
    dlog("bind: step 4/6 Init(0x4000)");
    {
        time_t t0 = time(NULL);
        init(g_adapter, 0x4000);
        dlog("diag: Init(0x4000) took %lds", (long)(time(NULL) - t0));
    }
    /* step 5: InitListener. navi does NOT call it (its .dynsym has no such
     * import and SVPRmtAdapter::C1Ev does no RCF work), so this is an
     * EXPERIMENT, not a proven fix: SVPRmtService_Client::InitListener
     * @0x3397c does RcfServer::bind + start + createCallbackConnection +
     * the server-side SetMessageFilter RPC. Guarded so a throw/abort here
     * names itself in the log instead of looking like a silent failure. */
    dlog("bind: step 5/6 InitListener");
    {
        init_listener_t il = (init_listener_t)dlsym(
            h, "_ZN20SVPRmtService_Client12InitListenerEv");
        void *svc = g_get_svc ? g_get_svc() : NULL;
        if (il && svc) {
            il(svc);
            dlog("bind: InitListener returned (tcp_self=%d)",
                 tcp_30101_self());
        } else {
            dlog("bind: InitListener SKIPPED (sym=%p svc=%p)",
                 (void *)il, svc);
        }
    }
    dlog("bind: step 6/6 SEND 7262");
    send_u8_cmd(0x7262, 0x00);
    /* ---- diag9: navi's #7 ------------------------------------------
     * rmspy recorded SEVEN sends in navi's open sequence, all within the
     * same epoch second:
     *   #1 CTOR  #2 INIT 8000  #3 SEND 7271[00]  #4 SEND 7d65[00]
     *   #5 INIT 4000           #6 SEND 7262[00]  #7 SEND 725d len=8 ALL ZERO
     * #7 is the ONLY send-side difference between navi and cphudd, and it
     * sits exactly at the session-start position -- immediately after 7262,
     * before any guidance frame (navi's first 725c comes ~5 min later).
     * Earlier reports dropped this line from the comparison table and then
     * concluded "no hidden frame"; that conclusion had no basis. Reproduce
     * #7 verbatim here, then the send side is truly byte-identical.
     * Set CPHUDD_NO_LANE7=1 to skip it for an A/B run. */
    /* v3func3u: the no_lane7 A/B arm is retired -- the experiment answered
     * its question and the marker file is gone with the selftest subsystem.
     * Step 7 is now unconditional, byte-identical to navi. */
    {
        static const uint8_t zero8[8] = { 0 };
        send_lane(zero8);
        dlog("bind: step 7/7 SEND 725d len=8 all-zero (navi #7)");
    }
    dlog("bind: pkg7 handshake done (Init8000/7271/7d65/Init4000/IL/7262/725d0)");

    /* ---- diagnostics (fix3+diag, corrected 2026-11-09) ----
     * service+0x38 = return value of vt[0xc]() = InitInstance() =
     * SVP_WaitService("svp.svc.device.remote", 5000). 1 = the remote
     * service was already registered when we bound; 0 = that 5 s wait
     * did not succeed. It is a readiness flag, NOT a client pointer,
     * and SendMessage never reads it -- so 0 does not by itself prove
     * the frame is dropped.
     *
     * We deliberately do NOT call vt[0x24] here: that is the LOCAL
     * SVPRmtService_Client::SetMessageFilter(mask), which only does
     * `str mask,[client+0x3b0]` under a mutex and returns void. Calling
     * it would poke runtime state and its return value is meaningless. */
    if (g_get_svc) {
        void *svc, *ready, *vt;
        svc_state(&svc, &ready, &vt);
        dlog("diag: svc=%p vt=%p ready=%d (1=remote svc up at bind, "
             "0=WaitService 5s timeout)",
             svc, vt, (int)(long)ready);
    } else {
        dlog("diag: SVP_GetRmtService NOT resolvable");
    }
    /* Is there an actual TCP connection to devicemgr's RCF port? */
    dlog("diag: tcp_self=%d after handshake (-1=unreadable)",
         tcp_30101_self());

    /* The one handshake step we have NOT replicated. navi's
     * dsv_serial_init @0x34130 (NOT 0x3411c -- that is its literal
     * pool) looks up key 0x8000 in the adapter's own
     * map<uint32_t, SVPRmtSkeleton*> and, when absent, inserts a
     * lazily-built skeleton *before* sending 7271/7d65:
     *   0x34258 cmp r3,#0x8000 ; 0x342c4 mov ip,#0x8000
     *   0x342d8 bl _Rb_tree::_M_insert_unique
     *   0x34274/0x3428c movw r2,#0x7271/#0x7d65 -> SVPAsuCan wrapper
     *   0x342b4 bl CSemmaphore::wait        (waits for the reply)
     *
     * SendCommand does NOT read this map (verified over its full 308
     * bytes), so an empty map cannot block our sends. But if 7d65's
     * reply arrives on the 0x8000 group and only a registered skeleton
     * can receive it, we are missing that half of the exchange.
     * This line only READS: _Rb_tree's root lives at adapter+0xc and
     * its header (the end() node) at adapter+8. Nothing is written. */
    {
        void *root = *(void **)((char *)g_adapter + 0xc);
        void *hdr  = (char *)g_adapter + 8;
        dlog("diag: adapter map root=%p header=%p empty=%d "
             "(navi inserts {0x8000,skeleton} here)",
             root, hdr, (root == NULL || root == hdr));
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* daemon                                                              */
/* ------------------------------------------------------------------ */
/* v3func1 (2026-11-14): now_ms() existed only to feed the 3 s silence
 * fail-safe, which this version removes. Dropped so the build stays at
 * -Wall -Wextra with zero warnings; keeping a dead function "just in
 * case" is how a build starts warning and people stop reading warnings. */

/* v3func4b (2026-11-16 13:30): rp_ms() is defined further down with the
 * replay engine. apply_frame() now needs a timestamp, so forward-declare
 * rather than move it -- moving it would drag the whole recorder block up
 * and make this diff unreadable. */
static long rp_ms(void);

/* How long without a visible frame counts as "a new guidance session".
 * 60 s is chosen against the real thing: the commute log shows gaps of
 * 3-4 minutes between sessions and sub-second gaps inside one. Anything
 * in between would be a guess, and a guess here only changes how many
 * times the lane line is printed -- never whether it is printed. */
#define LANE_SESSION_GAP_MS 60000L

struct shown_state {
    int      active;
    uint8_t  icon;
    uint16_t dist;
    /* v3func4b (2026-11-16): lane-guidance state as reported by the phone,
     * carried in rg_pkt.reserved[0..1] (wire stays 36 B). This is NOT the
     * forwarded 0x725d payload below -- it is the phone's own answer to
     * "am I doing lane guidance at all", which is the one fact the AMap
     * lane question hinges on (Muse §20 exp-0 / owner §23):
     *   showing=0 -> the phone never built a lane-guidance object, so no
     *                head-unit change can produce 0x5204. Question closed.
     *   showing=1 and c4=0 -> the object exists but no frames come; THAT
     *                is when a declaration/subscription experiment is worth
     *                a flash round. */
    uint8_t  lane_showing;
    uint8_t  lane_index;
    uint8_t  lane_seen;      /* 0 until the first lane line is written */
    long     lane_last_ms;   /* timestamp of the previous VISIBLE frame */
    /* v3func4 (2026-11-16): lane forwarding. lane_valid mirrors the blob's
     * RG_F_LANE_VALID, lane8 is the 0x725d payload verbatim (8 bytes, one
     * per lane). Tracked separately from `active` because a frame can
     * carry guidance without a lane frame (0x5204 only arrives on Apple
     * sessions -- 高德 never puts lanes on the iAP2 instrument channel). */
    uint8_t  lane_valid;
    uint8_t  lane8[8];
    long     lane_sent_ms;   /* v3func5: ms timestamp of last 725d send (1 Hz resend) */
    uint8_t  lane_knock;     /* v3func6 (Item 7): 1 while 725e is temporarily knocked to 900 m */
};

/* v3func6 (Item 7): HUD lane-row knock rule (gateprobe1 verified 2026-11-24).
 * The Mazda/SVP HUD draws ONLY lane arrows + speed (no distance text, no turn
 * arrow) in the 301-1000 m band, and blanks the whole card above ~1000 m.
 * Only when lane_valid==1 and real distance > 1000 m, forward 900 m on 725e
 * to open the lane band; restore real distance immediately on <=1000 m or
 * lane clear. */
#define RG_LANE_KNOCK_THRESH 1000u
#define RG_LANE_KNOCK_DIST   900u

/* v3func4: recorder lives with the replay harness further down, but every
 * frame goes through apply_frame(), so it needs the declaration here. */
static void rp_record(const struct rg_pkt *pkt);
static void rp_rec_on_new_session(void);

static void apply_frame(const struct rg_pkt *pkt, struct shown_state *sh)
{
    /* v3func1 (2026-11-14): icon==0 is NOT a hide trigger. It only
     * means "no glyph for this frame" (ARRIVE_* map to 0), and the
     * distance is still counting down. Hiding is decided solely by
     * RG_F_VISIBLE. Do NOT add a `pkt->icon &&` guard on send_arrow
     * below: that would suppress send_arrow(0) and leave the last
     * turn arrow frozen on screen for the whole arrival segment. */
    {
        long now = rp_ms();
        if (!sh->lane_seen || (now - sh->lane_last_ms > LANE_SESSION_GAP_MS))
            rp_rec_on_new_session();
    }
    rp_record(pkt);        /* v3func4: record EVERY frame, hide included */

    /* ---- v3func4b: lane-guidance state, per session -------------------
     * Muse §20 experiment 0 / owner §23 (13:17): the AMap lane question is
     * down to ONE fact -- does a real AMap session report lane_showing=1,
     * i.e. did the phone build a lane-guidance object at all?
     *   showing=0            -> phone never built it. No head-unit change
     *                           can conjure 0x5204; the question closes
     *                           here, and we stop spending rounds on it.
     *   showing=1, c4=0      -> object exists, frames don't come. Only THEN
     *                           is a declaration/subscription experiment
     *                           worth a flash.
     * The blob already parsed both TLVs and threw them away; they now ride
     * in rg_pkt.reserved[0..1] so rg_pkt stays 36 B.
     *
     * Placed BEFORE the visibility check on purpose: the state can move on
     * a hidden frame, and a missed move here reads exactly like "the phone
     * never sent it" -- the failure mode this project keeps paying for.
     *
     * Printed on CHANGE, plus one line per session, because "showing never
     * changed" and "the probe never ran" must not look the same in a log.
     * A session is a gap of >60 s in frames, which is what a new CarPlay
     * guidance session actually looks like (commute log: minutes between
     * sessions, sub-second inside one). */
    {
        uint8_t ls = pkt->reserved[0];
        uint8_t li = pkt->reserved[1];
        long now = rp_ms();
        int new_sess = (!sh->lane_seen) ||
                       (now - sh->lane_last_ms > LANE_SESSION_GAP_MS);
        if (new_sess || ls != sh->lane_showing || li != sh->lane_index) {
            dlog("lane: %s showing=%u index=%u (was %u/%u)",
                 new_sess ? "SESSION" : "change",
                 (unsigned)ls, (unsigned)li,
                 (unsigned)sh->lane_showing, (unsigned)sh->lane_index);
            sh->lane_showing = ls;
            sh->lane_index = li;
            sh->lane_seen = 1;
        }
        sh->lane_last_ms = now;
    }

    if (!(pkt->flags & RG_F_VISIBLE)) {
        if (sh->active) {
            send_hide_ex(sh->lane_valid ? 1 : 0);
            sh->active = 0;
#ifndef RG_NO_LANE_FWD
            /* v3func4g-fix1 (2026-11-22, Muse brief §4.2): send_hide() has
             * already pushed a zero8 lane frame, so the SCREEN is clear --
             * but the mirror state must be reset as well. Otherwise the
             * first lane image of the next session compares equal to the
             * last one of this session and memcmp() swallows it, leaving
             * the row blank until the pattern happens to change. */
            sh->lane_valid = 0;
            sh->lane_sent_ms = 0;
            if (sh->lane_knock) {
                dlog("lane: knock OFF (hide)");
                sh->lane_knock = 0;
            }
            memset(sh->lane8, 0, 8);
#endif
        }
        return;
    }
    {
        uint16_t eff_dist = pkt->distance_m;
#ifndef RG_NO_LANE_FWD
        uint8_t knock_now = ((pkt->flags & RG_F_LANE_VALID) &&
                             pkt->distance_m > RG_LANE_KNOCK_THRESH) ? 1u : 0u;
        if (knock_now)
            eff_dist = RG_LANE_KNOCK_DIST;
        if (knock_now != sh->lane_knock) {
            if (knock_now)
                dlog("lane: knock ON dist=%u->%u",
                     (unsigned)pkt->distance_m, (unsigned)eff_dist);
            else
                dlog("lane: knock OFF dist=%u->%u",
                     (unsigned)RG_LANE_KNOCK_DIST, (unsigned)eff_dist);
            sh->lane_knock = knock_now;
        }
#endif
        if (!sh->active || sh->icon != pkt->icon)
            send_arrow(pkt->icon);
        if (!sh->active || sh->dist != eff_dist)
            send_distance(eff_dist);
        sh->dist = eff_dist;
    }
    /* v3func4 (2026-11-16): lane forwarding is ON. The blob now sends the
     * real 0x725d payload (8 bytes, one per lane, 0x00 empty / 0x16 lane
     * present / 0x01 recommended) instead of the withdrawn 24-byte triple,
     * so there is nothing left to translate -- forward verbatim.
     *
     * Sent LAST on purpose: arrow and distance are the load-bearing
     * content, and the lane row shares the overlay layer with them. If an
     * unattested lane byte ever closes the layer (hazard H-2 from the
     * 11-14 baseline round), it must not take the arrow down with it in
     * the same burst.
     *
     * Only three byte values can arrive (the blob emits nothing else), and
     * all three were captured from the stock navi -- that is the whole
     * reason this is safe enough to ship. */
#ifndef RG_NO_LANE_FWD
    {
#ifdef RG_HOST_TEST
        extern unsigned g_host_lane_n;
#define lane_n g_host_lane_n
#else
        static unsigned lane_n = 0;
#endif
        if (pkt->flags & RG_F_LANE_VALID) {
            if (!sh->lane_valid || memcmp(sh->lane8, pkt->lane8, 8) != 0) {
                memcpy(sh->lane8, pkt->lane8, 8);
                send_lane(sh->lane8);
                sh->lane_sent_ms = rp_ms();
                lane_n++;
                /* v3func4g-fix1 (2026-11-22, Muse brief §6.1): the old 8-line
                 * cap is gone. Every forwarded lane frame is now logged, because
                 * the acceptance run has to see whether a zero8 clear really
                 * went out after each intersection -- a truncated log cannot
                 * answer that. lane_n still numbers them so a gap is obvious. */
                dlog("lane #%u %02x %02x %02x %02x %02x %02x %02x %02x",
                     lane_n,
                     sh->lane8[0], sh->lane8[1], sh->lane8[2], sh->lane8[3],
                     sh->lane8[4], sh->lane8[5], sh->lane8[6], sh->lane8[7]);
            }
            sh->lane_valid = 1;
        } else if (sh->lane_valid) {
            /* v3func4g-fix1 (2026-11-22, Muse brief §4.1): VALID 1 -> 0.
             * v3func5 (fix1a §3 merged): log exactly one `lane #N ... clear`
             * line sharing lane_n with the forward branch; hide branch does
             * NOT print this line. Clear timing/edge semantics unchanged. */
            static const uint8_t zero8[8] = { 0 };
            send_lane(zero8);
            lane_n++;
            dlog("lane #%u 00 00 00 00 00 00 00 00 clear", lane_n);
            sh->lane_valid = 0;
            sh->lane_sent_ms = 0;
            memset(sh->lane8, 0, 8);
        }
#ifdef RG_HOST_TEST
#undef lane_n
#endif
    }
#endif /* !RG_NO_LANE_FWD -- OFF in the hot replay build, see the note at
        * the top of this file: an open H-2 hazard would contaminate the
        * 4/5 verdict, and a contaminated verdict is worse than none. */
    sh->active = 1;
    sh->icon = pkt->icon;
}

#ifndef RG_NO_LANE_FWD
/* v3func5 (Feature 2: lane resend): while a lane pattern is on screen
 * (active && lane_valid), resend the exact same 8-byte 0x725d payload at
 * 1 Hz -- matching stock navi's continuous resend cadence (pkg7 median 1.6 s)
 * without delaying clear. */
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
#endif

/* Bind the loopback UDP socket ONCE and share it between the one-shot
 * selftest and the daemon. Binding before the selftest is what lets a
 * real blob frame arrive DURING calibration and interrupt it. */
static int udp_bind(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { dlog("udp: socket() failed: %s", strerror(errno)); return -1; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(RG_UDP_PORT);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        dlog("udp: bind(127.0.0.1:%d) failed: %s", RG_UDP_PORT,
             strerror(errno));
        close(fd);
        return -1;
    }
    dlog("udp: listening on 127.0.0.1:%d fd=%d", RG_UDP_PORT, fd);
    return fd;
}

static int pkt_valid(const struct rg_pkt *p)
{
    return p->magic0 == RG_PKT_MAGIC0 && p->magic1 == RG_PKT_MAGIC1 &&
           p->version == RG_PKT_VERSION;
}

/* ------------------------------------------------------------------ */
/* blob v2 wire receiver.                                             */
/* BOTH wire formats arrive on 127.0.0.1:39007. rg_pkt is 36 bytes,   */
/* rg_diag is 168. The old code recv()ed into a 36-byte struct, which  */
/* on a SOCK_DGRAM socket TRUNCATES a longer datagram to 36 and        */
/* discards the rest -- every diagnostic record would have been        */
/* silently eaten (and st_slice would have burned it while polling    */
/* for a real frame). Hence one buffer sized for the largest format,  */
/* then dispatch on magic1: 'G' = guidance, 'D' = diagnostics.        */
/*                                                                    */
/* 2026-11-11 18:40 -- THE BUG THAT ATE THE v3diag2c ROUND.           */
/* The buffer below was a literal `raw[128]` while recv() was handed   */
/* `sizeof w.raw`. That was exactly right when the diag record was    */
/* 128 bytes (v3diag2b), so nobody looked at it again. v3diag2c grew  */
/* the record to 168 (probes: fill_* + buf_001e/rout/head/tail), the  */
/* buffer stayed 128, recv() truncated every datagram to 128, and the */
/* accept test below (`n == sizeof w.dg`, i.e. 168) then rejected it  */
/* and returned 0 -- no log line, no counter, nothing. Result: the    */
/* car produced a full 37-minute run with zero `rgdiag:` lines while  */
/* CarPlay itself worked perfectly, which reads exactly like "the     */
/* blob never loaded". It was never a car problem.                    */
/*                                                                    */
/* Fix has two halves and both are load-bearing:                      */
/*  1. size the buffer FROM the struct, plus slack, so it can never   */
/*     silently drift behind a struct that grows;                     */
/*  2. keep the accept test an EXACT match -- with slack in the       */
/*     buffer an over-long datagram now arrives as n>168 and is       */
/*     rejected loudly instead of being truncated into a "valid" 168. */
/* ------------------------------------------------------------------ */
union rg_wire {
    struct rg_pkt  pkt;
    struct rg_diag dg;
    unsigned char  raw[sizeof(struct rg_diag) + 64];
};

/* Compile-time proof that the buffer can hold the largest record. If
 * this ever fails, the build dies here instead of shipping a receiver
 * that eats diagnostics for a whole driving session. */
typedef char rg_wire_buf_must_hold_diag[
    (sizeof(((union rg_wire *)0)->raw) >= sizeof(struct rg_diag)) ? 1 : -1];

/* v3func4f (2026-11-19): the current road name, cached from stage 14 so it
 * can be attached to every LG13 lane event without riding in the stage-13
 * record. Empty until the blob has seen a 0x5201 TLV 0x03. */
static char g_road[128];
static unsigned g_road_len;

static void log_diag(const struct rg_diag *d)
{
    /* v3func1 (2026-11-14): the record is 56 bytes and arrives twice per
     * session. Two lines, no per-field branching:
     *   stage 3 = identification done -> fill / cbkw snapshots
     *   stage 7 = session ended       -> final counters + last frame sent
     *   stage 8 = transition          -> maneuver type + icon + distance
     *                                     (v3func4, added 2026-11-16)
     * Everything that used to be printed here (hoff / IDS / DISPID /
     * table ids / assembly-buffer scan / sub bytes) was a probe for a
     * question that is now closed. Those probes no longer exist in the
     * blob, so printing them would only produce zeros -- the exact
     * failure mode this project has been bitten by four times. */
    if (d->stage == 3) {
        g_fb_armed = 1;                  /* identification is done */
        dlog("rgdiag: S3 seq=%u fill_t1=%u cbkw n=%u i=%u v=0x%08x",
             d->seq, d->fill_t1_cnt, d->cbkw_n, d->cbkw_i, d->cbkw_v);
        dlog("rgdiag: MAP %02x %02x %02x %02x %02x %02x %02x %02x "
             "(want 01 02 03 01 02 01 01 01)",
             d->map_head[0], d->map_head[1], d->map_head[2], d->map_head[3],
             d->map_head[4], d->map_head[5], d->map_head[6], d->map_head[7]);
        return;
    }
    if (d->stage == 7) {
        dlog("rgdiag: S7 seq=%u c1=%u c2=%u c4=%u pkt=%u ok=%u err=%u "
             "last=%u/%um flags=0x%02x",
             d->seq, d->c1, d->c2, d->c4, d->pkt, d->ok, d->err,
             (unsigned)d->last_icon, (unsigned)d->last_dist,
             (unsigned)d->flags);
        dlog("rgdiag: HID n=%u t14=%u st0=%u last_t=%u last_icon=%u",
             d->hid_n, d->hid_t14, d->hid_st0,
             d->hid_last_t, (unsigned)d->hid_last_icon);
        /* v3func2: state distribution + what a state=0 packet actually carried.
         * st = TLV 0x01 histogram 0..6, [7] = absent/>6.
         * gap = last completed state=0 -> state!=0 interval, MONOTONIC ms.
         * st0d/st0mt/tlv = distance, maneuver type and TLV bitmap of the most
         * recent state=0 packet, read IN PLACE (see rg_handle_5201). */
        dlog("rgdiag: ST2 st=%u,%u,%u,%u,%u,%u,%u,%u gap=%u ls=%u "
             "st0d=%u st0mt=%u uhide=%u tlv=%04x/%04x",
             d->state_hist[0], d->state_hist[1], d->state_hist[2],
             d->state_hist[3], d->state_hist[4], d->state_hist[5],
             d->state_hist[6], d->state_hist[7],
             d->state0_gap_ms, (unsigned)d->last_state,
             (unsigned)d->st0_last_dist, (unsigned)d->st0_last_mt,
             d->upd5202_hidden,
             (unsigned)d->st0_tlv_mask[0], (unsigned)d->st0_tlv_mask[1]);
        /* v3func3: the (a)/(b) discriminator. upd1h==0 => the phone simply
         * stopped talking (a); upd1h>0 with sth[3] dominant => our own
         * retain-visibility branch latches the screen dark (b).
         * sup = hides the 400 ms window cancelled. */
        dlog("rgdiag: ST3 sup=%u upd1h=%u sth=%u,%u,%u,%u,%u,%u,%u,%u",
             d->hid_sup, d->upd5201_hidden,
             d->st_hidden[0], d->st_hidden[1], d->st_hidden[2], d->st_hidden[3],
             d->st_hidden[4], d->st_hidden[5], d->st_hidden[6], d->st_hidden[7]);
        dlog("rgdiag: HST 0:%u 1:%u 2:%u 3:%u 4:%u 5:%u 6:%u 7:%u "
             "8:%u 9:%u 10:%u 11+:%u",
             d->icon_hist[0], d->icon_hist[1], d->icon_hist[2], d->icon_hist[3],
             d->icon_hist[4], d->icon_hist[5], d->icon_hist[6], d->icon_hist[7],
             d->icon_hist[8], d->icon_hist[9], d->icon_hist[10], d->icon_hist[11]);
        return;
    }
    /* v3func4 (2026-11-16): maneuver-type transition. This is the line that
     * separates the two ways a STRAIGHT arrow can appear while the voice
     * says "turn right ahead":
     *   t=8   icon=1  -> A: the type was known, the table maps it to 1
     *   t=255 icon=1  -> B: the type was unknown, STRAIGHT was forced
     * It also fires when ONLY the type moves (icon unchanged), which is the
     * "type arrived one packet late" case -- without that, mechanism A would
     * be invisible and the log would look like the probe never ran.
     *
     * hid_last_t is reused at this stage to carry the type (see rg_udp.h);
     * it is printed as `t=` here and as `last_t=` at stage 7 so the two
     * readings can never be confused. dist= is the distance of the frame
     * that had just been emitted -- the value that decides whether the
     * icon crossed the 300 m wall. */
    if (d->stage == 8) {
#ifndef RG_NO_S8
        dlog("rgdiag: S8 seq=%u t=%u icon=%u dist=%u vis=%u",
             d->seq, d->hid_last_t, (unsigned)d->last_icon,
             (unsigned)d->last_dist, (unsigned)(d->flags & 1u));
        return;
#else
        /* hot replay build: no probe, fall through to the unknown-stage
         * line so a stray stage-8 record is still visible rather than
         * silently swallowed. */
#endif
    }
    /* v3func4b (2026-11-17): the lane-gate probe. One record per 0x5204
     * frame, taken BEFORE the three early returns in rg_handle_5204 could
     * hide it -- that is the whole point: 27 handler entries produced zero
     * `lane #` lines, and without this we cannot tell which gate fired.
     *
     * Field meanings at stage 9 (all reused, struct stays 160 B):
     *   flags bit1 fidx present / bit2 flane present / bit3 showing
     *         bit4-5 bail: 0 passed, 1 no flane, 2 index mismatch,
     *                      3 showing==0
     *         bit6 fidx present but vlen<2 -> index gate skipped
     *   last_dist    fidx raw be16 as read (0xFFFF when fidx absent)
     *   last_icon    s->lane_index at entry
     *   hid_last_icon TLV scan count (hi byte) | first TLV id (lo byte)
     *   hid_last_t    body length (hi 16) | flane vlen (lo 16)
     *
     * The three reused fields keep their stage-7/8 meanings elsewhere; the
     * stage check is what separates them, exactly like hid_last_t at S8. */
    if (d->stage == 9) {
        dlog("rgdiag: LG9 seq=%u bail=%u fidx=%u lane=%u tlv=%u/%02x "
             "body=%u flane=%u f=0x%02x",
             d->seq, (unsigned)((d->flags >> 4) & 3u),
             (unsigned)d->last_dist, (unsigned)d->last_icon,
             (unsigned)(d->hid_last_icon >> 8),
             (unsigned)(d->hid_last_icon & 0xffu),
             (unsigned)(d->hid_last_t >> 16),
             (unsigned)(d->hid_last_t & 0xffffu),
             (unsigned)d->flags);
        return;
    }
    /* v3func4c (2026-11-17): stage 10 = cumulative lane-cache counters.
     * Same field-borrow trick as stages 8/9 -- struct rg_diag is still
     * 160 B, so the printer is where the meaning gets restored.
     *   store   frames accepted into lane_cache[]
     *   hit     emit found a slot for the CURRENT lane_index
     *   miss    emit found nothing (missidx says which index)
     *   drop    fidx >= 64, discarded on arrival
     *   showing lane_showing at the moment this record was built
     * The acceptance run wants: store > 0, hit > 0, and if miss > 0 the
     * missidx tells us which index the phone never sent a frame for. */
    if (d->stage == 10) {
        dlog("rgdiag: LC10 seq=%u store=%u hit=%u miss=%u drop=%u "
             "missidx=%u showing=%u clear=%u spare=%u dclr=%u hclr=%u pend=%u",
             d->seq,
             (unsigned)d->last_dist,        /* c_lc_store */
             (unsigned)d->last_icon,        /* c_lc_hit   */
             (unsigned)d->hid_last_icon,    /* c_lc_miss  */
             (unsigned)(d->hid_last_t >> 16),        /* c_lc_drop     */
             (unsigned)(d->hid_last_t & 0xffffu),    /* c_lc_miss_idx */
             (unsigned)((d->flags >> 1) & 1u),
             (unsigned)d->c1,               /* v3func4g: c_lc_clear */
             (unsigned)d->c2,               /* v3func5:  c_lc_spare */
             (unsigned)(d->c4 >> 16),       /* v3func5:  c_lc_clear_defer */
             (unsigned)(d->c4 & 0xffffu),   /* v3func5:  c_lc_clear_hard */
             (unsigned)((d->flags >> 2) & 1u)); /* v3func5: flush pending */
        return;
    }
    /* v3func4d (2026-11-18): A-group chunked hex dump (stages 11 and 12).
     * The blob lays hex TEXT (not binary) into two runs of the record:
     *   [32..101]  70 chars
     *   [104..159] 56 chars
     * and puts the header in existing fields:
     *   c1 = (total_chunks << 16) | chunk_index, c2 = raw bytes in this chunk,
     *   c4 = source kind (0=0x5204, 1=0x5201, 2=0x5202),
     *   pkt = t=, ok = dist=, err = state=.
     * We stitch the two runs straight back into one string -- no decode and
     * re-encode, so the log hex is byte-for-byte the wire hex. Reassemble a
     * whole frame by grouping on seq and ordering by chunk index; total is on
     * every record so a dropped chunk is visible as a missing index. */
    if (d->stage == 11 || d->stage == 12) {
        uint32_t total = d->c1 >> 16, idx = d->c1 & 0xffffu;
        uint32_t nhex = (uint32_t)d->c2 * 2u;
        const uint8_t *p1 = (const uint8_t *)d + 32;
        const uint8_t *p2 = (const uint8_t *)d + 104;
        char hx[136];
        uint32_t k;
        unsigned hlen, hsum;
        if (nhex > 126u) nhex = 126u;
        for (k = 0; k < nhex && k < 70u; k++) hx[k] = (char)p1[k];
        for (; k < nhex; k++) hx[k] = (char)p2[k - 70u];
        hx[nhex] = 0;
        /* v3func4f (2026-11-19): two invariants that separate "the record was
         * already broken" from "the text got broken after we built it".
         *
         *   hlen  strlen of the assembled string. Must equal 2*c2. A short
         *         hlen means the record carried a NUL inside the hex run --
         *         that is the func4e shape (1..15 chars, then zeros).
         *   hsum  byte sum of the string we are about to print. On the PC,
         *         sum the SAME visible characters out of the log file. Equal
         *         => what left this process is what landed on the stick, so
         *         the corruption was upstream (the record). Different => the
         *         text changed between print and file, i.e. downstream.
         * Summing the assembled text (not the raw packet) is deliberate: it
         * puts the dividing line exactly at "cphudd finished assembling". */
        hlen = (unsigned)strlen(hx);
        hsum = 0;
        for (k = 0; k < hlen; k++) hsum += (unsigned char)hx[k];
        hsum &= 0xffffu;
        dlog("rgdiag: %s seq=%u chunk=%u/%u src=%u len=%u t=%u dist=%u "
             "state=%u hlen=%u sum=%04x hex=%s",
             (d->stage == 11u) ? "LG11" : "LG12",
             d->seq, idx, total, d->c4, d->c2,
             (unsigned)d->pkt, (unsigned)d->ok, (unsigned)d->err,
             hlen, hsum, hx);
        return;
    }
    /* v3func4d (2026-11-18): stage 13 -- per-lane parse of this 0x5204.
     * Eight packed u32s sit in the contiguous ok..hid_t14 run; bit31 marks a
     * real lane (so lane 0 is not confused with an empty slot):
     *   pos = v & 0xff, status = (v>>8)&0xff, vl = (v>>16)&0xff.
     * vl is the status sub-TLV's own length -- 1 means "single byte read",
     * >1 means the phone sent an array and we only used v[0]. */
    if (d->stage == 13) {
        const uint32_t *lp = &d->ok;
        char lb[128];
        uint32_t i, w = 0;
        for (i = 0; i < 8u; i++) {
            uint32_t v = lp[i];
            if (!(v & 0x80000000u)) continue;
            if (w + 16u >= sizeof lb) break;
            w += (uint32_t)snprintf(lb + w, sizeof lb - w, "%s%u:%u:%u",
                                    w ? "," : "",
                                    (unsigned)(v & 0xffu),
                                    (unsigned)((v >> 8) & 0xffu),
                                    (unsigned)((v >> 16) & 0xffu));
        }
        lb[w] = 0;
        /* v3func4f (2026-11-19): attach the current road name so a lane
         * event can be placed on a road without inferring it from timestamps.
         * Comes from the stage-14 cache, never from the hex dump. */
        dlog("rgdiag: LG13 seq=%u nlanes=%u zero=%u flane=%u lanes=%s road=%s",
             d->seq, (unsigned)d->c1, (unsigned)d->c2, (unsigned)d->c4, lb,
             g_road[0] ? g_road : "(none)");
        return;
    }
    /* v3func4f (2026-11-19): stage 14 -- current road name, plaintext.
     * The text is already NUL-terminated by the blob (the record is memset
     * before the bytes are copied in), but clamp and terminate anyway: this
     * is the one line whose whole value is being readable. */
    if (d->stage == 14) {
        const char *p = (const char *)d + 32;
        unsigned n = (unsigned)d->c2;
        char road[128];
        unsigned i;
        if (n > sizeof road - 1) n = sizeof road - 1;
        for (i = 0; i < n; i++) road[i] = p[i];
        road[n] = 0;
        for (i = 0; i < n; i++) g_road[i] = road[i];
        g_road[n] = 0;
        g_road_len = n;
        dlog("rgdiag: ROAD seq=%u len=%u name=%s", d->seq, n, road);
        return;
    }
    /* v3func4g (2026-11-20): stage 15 -- lane-cache occupancy at a miss.
     * idxvalid is the whole reading:
     *   0 => that slot was empty at that instant, i.e. the phone pointed
     *        lane_index at an index whose 0x5204 had not arrived yet;
     *   1 => the slot was valid and the lookup still failed -- our bug. */
    if (d->stage == 15) {
        const uint8_t *p = (const uint8_t *)d + 32;
        unsigned idx = (unsigned)d->c2;
        unsigned iv = 0;
        if (idx < 64u) iv = ((unsigned)p[idx >> 3] >> (idx & 7u)) & 1u;
        dlog("rgdiag: LC15 seq=%u miss=%u idx=%u idxvalid=%u "
             "map=%02x%02x%02x%02x%02x%02x%02x%02x",
             d->seq, (unsigned)d->c1, idx, iv,
             (unsigned)p[0], (unsigned)p[1], (unsigned)p[2], (unsigned)p[3],
             (unsigned)p[4], (unsigned)p[5], (unsigned)p[6], (unsigned)p[7]);
        return;
    }
    /* v3func5 (Feature 1: lane pairing diag): stage 16 -- full store trace. */
    if (d->stage == 16) {
        const uint8_t *p = (const uint8_t *)d + 32;
        dlog("rgdiag: LC16 seq=%u store_ix=%u raw_fidx=%u fallback=%u ptr=%u "
             "pat=%02x %02x %02x %02x %02x %02x %02x %02x",
             d->seq, (unsigned)d->c1, (unsigned)d->c2,
             (unsigned)(d->flags & 1u), (unsigned)d->c4,
             (unsigned)p[0], (unsigned)p[1], (unsigned)p[2], (unsigned)p[3],
             (unsigned)p[4], (unsigned)p[5], (unsigned)p[6], (unsigned)p[7]);
        return;
    }
    /* v3func5 (Feature 1: lane pairing diag): stage 17 -- miss cache inventory. */
    if (d->stage == 17) {
        const uint8_t *p = (const uint8_t *)d + 32;
        unsigned total = (unsigned)(d->c4 >> 16);
        unsigned chunk = (unsigned)(d->c4 & 0xffffu);
        unsigned cnt = (unsigned)d->pkt;
        char sb[512];
        unsigned i, w = 0;
        if (cnt > 12u) cnt = 12u;
        for (i = 0; i < cnt; i++) {
            const uint8_t *e = p + i * 10u;
            unsigned ix = (unsigned)e[0] | ((unsigned)e[1] << 8);
            if (w + 36u >= sizeof sb) break;
            w += (unsigned)snprintf(sb + w, sizeof sb - w,
                                    "%s%u:%02x%02x%02x%02x%02x%02x%02x%02x",
                                    w ? " " : "", ix,
                                    (unsigned)e[2], (unsigned)e[3],
                                    (unsigned)e[4], (unsigned)e[5],
                                    (unsigned)e[6], (unsigned)e[7],
                                    (unsigned)e[8], (unsigned)e[9]);
        }
        sb[w] = '\0';
        dlog("rgdiag: LC17 seq=%u ev=%s miss=%u want_idx=%u valid=%u chunk=%u "
             "slots=%s",
             d->seq, (d->flags & 1u) ? "end" : "start",
             (unsigned)d->c1, (unsigned)d->c2, total, chunk,
             w ? sb : "(empty)");
        return;
    }
    /* v3func5 (Feature 3: t=8 split): stage 18 -- first-frame lock record. */
    if (d->stage == 18) {
        const char *p = (const char *)d + 32;
        unsigned n = (unsigned)d->c2;
        char road[128];
        unsigned i;
        if (n > sizeof road - 1u) n = sizeof road - 1u;
        for (i = 0; i < n; i++) road[i] = p[i];
        road[n] = '\0';
        dlog("rgdiag: T8 seq=%u midx=%u icon=%u dist=%u road=%s",
             d->seq, (unsigned)d->c1, (unsigned)d->c4, (unsigned)d->pkt,
             n ? road : "(empty)");
        return;
    }
    /* Unknown stage: say so loudly. A silent drop here is how a whole
     * 37-minute run once produced zero lines and looked like "the blob
     * never loaded". */
    dlog("rgdiag: UNKNOWN stage=%u seq=%u (wire=%u B) -- blob/daemon "
         "layout mismatch?", (unsigned)d->stage, d->seq,
         (unsigned)sizeof *d);
}

/* 2026-11-11 18:40 -- never let a dropped datagram be invisible again.
 * Before this, rx_once() returned 0 for "not guidance" and for "wrong
 * length" alike, so a 37-minute run where every record was truncated
 * looked byte-for-byte like a run where nothing was ever sent. The
 * counter below plus the one-line `wire:` summary at startup is what
 * turns that silent class of failure into a two-line answer. */
static unsigned g_rx_bad_len;
static unsigned g_rx_bad_logged;

/* Return 1 => a validated guidance frame was copied into *out.
 *         0 => one datagram consumed but it was not guidance (diag /
 *              malformed).
 *        -1 => nothing left to read (EAGAIN): stop draining.
 * Diag records are logged here and return 0 (they are NOT guidance and
 * must not abort the selftest or reset the guidance watchdog).
 * MSG_DONTWAIT lets callers drain the queue in a bounded loop; the
 * socket itself stays blocking for startup/bind compatibility. */
static int rx_once(int fd, struct rg_pkt *out)
{
    union rg_wire w;
    ssize_t n = recv(fd, w.raw, sizeof w.raw, MSG_DONTWAIT);
    if (n < 0) return -1;
    if (n < 4) return 0;
    /* v3func1: one-word magic. The value is deliberately not 'R','D'
     * any more, so a stale blob (640-byte record) and a stale daemon
     * can never mistake each other's datagrams for a valid record. */
    if (n == (ssize_t)sizeof w.dg && w.dg.magic == RG_DIAG_MAGIC) {
        log_diag(&w.dg);
        return 0;
    }
    if (n == (ssize_t)sizeof w.dg) {
        /* Right size, wrong magic: a record from another layout. */
        if (!g_rx_bad_logged) {
            g_rx_bad_logged = 1;
            dlog("wire: REJECT diag magic=0x%08x (want 0x%08x) -- "
                 "blob/daemon mismatch", w.dg.magic, RG_DIAG_MAGIC);
        }
        return 0;
    }
    if (n == (ssize_t)sizeof w.pkt && pkt_valid(&w.pkt)) {
        *out = w.pkt;
        return 1;
    }
    /* Reached only for a datagram we could not use. `n` is the length
     * recv() actually returned: 168 = our diag record, 36 = guidance,
     * anything else = version/length mismatch. First four occurrences
     * are logged individually, then every 64th, so a flood cannot fill
     * /tmp (32 MB tmpfs, shared with everything else). */
    g_rx_bad_len++;
    if (g_rx_bad_logged < 4 || (g_rx_bad_len % 64) == 0) {
        g_rx_bad_logged++;
        dlog("rgdrop: n=%d count=%u magic=%02x%02x%02x "
             "(want pkt %u or diag %u)",
             (int)n, g_rx_bad_len, w.raw[0], w.raw[1], w.raw[2],
             (unsigned)sizeof w.pkt, (unsigned)sizeof w.dg);
    }
    return 0;
}

/* Drain up to RX_DRAIN_MAX queued datagrams per poll. Bounded so a
 * misbehaving sender can never starve the HUD/watchdog loop. */
#define RX_DRAIN_MAX 64

/* ==================================================================
 * v3func4 (2026-11-16): built-in replay harness + frame recorder.
 *
 * WHY THIS EXISTS
 * The highest-weight open question is whether HUD codes 4 and 5 survive
 * crossing the 300 m wall. Waiting for a lucky 靠左 / 下匝道 maneuver on a
 * real drive takes days and gives one sample. Muse's protocol (2026-11-16
 * 10:34) settles it in ~7 minutes PARKED, because the one variable that
 * matters -- "an icon sent once at >300 m, then only the distance ticks"
 * -- can be synthesised exactly.
 *
 * THE FRAME PATTERN IS THE WHOLE POINT
 * Production sends the icon ONCE while the maneuver is still far away and
 * then only updates the distance ~2x/s. The instrument remembers the icon
 * and shows it when the distance qualifies. A test that instead sends a
 * fresh (code, 299 m) pair measures the SELF-TEST situation, not the road
 * one, and will give the wrong answer. So segment 1 sends the arrow once
 * at 500 m and never again.
 *
 * THE CONTROL IS MANDATORY
 * Code 3 is replayed with the identical script. It must light up in BOTH
 * segments; if it does not, the harness itself is broken and codes 4/5
 * say nothing. That is why 3 runs last, on the same code path.
 *
 * VERDICT TABLE (Muse 10:34)
 *   seg1 lights | seg2 lights | conclusion                  | fix
 *   yes         | yes         | 4/5 can open the layer      | none
 *   no          | yes         | icon not re-shown on cross  | daemon re-sends
 *               |             | (qualification ok, path not)| the icon at 300 m
 *   no          | no          | 4/5 have no opening right   | revert to 2/3
 *
 * SAFETY
 * Everything here is OFF unless a file named hudreplay.txt sits on a
 * writable removable mount. The car passes "--debug-output none" as argv,
 * so there is no way to trigger this from the command line by accident.
 * The run aborts the moment a REAL guidance frame arrives: mixing a
 * scripted stream with the phone's stream would produce numbers that look
 * like a result and are not one.
 * ================================================================== */
#define RP_TRIGGER   "hudreplay.txt"
#define RP_FRAMES    "rgframes.bin"
/* CAP: 40,000 x 38 B = 1.45 MB, which is ~5.5 h at the production ~2 Hz
 * cadence (and still ~2.7 h if the phone ever doubles the rate).
 *
 * This started at 8000 (66 min) and the owner flagged the exact hazard:
 * a cap that STOPS silently loses the TAIL, and on a commute the arrival
 * segment -- the one Muse §15 wants -- is at the very end of the trip.
 * So the cap is raised out of reach for a normal drive, and hitting it is
 * now a LOUD one-shot log instead of silence. It is still "stop", not a
 * ring buffer: a ring would have to rewrite the head of the file while
 * the file is being appended to, and a torn rgframes.bin would poison the
 * replay silently -- the same class of failure this project keeps paying
 * for. Stop + shout is the honest option.
 *
 * The count is also honest: g_rec_n only advances when the bytes actually
 * reached the disk, so "n frames" in the log is what a reader will find. */
#define RP_REC_MAX   40000u
#define RP_REC_BYTES 38u            /* 36 B rg_pkt + u16 LE delta-ms */
#define RP_REC_CAP_BYTES ((long)RP_REC_MAX * (long)RP_REC_BYTES)
#define RP_STEP_MS   500            /* production cadence: ~2 frames/s */

/* Step per frame, in metres. The CADENCE is fixed at 2 frames/s either
 * way; only the decrement differs, and it is what the eye would read as
 * speed. Two values because the two builds want opposite things:
 *
 *   frozen func4 (no -D)  pre 4 / approach 2  = the timings that were
 *      verified in the shipped package. Never change these: the package
 *      MD5 is recorded in the delivery note and the audit.
 *   hot replay round      pre 8 / approach 3  = ~1.8 min per code as the
 *      owner specified. The approach is deliberately slower than a real
 *      one (22 km/h), which puts ~30 frames in the 300..270 window
 *      instead of ~5 -- exactly what is wanted while the question is
 *      still binary "does 4/5 open at all".
 *
 * The non-hot branch must keep the LITERAL values, not "whatever the
 * numbers happen to be": the crossing log below is written as
 * 300 - RP_SEG1_STEP so it needs no extra state, and with the frozen
 * value that expression folds back to the original 298 exactly. */
#ifdef RG_HOT_REPLAY_ONLY
#define RP_PRE_STEP    8
#define RP_SEG1_STEP   3
#else
#define RP_PRE_STEP    4
#define RP_SEG1_STEP   2
#endif

static char     g_rec_path[544];    /* "" = recorder off */
/* v3func4e (2026-11-18): the recorder keeps its OWN chosen directory.
 * v3func5 (Feature 4: rgframes re-arm): write failure no longer stops the
 * recorder permanently. On ENOENT/EIO/EROFS (e.g. USB mount-name drift
 * hub_usbstorage0 -> hub_usbstorage1 during the boot window), the recorder
 * enters REC_REARM, re-resolves /proc/mounts every 5 s through boot+10 min,
 * and retries once on every subsequent new RG session. */
static char     g_rec_dir[512];     /* "" = not chosen yet */
static char     g_rec_prev_dir[512];/* last armed mount, for same-disk check */
static unsigned g_rec_n;
static long     g_rec_last;
static int      g_rp_busy;          /* 1 while replaying: recorder off */
static int      g_rec_full;         /* one-shot: cap reached */

enum { REC_IDLE = 0, REC_WAIT, REC_ON, REC_REARM, REC_SLEEP, REC_STOP };
static int      g_rec_state = REC_IDLE;
static long     g_rec_wait_at;
static long     g_rec_retry_last;
static long     g_rec_retry_until;
#define REC_WAIT_MAX        60L     /* initial boot wait before entering re-arm */
#define REC_RETRY_INTERVAL  5L      /* re-arm probe interval in seconds */
#define REC_BOOT_RETRY_SEC  600L    /* cover at least 10 min after boot */

/* logsplit's locked mount point. Declared here (not at the logsplit block
 * further down) because the recorder now shares it: the whole point of
 * v3func4b P0 is that both write to the SAME stick. */
static char     g_ls_dir[512];      /* "" = not found yet */

#ifdef RG_HOST_TEST
static long host_uptime_s(void);
static int  host_mount_is_live(const char *dir);
static long host_ms(void);
static long rp_uptime_s(void) { return host_uptime_s(); }
static int  rp_mount_is_live(const char *dir) { return host_mount_is_live(dir); }
#else
/* Monotonic uptime seconds from /proc/uptime (immune to GPS 48 h wall-clock
 * jumps; manual digit parse so we never pull __isoc99_sscanf / GLIBC 2.7). */
static long rp_uptime_s(void)
{
    FILE *f = fopen("/proc/uptime", "r");
    if (f) {
        char buf[64];
        if (fgets(buf, sizeof buf, f)) {
            long sec = 0;
            const char *p = buf;
            while (*p >= '0' && *p <= '9') {
                sec = sec * 10L + (long)(*p - '0');
                p++;
            }
            fclose(f);
            return sec;
        }
        fclose(f);
    }
    return (long)time(NULL);
}

/* Verify that `dir` is currently listed rw in /proc/mounts and writable. */
static int rp_mount_is_live(const char *dir)
{
    char line[512];
    FILE *m;
    int found = 0;
    if (!dir || !dir[0]) return 0;
    m = fopen("/proc/mounts", "r");
    if (!m) return 0;
    while (fgets(line, sizeof line, m)) {
        char *dev = line, *mp, *fst, *opt;
        if (strncmp(dev, "/dev/", 5) != 0) continue;
        mp = strchr(dev, ' ');
        if (!mp) continue;
        while (*mp == ' ') mp++;
        fst = strchr(mp, ' ');
        if (!fst) continue;
        *fst++ = '\0';
        while (*fst == ' ') fst++;
        opt = strchr(fst, ' ');
        if (!opt) continue;
        *opt++ = '\0';
        while (*opt == ' ') opt++;
        if (opt[0] == 'r' && opt[1] == 'o' &&
            (opt[2] == ',' || opt[2] == ' ' || opt[2] == '\n' ||
             opt[2] == '\0'))
            continue;
        if (strcmp(mp, dir) == 0 && fs_is_removable(fst)) {
            found = 1;
            break;
        }
    }
    fclose(m);
    return found;
}
#endif

static int rp_probe_writable(const char *path)
{
    int f = open(path, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (f < 0) return 0;
    close(f);
    return 1;
}

#ifdef RG_HOST_TEST
static long rp_ms(void) { return host_ms(); }
#else
static long rp_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long)tv.tv_sec * 1000L + (long)tv.tv_usec / 1000L;
}
#endif

/* 1 = the bytes reached the disk. The caller must NOT count a frame that
 * failed to land: "n frames" in the log is the number of records a reader
 * will actually find, and an over-count is exactly the "量具恒零" trap
 * (a counter that reports work that did not happen). */
static int rp_append(const void *buf, unsigned n)
{
    int f = open(g_rec_path, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (f < 0) return 0;
    if (write(f, buf, (size_t)n) != (ssize_t)n) { close(f); return 0; }
    close(f);
    return 1;
}

/* Called for every frame, guidance and hide alike, so a recording is a
 * faithful timeline and not just the visible part. */
static void rp_record(const struct rg_pkt *pkt)
{
    unsigned char rec[RP_REC_BYTES];
    long now, d;
    if (!g_rec_path[0] || g_rp_busy) return;
    if (g_rec_n >= RP_REC_MAX) {
        /* Say it once, and say what it costs. Silence here would leave
         * the replay looking "short" for no stated reason -- and the
         * missing part is the arrival segment, i.e. the interesting one. */
        if (!g_rec_full) {
            g_rec_full = 1;
            dlog("rec: FULL %u frames (%ld B) -- TAIL NOT RECORDED. "
                 "Delete %s and re-run to capture a whole trip.",
                 g_rec_n, (long)g_rec_n * (long)RP_REC_BYTES, RP_FRAMES);
        }
        g_rec_state = REC_STOP;   /* terminal: cap reached */
        return;
    }
    now = rp_ms();
    d = (g_rec_last == 0) ? 0 : now - g_rec_last;
    if (d < 0) d = 0;
    if (d > 65535) d = 65535;
    memcpy(rec, pkt, sizeof *pkt);
    rec[36] = (unsigned char)(d & 0xff);
    rec[37] = (unsigned char)((d >> 8) & 0xff);
    if (!rp_append(rec, RP_REC_BYTES)) {
        /* v3func5 (Feature 4: rgframes re-arm): do NOT permanently shut off.
         * Remember the previous mount, enter REC_REARM, and let rp_rec_tick()
         * re-resolve /proc/mounts every 5 s (through boot+10 min) plus on each
         * new RG session. Log once on the REC_ON -> REC_REARM edge. */
        long up = rp_uptime_s();
        int err = errno;
        if (g_rec_dir[0])
            snprintf(g_rec_prev_dir, sizeof g_rec_prev_dir, "%s", g_rec_dir);
        dlog("rec: write failed (%s) on %s at %u frames -- re-arming (5s retry)",
             strerror(err), g_rec_prev_dir[0] ? g_rec_prev_dir : "(none)",
             g_rec_n);
        g_rec_path[0] = '\0';
        g_rec_dir[0] = '\0';
        g_rec_state = REC_REARM;
        g_rec_retry_last = up;
        g_rec_retry_until = (up < REC_BOOT_RETRY_SEC)
                          ? REC_BOOT_RETRY_SEC : (up + 10L);
        return;
    }
    g_rec_last = now;
    g_rec_n++;
}

/* Try to arm (is_rearm==0) or re-arm (is_rearm==1) from live /proc/mounts.
 * Same disk preferred on re-arm so O_APPEND keeps frame count continuous;
 * only switches disk when the previous mount has genuinely vanished.
 * Silent on failure; logs once on transition to REC_ON or REC_STOP. */
static int rp_try_arm(int is_rearm)
{
    char cand[512];
    char path[544];
    struct stat st;
    long have = 0;
    int same_disk = 0;

    cand[0] = '\0';
    if (is_rearm && g_rec_prev_dir[0] && rp_mount_is_live(g_rec_prev_dir)) {
        snprintf(path, sizeof path, "%s/%s", g_rec_prev_dir, RP_FRAMES);
        if (rp_probe_writable(path)) {
            snprintf(cand, sizeof cand, "%s", g_rec_prev_dir);
            same_disk = 1;
        }
    }
    if (!cand[0]) {
        if (!ls_find_mount(cand, sizeof cand)) return 0;
        snprintf(path, sizeof path, "%s/%s", cand, RP_FRAMES);
        if (!rp_probe_writable(path)) return 0;
        if (is_rearm && g_rec_prev_dir[0] && strcmp(cand, g_rec_prev_dir) == 0)
            same_disk = 1;
    }

    if (stat(path, &st) == 0) have = (long)st.st_size;
    if (have >= RP_REC_CAP_BYTES) {
        dlog("rec: %s already %ld B (at cap) -- NOT recording. Delete it "
             "before the drive you want to keep.", path, have);
        g_rec_path[0] = '\0';
        g_rec_dir[0] = '\0';
        g_rec_state = REC_STOP;
        return 1;
    }

    snprintf(g_rec_dir, sizeof g_rec_dir, "%s", cand);
    snprintf(g_rec_path, sizeof g_rec_path, "%s", path);
    g_rec_state = REC_ON;
    if (is_rearm) {
        if (same_disk) {
            dlog("rec: re-armed on SAME mount %s (existing %ld B = %ld frames, "
                 "prev_frames=%u)",
                 g_rec_path, have, have / (long)RP_REC_BYTES, g_rec_n);
        } else {
            unsigned prev = g_rec_n;
            g_rec_n = (unsigned)(have / (long)RP_REC_BYTES);
            dlog("rec: re-armed on NEW mount %s (was %s, existing %ld B = %ld "
                 "frames, prev_frames=%u)",
                 g_rec_path,
                 g_rec_prev_dir[0] ? g_rec_prev_dir : "(none)",
                 have, have / (long)RP_REC_BYTES, prev);
        }
    } else {
        if (g_ls_dir[0] && strcmp(cand, g_ls_dir) != 0)
            dlog("rec: overriding logsplit dir %s with %s", g_ls_dir, cand);
        dlog("rec: recording frames to %s (existing %ld B = %ld frames, "
             "cap %u = %ld min @2Hz)",
             g_rec_path, have, have / (long)RP_REC_BYTES,
             RP_REC_MAX, (long)RP_REC_MAX / 2 / 60);
    }
    return 1;
}

static void rp_rec_on_new_session(void)
{
    if (g_rec_state == REC_SLEEP || g_rec_state == REC_REARM)
        (void)rp_try_arm(1);
}

static void rp_rec_tick(void)
{
    long up;

    if (g_rec_state == REC_ON || g_rec_state == REC_STOP ||
        g_rec_state == REC_SLEEP)
        return;

    up = rp_uptime_s();

    if (g_rec_state == REC_REARM) {
        if (g_rec_retry_last && up >= g_rec_retry_last &&
            (up - g_rec_retry_last) < REC_RETRY_INTERVAL)
            return;
        g_rec_retry_last = up;
        if (rp_try_arm(1)) return;
        if (up >= g_rec_retry_until) {
            dlog("rec: re-arm window exhausted (uptime %lds, %u frames) -- "
                 "will retry on next RG session", up, g_rec_n);
            g_rec_state = REC_SLEEP;
        }
        return;
    }

    /* REC_IDLE / REC_WAIT: initial boot arming */
    if (!g_ls_dir[0]) {
        if (g_rec_state == REC_IDLE) {
            g_rec_state = REC_WAIT;
            g_rec_wait_at = up;
            dlog("rec: no writable removable mount yet -> waiting up to %ld s",
                 REC_WAIT_MAX);
        } else if (up - g_rec_wait_at >= REC_WAIT_MAX) {
            dlog("rec: no writable removable mount after %ld s -> entering "
                 "re-arm (5s retry through boot+%lds)",
                 REC_WAIT_MAX, REC_BOOT_RETRY_SEC);
            g_rec_state = REC_REARM;
            g_rec_retry_last = up;
            g_rec_retry_until = (up < REC_BOOT_RETRY_SEC)
                              ? REC_BOOT_RETRY_SEC : (up + 10L);
        }
        return;
    }

    if (!rp_try_arm(0)) {
        g_rec_state = REC_REARM;
        g_rec_retry_last = up;
        g_rec_retry_until = (up < REC_BOOT_RETRY_SEC)
                          ? REC_BOOT_RETRY_SEC : (up + 10L);
    }
}

/* 1 = a real guidance frame showed up; the parked test is void. */
static int rp_abort_check(int fd)
{
    int k;
    if (fd < 0) return 0;
    for (k = 0; k < RX_DRAIN_MAX; k++) {
        struct rg_pkt pkt;
        int got = rx_once(fd, &pkt);
        if (got < 0) break;
        if (got && (pkt.flags & RG_F_VISIBLE)) {
            dlog("replay: ABORT -- real guidance arrived (icon=%u dist=%u). "
                 "Park with navigation STOPPED, then reboot.",
                 (unsigned)pkt.icon, (unsigned)pkt.distance_m);
            return 1;
        }
    }
    return 0;
}

static void rp_script(int fd, int code)
{
    int i;
    char tag[16];
    snprintf(tag, sizeof tag, "C%d", code);

#ifdef RG_HOT_REPLAY_ONLY
    /* Rounded, not truncated: 8 m/0.5 s is 57.6 km/h and the log must say
     * 58, otherwise the operator reading it next to this comment thinks
     * one of the two numbers is wrong. */
    dlog("replay: %s cadence 2Hz; pre %d m/frame (%d km/h), approach %d m/frame (%d km/h)",
         tag, RP_PRE_STEP, (RP_PRE_STEP * 7200 + 500) / 1000,
         RP_SEG1_STEP, (RP_SEG1_STEP * 7200 + 500) / 1000);
#endif

    /* Pre: a normal <=300 m segment played to its end, then ONE >300 m
     * frame. That is the layer state the road leaves behind -- a maneuver
     * just finished, the layer erased by the next one appearing far away.
     * Muse: do not start the test from a cold session. */
    dlog("replay: %s pre  icon=2 280->0 (normal segment)", tag);
    for (i = 280; i >= 0; i -= RP_PRE_STEP) {
        send_arrow(2);
        send_distance((uint16_t)i);
        if (rp_abort_check(fd)) return;
        usleep(RP_STEP_MS * 1000);
    }
    send_arrow(2);
    send_distance(400);
    dlog("replay: %s pre  done; layer erased by 400 m", tag);
    usleep(2000 * 1000);

    /* Segment 1 -- 存量跨界. Icon ONCE, then distance only. */
    dlog("replay: %s seg1 START icon=%d @500m; arrow must appear at 300 m",
         tag, code);
    send_arrow((uint16_t)code);
    send_distance(500);
    for (i = 498; i >= 0; i -= RP_SEG1_STEP) {
        /* 300 - step = the first frame strictly below 300 m. Written as an
         * expression so the frozen build folds it back to the original
         * constant and the hot build gets its own crossing point without
         * carrying a "did I log it yet" flag. */
        if (i == 300 - RP_SEG1_STEP) {
#ifdef RG_HOT_REPLAY_ONLY
            dlog("replay: %s seg1 CROSS-300 NOW (%d m) -- does the arrow appear?",
                 tag, i);
#else
            dlog("replay: %s seg1 CROSS-300 NOW -- does the arrow appear?", tag);
#endif
        }
        send_distance((uint16_t)i);
        if (rp_abort_check(fd)) return;
        usleep(RP_STEP_MS * 1000);
    }
    dlog("replay: %s seg1 END (0 m)", tag);
    usleep(1000 * 1000);

    /* Segment 2 -- 关层后新鲜对. Prove the layer is closed, then send a
     * fresh pair. No memory of anything is involved here. */
    dlog("replay: %s seg2 hide, then a fresh (%d,200)", tag, code);
    send_hide();
    usleep(1500 * 1000);
    if (rp_abort_check(fd)) return;
    send_arrow((uint16_t)code);
    send_distance(200);
    dlog("replay: %s seg2 fresh pair sent -- does it draw?", tag);
    usleep(4000 * 1000);
    send_hide();
    dlog("replay: %s DONE", tag);
}

static void rp_run_script(int fd)
{
    static const int codes[] = { 4, 5, 3 };   /* 3 LAST = control */
    unsigned k;
    /* Per code, hot build: 18 s pre + 2 s + 83.5 s seg1 (167 frames at
     * 2 Hz) + 6.5 s seg2 = ~1.8 min; three codes + 10 s settle = ~5.7 min.
     * Stated so nobody pulls the key at minute 5. The owner's spec was
     * "~2 min per code"; the extra 0.2 min is the pre segment, kept
     * because Muse's "do not start from a cold session" needs a completed
     * segment first.
     * Per code, frozen build: 35.5 s + 2 s + 125 s + 6.5 s = ~2.9 min,
     * three codes = ~8.7 min. */
#ifdef RG_HOT_REPLAY_ONLY
    dlog("replay: SCRIPTED RUN start (4, 5, control 3) ~6 min, PARKED");
#else
    dlog("replay: SCRIPTED RUN start (4, 5, control 3) ~9 min, PARKED");
#endif
    dlog("replay: control 3 MUST light up in BOTH segments; if it does not, "
         "the harness is broken and 4/5 mean nothing");
    dlog("replay: verdict table -- seg1 yes/seg2 yes = can open; "
         "seg1 no/seg2 yes = re-send icon at 300 m; no/no = revert to 2/3");
    sleep(10);                    /* HUD is up ~13 s after boot; margin */
    for (k = 0; k < sizeof codes / sizeof codes[0]; k++)
        rp_script(fd, codes[k]);
    dlog("replay: SCRIPTED RUN END");
}

/* Muse §15: replay a RECORDED stream. `swap_from/swap_to` replaces the icon
 * byte so one recording answers "what if this had been code 4". */
static void rp_run_file(int fd, const char *path, int swap_from, int swap_to)
{
    static struct shown_state sh;
    unsigned char rec[RP_REC_BYTES];
    FILE *f = fopen(path, "rb");
    unsigned n = 0;
    if (!f) { dlog("replay: cannot open %s", path); return; }
    memset(&sh, 0, sizeof sh);
    dlog("replay: FILE %s start (swap %d->%d)", path, swap_from, swap_to);
    while (fread(rec, 1, sizeof rec, f) == sizeof rec) {
        struct rg_pkt pkt;
        unsigned d;
        memcpy(&pkt, rec, sizeof pkt);
        d = (unsigned)rec[36] | ((unsigned)rec[37] << 8);
        if (swap_from >= 0 && pkt.icon == (uint8_t)swap_from)
            pkt.icon = (uint8_t)swap_to;
        apply_frame(&pkt, &sh);
        n++;
        if ((n & 31u) == 0u && rp_abort_check(fd)) break;
        if (d) usleep(d * 1000);
    }
    fclose(f);
    dlog("replay: FILE replay END (%u frames)", n);
}

static void replay_maybe(int fd)
{
    char dir[256], path[288], buf[192];
    FILE *f;
    size_t n;
    int swap_from = -1, swap_to = 0;

    if (!ls_find_mount(dir, sizeof dir)) {
        dlog("replay: no writable removable mount -> skipped");
        return;
    }
    snprintf(path, sizeof path, "%s/%s", dir, RP_TRIGGER);
    f = fopen(path, "r");
    if (!f) { dlog("replay: no %s -> normal run", RP_TRIGGER); return; }
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';
    dlog("replay: TRIGGERED by %s (%u B)", path, (unsigned)n);

    /* Optional "swap=4" (or "swap=2:4") -- which icon to replace, and with
     * what. Only meaningful for file replay; harmless otherwise.
     *
     * Hand-rolled parse on purpose: sscanf pulls __isoc99_sscanf, which is
     * GLIBC_2.7, and this build is pinned to a GLIBC_2.4 ceiling. */
    {
        const char *p = strstr(buf, "swap=");
        if (p) {
            int a = 0, b = 0, got_colon = 0;
            p += 5;
            while (*p >= '0' && *p <= '9') { a = a * 10 + (*p - '0'); p++; }
            if (*p == ':') {
                p++;
                while (*p >= '0' && *p <= '9') { b = b * 10 + (*p - '0'); p++; }
                got_colon = 1;
            }
            if (got_colon) { swap_from = a; swap_to = b; }
            else if (a > 0) { swap_from = 2; swap_to = a; }  /* "swap=4" = 2 -> 4 */
        }
    }

    g_rp_busy = 1;                /* never record the replay itself */
    if (strstr(buf, "file")) {
        char fp[320];
        snprintf(fp, sizeof fp, "%s/%s", dir, RP_FRAMES);
        rp_run_file(fd, fp, swap_from, swap_to);
    } else {
        rp_run_script(fd);
    }
    g_rp_busy = 0;
    dlog("replay: finished; daemon resumes normal operation");
}

/* ------------------------------------------------------------------ */
/* v3diag2e (2026-11-11 19:05): in-situ receive-path loopback.          */
/*                                                                     */
/* Muse's bench request was "run the real cphudd binary and send it a   */
/* 168-byte packet, see whether it prints". There is no ARM runtime on  */
/* the build machine (no qemu, WSL is blocked by policy), and an x86    */
/* rebuild of the source would be a model of the binary, not the binary.*/
/* So the loopback runs where the real binary runs: at boot, cphudd     */
/* posts three datagrams to its OWN listening socket and drains them    */
/* through the very same rx_once() that the blob's traffic uses.        */
/*                                                                     */
/*   diag168  a full 168-byte record with unmistakable values           */
/*            (seq=0xBEEF, fill_n=7, fill_done=3, buf_001e=9)           */
/*   guid36   a guidance frame -- must still be accepted (no regression)*/
/*   pkt160   the STALE 160-byte layout -- must be REJECTED, so a       */
/*            half-updated sender can never be mistaken for a valid one */
/*                                                                     */
/* One boot then separates "the receiver drops it" from "the sender     */
/* never sent it", with no phone and no driving involved.               */
static void bench_loopback(int fd)
{
    struct sockaddr_in sa;
    struct rg_diag d;
    struct rg_pkt pkt;
    unsigned char old640[640];
    unsigned bad0, bad1, bad2, bad3;
    int s;
    ssize_t n;
    int r_diag = -99, r_guid = -99, r_badmagic = -99, r_old = -99;

    if (fd < 0) { dlog("loopback: skipped (no udp fd)"); return; }

    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { dlog("loopback: socket() failed: %s", strerror(errno)); return; }
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(RG_UDP_PORT);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    /* v3func1 (2026-11-14): four paths, not three. The two that matter
     * are the rejection paths -- the whole point of the one-word magic
     * is that a stale blob and a stale daemon must never parse each
     * other's datagrams. */

    /* 1. a valid 56-byte record must be accepted (and logged as S3) */
    memset(&d, 0, sizeof d);
    d.magic = RG_DIAG_MAGIC; d.stage = 3;
    d.seq = 0xBEEF; d.fill_t1_cnt = 13;
    d.cbkw_n = 3; d.cbkw_i = 13; d.cbkw_v = 0;
    n = sendto(s, &d, sizeof d, 0, (struct sockaddr *)&sa, sizeof sa);
    if (n != (ssize_t)sizeof d)
        dlog("loopback: sendto(diag) returned %d: %s", (int)n, strerror(errno));
    bad0 = g_rx_bad_len;
    r_diag = rx_once(fd, &pkt);
    bad1 = g_rx_bad_len;

    /* 2. a guidance frame must still be accepted */
    memset(&pkt, 0, sizeof pkt);
    pkt.magic0 = RG_PKT_MAGIC0; pkt.magic1 = RG_PKT_MAGIC1;
    pkt.version = RG_PKT_VERSION; pkt.icon = 1; pkt.distance_m = 100;
    sendto(s, &pkt, sizeof pkt, 0, (struct sockaddr *)&sa, sizeof sa);
    r_guid = rx_once(fd, &pkt);

    /* 3. right size, WRONG magic -> rejected by the magic check */
    memset(&d, 0, sizeof d);
    d.magic = 0x44475200u;              /* the old 'R','D' first word */
    d.stage = 3;
    sendto(s, &d, sizeof d, 0, (struct sockaddr *)&sa, sizeof sa);
    r_badmagic = rx_once(fd, &pkt);
    bad2 = g_rx_bad_len;

    /* 4. the OLD 640-byte layout -> rejected on length alone */
    memset(old640, 0, sizeof old640);
    old640[0] = 'R'; old640[1] = 'D'; old640[2] = 2; old640[3] = 3;
    sendto(s, old640, sizeof old640, 0, (struct sockaddr *)&sa, sizeof sa);
    r_old = rx_once(fd, &pkt);
    bad3 = g_rx_bad_len;

    close(s);

    dlog("loopback: rec=%s guid36=%s badmagic=%s old640=%s "
         "(want OK/OK/drop/drop) bad=%u diag=%u pkt=%u",
         (r_diag == 0 && bad1 == bad0) ? "OK" : "BAD",
         (r_guid == 1) ? "OK" : "BAD",
         (r_badmagic == 0 && bad2 == bad1) ? "drop" : "BAD",
         (r_old == 0 && bad3 > bad2) ? "drop" : "BAD",
         g_rx_bad_len, (unsigned)sizeof(struct rg_diag),
         (unsigned)sizeof(struct rg_pkt));
}

static int run_daemon(int fd, const struct rg_pkt *first)
{
    if (!getenv("CPHUDD_NO_REGISTER"))
        send_register_source();

    struct shown_state sh;
    memset(&sh, 0, sizeof sh);
    /* v3func1 (2026-11-14): last_rx is gone together with the 3 s
     * fail-safe below. It existed only to feed that timer; keeping
     * the variable would trip -Wunused-but-set-variable, and this
     * project builds with -Wall -Wextra and zero warnings. */

    /* The frame that interrupted the selftest must not be lost. */
    if (first) {
        dlog("daemon: replaying the frame that aborted the selftest");
        apply_frame(first, &sh);
    }
    dlog("daemon: entered, fd=%d", fd);
    replay_maybe(fd);   /* v3func4: parked test, only if hudreplay.txt exists */

    for (;;) {
        struct pollfd pfd;
        pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
        /* fd < 0 is survivable: keep the watchdog loop alive instead of
         * spinning or exiting (the process must never disappear). */
        int r = (fd >= 0) ? poll(&pfd, 1, 250) : poll(NULL, 0, 250);
        logsplit_tick();        /* logsplit: append new lines to cphudd-<N>.log */
        rp_rec_tick();          /* v3func4b P0: arm the recorder once the stick shows up */
        if (r > 0 && (pfd.revents & POLLIN)) {
            int k;
            for (k = 0; k < RX_DRAIN_MAX; k++) {
                struct rg_pkt pkt;
                int got = rx_once(fd, &pkt);
                if (got < 0) break;             /* queue empty */
                if (got) {
                    apply_frame(&pkt, &sh);
                }
            }
        }
#ifndef RG_NO_LANE_FWD
        lane_resend_tick(&sh);
#endif
        /* v3func1 (2026-11-14): the 3 s silence fail-safe is REMOVED.
         * Standing still produces no guidance changes, so the blob
         * legitimately sends nothing and the old timer wiped a correct
         * arrow after 3 s (the factory navi never does that).
         * Known limitation, accepted 2026-11-13: unplugging the phone
         * mid-route leaves the last frame on the HUD until the car is
         * switched off -- iOS sends no end frame. Heartbeat is a v1.1
         * item, not this version. */
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* cycle mode: hands-free calibration without a shell                  */
/*                                                                     */
/* Step table (each step shown 6 s, re-sent every 1 s, followed by a   */
/* 1.5 s blank separator; the loop repeats forever). Distance labels   */
/* are self-labelling; the HUD rounds distances to 10 m, so every      */
/* label differs in the tens digit or higher:                          */
/*   Phase A - arrow codes 1..11, distance = code * 100 (900 m on      */
/*             screen = code 9), then code 37 at 1200 m (a raw test    */
/*             value stock firmware's own CAN self-test sends), then  */
/*             one 6 s fully-blank step = code 0 (hide).                */
/*   Phase B - per-lane byte value ladder: all 8 lane bytes = V for    */
/*             V in 1,2,3,4,5,7,8,16,22,24,32 (the value set stock     */
/*             navi can emit: classifier categories 0..5, the 0x16     */
/*             marker, plus the legacy 8/16/24/32 guesses), straight   */
/*             arrow shown, distance = V * 10 (10 m .. 320 m).         */
/*   Phase C - two combo frames showing 8 different values side by     */
/*             side, lane position 1..8 left-to-right = the table in   */
/*             the calibration guide: C1 {1,2,3,4,5,7,22,8} at 950 m,  */
/*             C2 {16,24,32,40,48,56,64,0} at 960 m. One photo per     */
/*             combo captures every glyph at once.                     */
/* Phases are separated by a double blank (3 s).                       */
/* ------------------------------------------------------------------ */
struct cycle_step {
    uint16_t icon;          /* arrow code to show */
    uint16_t dist;          /* distance label */
    int      use_lane;      /* also send a lane frame */
    uint8_t  lane8[8];      /* per-lane bytes when use_lane */
    int      blank;         /* show nothing for this step */
};

static void cycle_emit(const struct cycle_step *s)
{
    if (s->blank) {
        send_hide();
        return;
    }
    send_arrow(s->icon);
    if (s->dist) send_distance(s->dist);
    if (s->use_lane)
        send_lane(s->lane8);
}

static void cycle_hold(const struct cycle_step *s, int seconds)
{
    int i;
    /* Re-register the guidance source at every step: the one-shot
     * registration at process start can race the RmtService coming
     * up (production senders register long after boot, from inside
     * an already-settled framework process). Repeating it is cheap
     * and mirrors what a fresh guidance session would do. */
    if (!getenv("CPHUDD_NO_REGISTER"))
        send_register_source();
    for (i = 0; i < seconds; i++) {
        cycle_emit(s);
        sleep(1);
    }
    send_hide();
    usleep(1500000);                       /* separator blank */
}

static int run_cycle(void)
{
    static const uint8_t  lane_vals[] = { 1, 2, 3, 4, 5, 7, 8, 16, 22, 24, 32 };
    static const uint8_t  combo1[8] = { 1, 2, 3, 4, 5, 7, 22, 8 };
    static const uint8_t  combo2[8] = { 16, 24, 32, 40, 48, 56, 64, 0 };
    struct cycle_step s;
    int code;
    unsigned k;

    if (!getenv("CPHUDD_NO_REGISTER"))
        send_register_source();
    send_hide();
    dlog("cycle: running, entering loop");
    sleep(3);

    for (;;) {
        /* Phase A: arrow codes 1..11, code 37, then code 0 (blank) */
        for (code = 1; code <= 11; code++) {
            memset(&s, 0, sizeof s);
            s.icon = (uint16_t)code;
            s.dist = (uint16_t)(code * 100);
            cycle_hold(&s, 6);
        }
        memset(&s, 0, sizeof s);
        s.icon = 37;
        s.dist = 1200;
        cycle_hold(&s, 6);
        memset(&s, 0, sizeof s);
        s.blank = 1;
        cycle_hold(&s, 6);
        send_hide();                       /* phase separator: extra blank */
        sleep(2);

        /* Phase B: per-lane byte value ladder (all lanes = V) */
        for (k = 0; k < sizeof lane_vals / sizeof lane_vals[0]; k++) {
            memset(&s, 0, sizeof s);
            s.icon = 8;                    /* straight arrow as context */
            s.dist = (uint16_t)(lane_vals[k] * 10);
            s.use_lane = 1;
            memset(s.lane8, lane_vals[k], 8);
            cycle_hold(&s, 6);
        }
        send_hide();
        sleep(2);

        /* Phase C: combo frames, 8 values side by side */
        memset(&s, 0, sizeof s);
        s.icon = 8;
        s.dist = 950;
        s.use_lane = 1;
        memcpy(s.lane8, combo1, 8);
        cycle_hold(&s, 6);
        memset(&s, 0, sizeof s);
        s.icon = 8;
        s.dist = 960;
        s.use_lane = 1;
        memcpy(s.lane8, combo2, 8);
        cycle_hold(&s, 6);
        send_hide();
        sleep(2);
    }
    return 0;
}

/* ================================================================== */

/* v3func1: the diag6 idle/burst probe is OFF. One of its burst frames
 * (right arrow + 170 m) latched on the HUD and was still showing when
 * the next round's step 1 began -- it contaminated the icon-4 test. */
#define PROBE_BURST_ENABLE 0
                                  /* one round = 1730 ticks = 173 s    */


/* v3func1 (2026-11-14): 13 steps, sentinel-first. Code/distance pairs are
 * the ones probe1 used, only reordered so the three PROVEN codes come
 * first. Step 13 is a blank (icon 0, nothing sent).
 *
 *   1..3   icon 1/2/3  sentinels: if none of these draws, the HUD was not
 *                      ready and steps 4..12 must not be judged
 *   4..7   icon 4/5/9/11  still unverified -- this round is where they
 *                      either show something or get retired to 2/3
 *   8..12  icon 8/6/7/10/37  re-confirming "draws nothing"
 *   13     blank */
/* v3func1a: <removable-mount>/selftest.run gates the calibration round.
 * Mirrors find_hot_image()'s mount scan so it lands on the same stick the
 * logs go to. Read-only: the file is never deleted, the owner decides. */
/* ------------------------------------------------------------------ */
/* v3func6 (Item 5): probe devicemgr TCP 127.0.0.1:30101 readiness instead of
 * sleeping a blind 20 s on every boot/reboot. Returns 1 when a non-blocking
 * connect completes cleanly, 0 otherwise. */
#define DEVICEMGR_TCP_PORT 30101u
#define SETTLE_MAX_SEC     20

#ifdef RG_HOST_TEST
static int  host_devicemgr_port_ready(uint16_t port);
static void host_sleep_ms(long ms);
static int devicemgr_port_ready(uint16_t port) { return host_devicemgr_port_ready(port); }
#else
static int devicemgr_port_ready(uint16_t port)
{
    int s, fl, r, err = 0;
    socklen_t elen = sizeof err;
    struct sockaddr_in sa;
    struct pollfd pfd;

    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;
    fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0) fcntl(s, F_SETFL, fl | O_NONBLOCK);

    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    r = connect(s, (struct sockaddr *)&sa, sizeof sa);
    if (r == 0) { close(s); return 1; }
    if (errno != EINPROGRESS) { close(s); return 0; }

    pfd.fd = s; pfd.events = POLLOUT; pfd.revents = 0;
    r = poll(&pfd, 1, 200);
    if (r > 0 && (pfd.revents & (POLLOUT | POLLERR | POLLHUP))) {
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
            close(s);
            return 1;
        }
    }
    close(s);
    return 0;
}
#endif

static int settle_wait_ready(uint16_t port, int max_sec)
{
    long t0 = rp_ms();
    long limit_ms = (long)max_sec * 1000L;
    long elapsed = 0;

    dlog("main: settle probe 127.0.0.1:%u (limit %ds)", (unsigned)port, max_sec);
    for (;;) {
        if (devicemgr_port_ready(port)) {
            elapsed = rp_ms() - t0;
            if (elapsed < 0) elapsed = 0;
            dlog("main: settle ready in %ldms (limit %ds)", elapsed, max_sec);
            return 1;
        }
        elapsed = rp_ms() - t0;
        if (elapsed >= limit_ms) {
            dlog("main: settle timeout after %ds", max_sec);
            return 0;
        }
#ifdef RG_HOST_TEST
        host_sleep_ms(500);
#else
        usleep(500 * 1000);
#endif
    }
}

#ifndef RG_HOST_TEST
int main(int argc, char **argv)
{
    const char *mode = "default(daemon)";
    {
        char line[256];
        size_t used = 0;
        int i;
        line[0] = '\0';
        for (i = 0; i < argc && i < 8; i++) {
            int k = snprintf(line + used, sizeof(line) - used, "%s%s",
                             i ? " " : "", argv[i]);
            if (k < 0 || (size_t)k >= sizeof(line) - used) break;
            used += (size_t)k;
        }
        dlog("main: argc=%d argv=[%s]", argc, line);
    }
    /* Contract item 4: state which build is ACTUALLY running. After a
     * hot swap this line is emitted by the swapped image, so a stale
     * cphudd.new on the stick shows up as an old build tag here. */
    dlog("main: build=%s image=%s", CPHUDD_BUILD,
         getenv("CPHUDD_HOT") ? "hot:/tmp/cphudd.hot"
                              : "builtin:/svp/bin/cphudd");
    if (argc >= 2) {
        if (!strcmp(argv[1], "calib")) mode = "calib";
        else if (!strcmp(argv[1], "lane")) mode = "lane";
        else if (!strcmp(argv[1], "hide")) mode = "hide";
        else if (!strcmp(argv[1], "cycle")) mode = "cycle";
        else mode = "default(framework args)";
    }
    dlog("main: start mode=%s effective=%s",
         argc >= 2 ? argv[1] : "(none)", mode);
    storm_guard();
    /* Service-settle delay for the long-running modes: we are
     * started by the init script seconds after devicemgr launches,
     * while production senders (navi) only touch the RmtService
     * much later. Give the service time to come up before the
     * adapter Init creates its client stub.
     *
     * 2026-11-07 fix: svp_start_service appends "--debug-output none",
     * so on the car argv[1] is "--debug-output" (on-car log: 1617x
     * "main: start mode=--debug-output"). The old condition skipped
     * the settle delay for that case. Treat any framework-injected
     * "--*" argument as the default daemon path. */
    if (argc < 2 || argv[1][0] == '-' ||
        strcmp(argv[1], "cycle") == 0 ||
        strcmp(argv[1], "daemon") == 0) {
        settle_wait_ready(DEVICEMGR_TCP_PORT, SETTLE_MAX_SEC);
    }
    /* AFTER the settle delay, so the USB stick has time to mount. */
    hot_loader(argv);
    if (bind_libremote() < 0) {
        /* Do not exit: procguard would immediately fork a new one and
         * loop forever. Park with a log line instead. */
        dlog("main: bind failed -> parking");
        for (;;) sleep(60);
    }
    dlog("main: bind ok");
    storm_guard_clear();
    diag_proc_list();

    if (argc >= 2 && strcmp(argv[1], "calib") == 0) {
        uint16_t icon = (uint16_t)atoi(argv[2]);
        uint16_t dist = (argc >= 4) ? (uint16_t)atoi(argv[3]) : 0;
        if (!getenv("CPHUDD_NO_REGISTER")) send_register_source();
        for (;;) {
            send_arrow(icon);
            if (dist) send_distance(dist);
            sleep(1);
        }
    }
    if (argc >= 3 && strcmp(argv[1], "lane") == 0) {
        uint8_t lane8[8];
        memset(lane8, atoi(argv[2]) & 0xff, 8);
        if (!getenv("CPHUDD_NO_REGISTER")) send_register_source();
        send_lane(lane8);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "hide") == 0) {
        send_hide();
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "cycle") == 0) {
        return run_cycle();
    }

    /* Default (and "daemon"): ONE hard-limited selftest round, then the
     * daemon. The handover is unconditional -- run_selftest() is void,
     * has exactly one exit, and cannot block (R1/R2/R3 above). */
    int fd = udp_bind();
    if (fd < 0)
        dlog("main: UDP unavailable; daemon runs without RG input");
    /* 2026-11-11 18:40: print the receiver's idea of the wire sizes at
     * every boot. v3diag2c's round was unreadable purely because the
     * buffer was 40 bytes short of the record and nothing said so; this
     * line makes that arithmetic checkable from the log alone.
     * (Must live here, after union rg_wire is declared.) */
    dlog("wire: pkt=%u diag=%u buf=%u (buf must be >= diag)",
         (unsigned)sizeof(struct rg_pkt), (unsigned)sizeof(struct rg_diag),
         (unsigned)sizeof(((union rg_wire *)0)->raw));
    /* v3diag2e: prove the receive path on the real binary before the
     * phone is even plugged in. See bench_loopback(). */
    bench_loopback(fd);
    /* v3func3u (2026-11-15): the whole selftest subsystem is REMOVED.
     * The code table is fully mapped (0-128, glyph-table-final), so there is
     * nothing left for a calibration round to measure -- it only cost 100 s
     * of boot and painted 25 codes over the HUD on every ignition.
     * One send_hide() so we never inherit the previous image's frame. */
    dlog("main: straight to daemon (v3func3u: calibration round removed)");
    send_hide();
    /* diag6 probe #2 (late): kept for the ST3 acceptance run, but disabled
     * (PROBE_BURST_ENABLE 0) -- a burst frame latches on the HUD. */
    if (PROBE_BURST_ENABLE) probe_burst("late");
    else dlog("diag: probe[late] DISABLED (v3func1)");
    dlog("main: handover -> daemon (unconditional)");
    return run_daemon(fd, NULL);
}
#endif /* !RG_HOST_TEST */

/* ==================================================================
 * logsplit (2026-11-10) -- per-boot log mirror
 *
 * Muse 规格 logsplit-brief-for-workbuddy.md。只改日志的命名与镜像方式：
 *   本轮主日志 -> <mount>/cphudd-<N>.log，只增不减，永不覆盖前轮。
 *
 * WHY IT LIVES IN cphudd AND NOT IN init.sh:
 *   the old collector is a heredoc inside init.sh, which is baked into the
 *   read-only rootfs. A hot-swap cphudd.new cannot change it. So the
 *   process mirrors its own log.
 *
 * WHY "dpos FROM THE DESTINATION" INSTEAD OF A RUNNING COUNTER:
 *   the destination file's own size is the authoritative resume point.
 *   * stick pulled mid-run -> write fails, size stays, next tick resumes;
 *   * stick swapped for an EMPTY one -> size 0, the whole /tmp log is
 *     copied again from the start (nothing lost);
 *   * nothing is ever truncated: the file is opened "ab+" (append) and we
 *     only ever write past its current end.
 *
 * N IS CHOSEN ONCE PER PROCESS and never recomputed:
 *   N = max(lines in cphudd-boot.txt, highest existing cphudd-<n>.log + 1)
 *   so it matches the boot counter init.sh already maintains, and can
 *   never collide with a file that already exists.
 *
 * COST: one time() per poll tick, real I/O at most once per second,
 * <= 64 KiB per pass. No pthread, no fork, no new library.
 * ================================================================== */
#define LS_MAXCHUNK 65536

/* g_ls_dir is declared up in the recorder block (v3func4b): the recorder
 * shares this exact mount point, which is what makes "rec:" and "logsplit:"
 * name the same stick by construction. */
static int    g_ls_round = -1;   /* per-boot index N, -1 = not chosen yet */
static time_t g_ls_last;         /* 1 s throttle */

/* First writable removable mount. Same parsing/whitelist rules as
 * find_hot_image, minus the cphudd.new probe (we only need a directory).
 * fgets+strchr only: fscanf/sscanf would pull __isoc99_* / GLIBC_2.7. */
#ifdef RG_HOST_TEST
static int host_find_mount(char *out, size_t outlen);
#endif
static int ls_find_mount(char *out, size_t outlen)
{
#ifdef RG_HOST_TEST
    return host_find_mount(out, outlen);
#else
    char line[512];
    char first[512];
    FILE *m = fopen("/proc/mounts", "r");
    int have_first = 0;
    if (!m) return 0;
    first[0] = '\0';
    while (fgets(line, sizeof line, m)) {
        char *dev = line, *mp, *fst, *opt;
        if (strncmp(dev, "/dev/", 5) != 0) continue;
        mp = strchr(dev, ' ');
        if (!mp) continue;
        while (*mp == ' ') mp++;
        fst = strchr(mp, ' ');
        if (!fst) continue;
        *fst++ = '\0';
        while (*fst == ' ') fst++;
        opt = strchr(fst, ' ');
        if (!opt) continue;
        *opt++ = '\0';
        while (*opt == ' ') opt++;
        if (opt[0] == 'r' && opt[1] == 'o' &&
            (opt[2] == ',' || opt[2] == ' ' || opt[2] == '\n' ||
             opt[2] == '\0'))
            continue;                       /* read-only: cannot be a target */
        if (strncmp(mp, "/media/", 7) && strncmp(mp, "/mnt", 4) &&
            strncmp(mp, "/run/media", 10)) continue;
        if (!fs_is_removable(fst)) continue;
        /* PREFER THE USB STICK OVER THE NAV SD CARD (2026-11-11).
         *
         * /proc/mounts lists the nav SD card (/dev/sda1 ->
         * /media/hub_sdcard0) BEFORE the stick (/dev/sdb1 ->
         * /media/hub_usbstorageN), so "first match wins" put every
         * per-round log on the SD card. Pulling the SD card to fetch a
         * log is exactly the kind of fumbling this feature exists to
         * remove, so pick the stick when there is one.
         *
         * The mount-point NAME is the only reliable discriminator here:
         * the SD card also shows up as a /dev/sd* SCSI disk (it sits
         * behind a USB card reader), so device names cannot be used.
         *
         * If no usbstorage mount exists we still fall back to the first
         * candidate -- a log on the SD card beats no log at all. */
        if (strstr(mp, "usbstorage")) {
            snprintf(out, outlen, "%s", mp);
            fclose(m);
            return 1;
        }
        if (!have_first) {
            snprintf(first, sizeof first, "%s", mp);
            have_first = 1;
        }
    }
    fclose(m);
    if (have_first) {
        snprintf(out, outlen, "%s", first);
        return 1;
    }
    return 0;
#endif
}

/* Highest existing cphudd-<n>.log in dir, 0 if none.
 * Hand-rolled number parse: sscanf would pull __isoc99_sscanf (2.7). */
static int ls_max_existing(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    int max = 0;
    if (!d) return 0;
    while ((e = readdir(d)) != NULL) {
        const char *p = e->d_name;
        int n = 0;
        if (strncmp(p, "cphudd-", 7) != 0) continue;
        p += 7;
        if (*p < '0' || *p > '9') continue;
        while (*p >= '0' && *p <= '9') { n = n * 10 + (*p - '0'); p++; }
        if (strcmp(p, ".log") == 0 && n > max) max = n;
    }
    closedir(d);
    return max;
}

/* Lines in <dir>/cphudd-boot.txt; 0 if absent. That file is written by
 * init.sh's boot_w() with ">>", so its line count is the boot counter. */
static int ls_boot_lines(const char *dir)
{
    char path[600];
    FILE *f;
    int lines = 0, c;
    snprintf(path, sizeof path, "%s/cphudd-boot.txt", dir);
    f = fopen(path, "rb");
    if (!f) return 0;
    while ((c = fgetc(f)) != EOF)
        if (c == '\n') lines++;
    fclose(f);
    return lines;
}

static int ls_choose_round(const char *dir)
{
    int boot = ls_boot_lines(dir);
    int have = ls_max_existing(dir) + 1;
    int n = boot > have ? boot : have;
    return n < 1 ? 1 : n;
}

/* ==================================================================
 * sdcopy (2026-11-11) -- one-shot rescue of the per-round logs that
 * logsplit wrote to the NAV SD CARD.
 *
 * WHY THIS EXISTS: logsplit picks the first writable removable mount, and
 * on 2026-11-11 it locked onto /media/hub_sdcard0 at boot+2 s (the USB
 * stick had not enumerated yet -- it takes ~45 s on this head unit), so
 * every cphudd-<N>.log of that round went to the SD card. The owner has
 * no card reader, so the car copies them out for him.
 *
 * SAFETY: read-only on the SD card, writes ONLY into <stick>/cphudd-sdlogs/.
 * No mount-point selection logic is touched (ls_find_mount is unchanged),
 * so this cannot move where the live log goes.
 *
 * TIMING: driven from logsplit_tick(), which already runs every 3 s in
 * both the selftest and the daemon, so it simply keeps retrying until the
 * stick shows up. Bounded to ~10 min so a missing stick cannot spin.
 * ================================================================== */
#define SDCOPY_DIRNAME "cphudd-sdlogs"
#define SDCOPY_INTERVAL 180         /* v3func6 (Item 2): 30s -> 180s between incremental passes */

static time_t g_sdcopy_last;        /* 180 s throttle */
static int    g_sdcopy_runs;        /* passes that actually copied something */

/* Same /proc/mounts parsing as ls_find_mount, but selects by a substring
 * of the MOUNT POINT name instead of preferring the stick. Used to find
 * the SD card ("sdcard") and the stick ("usbstorage") separately.
 *
 * need_writable matters: sdcopy only READS the SD card, so a read-only
 * mount is perfectly usable as a source. ls_find_mount's ro filter is
 * correct for a log TARGET but would wrongly hide a ro SD card here. */
static int ls_find_by_keyword(char *out, size_t outlen, const char *kw,
                              int need_writable)
{
    char line[512];
    FILE *m = fopen("/proc/mounts", "r");
    int found = 0;
    if (!m) return 0;
    while (!found && fgets(line, sizeof line, m)) {
        char *dev = line, *mp, *fst, *opt;
        if (strncmp(dev, "/dev/", 5) != 0) continue;
        mp = strchr(dev, ' ');
        if (!mp) continue;
        while (*mp == ' ') mp++;
        fst = strchr(mp, ' ');
        if (!fst) continue;
        *fst++ = '\0';
        while (*fst == ' ') fst++;
        opt = strchr(fst, ' ');
        if (!opt) continue;
        *opt++ = '\0';
        while (*opt == ' ') opt++;
        if (need_writable &&
            opt[0] == 'r' && opt[1] == 'o' &&
            (opt[2] == ',' || opt[2] == ' ' || opt[2] == '\n' ||
             opt[2] == '\0'))
            continue;
        if (strncmp(mp, "/media/", 7) && strncmp(mp, "/mnt", 4) &&
            strncmp(mp, "/run/media", 10)) continue;
        if (!fs_is_removable(fst)) continue;
        if (!strstr(mp, kw)) continue;
        snprintf(out, outlen, "%s", mp);
        found = 1;
    }
    fclose(m);
    return found;
}

/* Size of a file, -1 if it cannot be opened. */
static long file_size_of(const char *p)
{
    FILE *f = fopen(p, "rb");
    long n;
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    n = ftell(f);
    fclose(f);
    return n;
}

/* v3func6 (Item 2): incremental tail append when dst already exists and
 * src has grown, avoiding 74 MB/trip full rewrites of cphudd-maps.txt.
 * If dst is missing or empty, writes from offset 0 as before.
 * fsync because tfat without sync loses data at power-off. */
static int sdcopy_file(const char *src, const char *dst, long *bytes)
{
    FILE *fi, *fo;
    char buf[4096];
    size_t n;
    long total = 0;
    long ssz = file_size_of(src);
    long dsz = file_size_of(dst);

    if (ssz < 0) return 0;
    if (ssz <= dsz) return 0;                   /* nothing new */

    fi = fopen(src, "rb");
    if (!fi) return 0;
    if (dsz > 0) {
        if (fseek(fi, dsz, SEEK_SET) != 0) { fclose(fi); return 0; }
        fo = fopen(dst, "ab");
    } else {
        fo = fopen(dst, "wb");
    }
    if (!fo) { fclose(fi); return 0; }
    while ((n = fread(buf, 1, sizeof buf, fi)) > 0) {
        if (fwrite(buf, 1, n, fo) != n) {
            fclose(fi); fclose(fo);
            return 0;
        }
        total += (long)n;
    }
    fclose(fi);
    fflush(fo);
    fsync(fileno(fo));
    fclose(fo);
    if (bytes) *bytes = total;
    return 1;
}

/* ---- sdcopy2: the SD card is NOT always mounted ---------------------
 * 2026-11-11 15:50 round: /proc/mounts had only /dev/sda (the stick) --
 * no hub_sdcard0 at all, so the "find the mounted sdcard" path returned
 * and nothing was copied. The card had been mounted at 15:10 (logsplit
 * wrote to it) and was gone 4 minutes later. So: scan /dev/sd* ourselves
 * and try a READ-ONLY mount. Read-only cannot damage the card, and the
 * diagnostics below say exactly what was there. */
#define SDCOPY_MNT "/tmp/sdscan"

static int dev_is_mounted(const char *dev)
{
    char line[512];
    size_t dl = strlen(dev);
    FILE *m = fopen("/proc/mounts", "r");
    int found = 0;
    if (!m) return 0;
    while (!found && fgets(line, sizeof line, m)) {
        if (strncmp(line, dev, dl) == 0 && line[dl] == ' ')
            found = 1;
    }
    fclose(m);
    return found;
}

static int ls_sd_devices(char devs[][32], int max)
{
    DIR *d = opendir("/dev");
    struct dirent *e;
    int n = 0;
    if (!d) return 0;
    while ((e = readdir(d)) != NULL && n < max) {
        if (strncmp(e->d_name, "sd", 2) != 0) continue;
        snprintf(devs[n], 32, "/dev/%s", e->d_name);
        n++;
    }
    closedir(d);
    return n;
}

static int sdcopy_try_mount(const char *dev)
{
    static const char *fst[] = { "tfat", "vfat", NULL };
    int i;
    for (i = 0; fst[i]; i++) {
        if (mount(dev, SDCOPY_MNT, fst[i], MS_RDONLY, "") == 0) {
            dlog("sdcopy: mounted %s as %s (read-only)", dev, fst[i]);
            return 1;
        }
    }
    dlog("sdcopy: mount %s failed (errno=%d)", dev, errno);
    return 0;
}

/* Copy every cphudd* file from srcdir into outdir. Returns count, -1 if
 * srcdir cannot be opened. v3func6 (Item 2): accumulate delta bytes and
 * suppress routine per-file log spam after pass 1. */
static int sdcopy_from_dir(const char *srcdir, const char *outdir, long *total_out)
{
    char src[720], dst[760];
    DIR *d;
    struct dirent *e;
    int n = 0;
    long bytes, sum = 0;

    d = opendir(srcdir);
    if (!d) return -1;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "cphudd", 6) != 0) continue;
        snprintf(src, sizeof src, "%s/%s", srcdir, e->d_name);
        snprintf(dst, sizeof dst, "%s/%s", outdir, e->d_name);
        bytes = 0;
        if (sdcopy_file(src, dst, &bytes)) {
            if (g_sdcopy_runs == 0)
                dlog("sdcopy: %s (+%ld B)", dst, bytes);
            sum += bytes;
            n++;
        }
    }
    closedir(d);
    if (total_out) *total_out = sum;
    return n;
}

static void sdcopy_pass(void)
{
    char sd[512], usb[512], outdir[600];
    char devs[16][32];
    time_t now = time(NULL);
    int ndev, i, n = 0;
    long total_bytes = 0;

    if (g_sdcopy_last && now - g_sdcopy_last < SDCOPY_INTERVAL) return;
    g_sdcopy_last = now;

    /* The stick must be writable; it is our destination. */
    if (!ls_find_by_keyword(usb, sizeof usb, "usbstorage", 1)) return;

    snprintf(outdir, sizeof outdir, "%s/" SDCOPY_DIRNAME, usb);
    mkdir(outdir, 0755);        /* EEXIST is fine */

    /* Path A: the card is already mounted (the 15:10 round's case). */
    if (ls_find_by_keyword(sd, sizeof sd, "sdcard", 0)) {
        n = sdcopy_from_dir(sd, outdir, &total_bytes);
        if (n < 0) {
            dlog("sdcopy: cannot open %s -- will retry", sd);
            n = 0;
        }
    } else {
        /* Path B: no sdcard mount (the 15:50 round's case). */
        ndev = ls_sd_devices(devs, 16);
        dlog("sdcopy: no sdcard mount; %d /dev/sd* device(s) present", ndev);
        mkdir(SDCOPY_MNT, 0755);
        for (i = 0; i < ndev && n == 0; i++) {
            if (dev_is_mounted(devs[i])) {
                dlog("sdcopy: %s already mounted, skip", devs[i]);
                continue;
            }
            if (!sdcopy_try_mount(devs[i])) continue;
            n = sdcopy_from_dir(SDCOPY_MNT, outdir, &total_bytes);
            if (n < 0) n = 0;
            umount2(SDCOPY_MNT, MNT_DETACH);
            if (n == 0)
                dlog("sdcopy: %s had no cphudd* files", devs[i]);
        }
    }

    if (n > 0) {
        g_sdcopy_runs++;
        dlog("sdcopy: pass %d updated %d file(s) (+%ld B) -> %s (sdcopy-inc)",
             g_sdcopy_runs, n, total_bytes, outdir);
    }
}

/* ==================================================================
 * v3diag2k-fb (2026-11-12 22:05): /dev/fb0 frame dump -- Plan C probe.
 *
 * Why this exists
 *   Two protocols are dead on this platform:
 *     - iAP2 RouteGuidance (0x52xx): the whole stack has zero RG code and
 *       iOS sends nothing across two apps / 20+ minutes;
 *     - CarPlay "turnByTurn": it is only a MODE FLAG inside Apple's
 *       AirPlay receiver (MakeModeStateFromDictionary), and the notify
 *       callback (g_turnbyturn_cb) is called with r0=0 and never
 *       registered by anyone.
 *   The remaining cheap question is whether the CarPlay PICTURE is
 *   composited INTO /dev/fb0. The car ships bin/pr-scrn, which does
 *   exactly that (open fb0 -> read -> BMP), so the capability is proven;
 *   what is unproven is whether the H.264 decoder writes to the
 *   framebuffer or to a separate DSS video plane.
 *
 * Trigger
 *   A marker file <mount>/fb.dump. While it exists we dump one frame
 *   every 20 s, cycling through fb01.bmp .. fb16.bmp (so the NEWEST
 *   frames are always on the stick), up to 60 dumps (20 min).
 *   The child does the I/O so the 100 ms main loop is never blocked --
 *   that is the logsplit lesson from v3diag2i-hf1.
 * ================================================================== */
#define FB_RING     16
#define FB_GAP      20
#define FB_MAXDUMPS 60

static int    g_fb_n;
static time_t g_fb_last;

/* The fb_*_screeninfo layouts are ABI-stable, but the cross sysroot has
 * no linux/fb.h, so read them as raw bytes and pull fields by offset. */
static int fb_geometry(int fd, unsigned *w, unsigned *h, unsigned *bpp,
                       unsigned *stride, unsigned ro[3], unsigned rl[3])
{
    unsigned char v[160], f[160];
    int i;

    memset(v, 0, sizeof v);
    memset(f, 0, sizeof f);
    if (ioctl(fd, 0x4600u, v) < 0) return 0;   /* FBIOGET_VSCREENINFO */
    if (ioctl(fd, 0x4602u, f) < 0) return 0;   /* FBIOGET_FSCREENINFO */
    *w      = *(const uint32_t *)(v + 0);
    *h      = *(const uint32_t *)(v + 4);
    *bpp    = *(const uint32_t *)(v + 24);
    *stride = *(const uint32_t *)(f + 44);
    for (i = 0; i < 3; i++) {
        ro[i] = *(const uint32_t *)(v + 32 + 12 * i);
        rl[i] = *(const uint32_t *)(v + 36 + 12 * i);
    }
    return (*w && *h && *bpp) ? 1 : 0;
}

/* 24-bit BMP, bottom-up. Channel positions come from the driver, so the
 * same code handles RGB565, BGR888 and XRGB8888 without guessing. */
static int fb_write_bmp(const char *path, const unsigned char *fb,
                        unsigned w, unsigned h, unsigned bpp, unsigned stride,
                        const unsigned ro[3], const unsigned rl[3])
{
    unsigned row = (w * 3u + 3u) & ~3u;
    uint32_t data = row * h;
    unsigned char hdr[54];
    unsigned char *line;
    unsigned x, y;
    FILE *fp;
    int ok = 1;

    fp = fopen(path, "wb");
    if (!fp) return 0;
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 'B'; hdr[1] = 'M';
    *(uint32_t *)(hdr + 2)  = 54u + data;
    *(uint32_t *)(hdr + 10) = 54u;
    *(uint32_t *)(hdr + 14) = 40u;
    *(int32_t  *)(hdr + 18) = (int32_t)w;
    *(int32_t  *)(hdr + 22) = (int32_t)h;
    *(uint16_t *)(hdr + 26) = 1u;
    *(uint16_t *)(hdr + 28) = 24u;
    *(uint32_t *)(hdr + 34) = data;
    *(int32_t  *)(hdr + 38) = 2835;
    *(int32_t  *)(hdr + 42) = 2835;
    if (fwrite(hdr, 1, 54, fp) != 54) { fclose(fp); return 0; }

    line = (unsigned char *)malloc(row);
    if (!line) { fclose(fp); return 0; }
    for (y = 0; y < h && ok; y++) {
        const unsigned char *src = fb + (size_t)(h - 1u - y) * stride;
        memset(line, 0, row);
        for (x = 0; x < w; x++) {
            uint32_t px;
            unsigned r, g, b;
            if (bpp == 16u) {
                px = ((const uint16_t *)src)[x];
            } else if (bpp == 24u) {
                const unsigned char *q = src + (size_t)x * 3u;
                px = (uint32_t)q[0] | ((uint32_t)q[1] << 8) | ((uint32_t)q[2] << 16);
            } else if (bpp == 32u) {
                px = ((const uint32_t *)src)[x];
            } else {
                ok = 0;
                break;
            }
            if (rl[0] && rl[1] && rl[2] && rl[0] <= 8u && rl[1] <= 8u && rl[2] <= 8u) {
                r = (px >> ro[0]) & ((1u << rl[0]) - 1u);
                g = (px >> ro[1]) & ((1u << rl[1]) - 1u);
                b = (px >> ro[2]) & ((1u << rl[2]) - 1u);
                if (rl[0] < 8u) r = (r * 255u) / ((1u << rl[0]) - 1u);
                if (rl[1] < 8u) g = (g * 255u) / ((1u << rl[1]) - 1u);
                if (rl[2] < 8u) b = (b * 255u) / ((1u << rl[2]) - 1u);
            } else {
                b = px & 0xffu;
                g = (px >> 8) & 0xffu;
                r = (px >> 16) & 0xffu;
            }
            line[x * 3u + 0] = (unsigned char)b;
            line[x * 3u + 1] = (unsigned char)g;
            line[x * 3u + 2] = (unsigned char)r;
        }
        if (ok && fwrite(line, 1, row, fp) != row) ok = 0;
    }
    free(line);
    fclose(fp);
    return ok;
}

static void fb_dump_once(const char *dir)
{
    char path[640], info[640];
    unsigned w = 0, h = 0, bpp = 0, stride = 0;
    unsigned ro[3] = { 0, 0, 0 }, rl[3] = { 0, 0, 0 };
    size_t len;
    void *m;
    int fd, idx, ok;

    fd = open("/dev/fb0", O_RDONLY);
    if (fd < 0) { dlog("fb: open /dev/fb0 failed errno=%d", errno); return; }
    if (!fb_geometry(fd, &w, &h, &bpp, &stride, ro, rl)) {
        dlog("fb: ioctl failed errno=%d", errno);
        close(fd);
        return;
    }
    if (!stride) stride = (w * bpp + 7u) / 8u;
    len = (size_t)stride * h;
    m = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) {
        dlog("fb: mmap %zu failed errno=%d", len, errno);
        close(fd);
        return;
    }
    idx = ((g_fb_n - 1) % FB_RING) + 1;
    snprintf(path, sizeof path, "%s/fb%02d.bmp", dir, idx);
    ok = fb_write_bmp(path, (const unsigned char *)m, w, h, bpp, stride, ro, rl);
    munmap(m, len);
    close(fd);

    dlog("fb: dump #%d %ux%u bpp=%u stride=%u ro=%u/%u/%u rl=%u/%u/%u -> fb%02d.bmp %s",
         g_fb_n, w, h, bpp, stride, ro[0], ro[1], ro[2], rl[0], rl[1], rl[2],
         idx, ok ? "ok" : "FAIL");

    if (g_fb_n == 1) {
        snprintf(info, sizeof info, "%s/fb-info.txt", dir);
        {
            FILE *fp = fopen(info, "wb");
            if (fp) {
                fprintf(fp,
                        "dev=/dev/fb0\nwidth=%u\nheight=%u\nbpp=%u\nstride=%u\n"
                        "red_offset=%u red_len=%u\ngreen_offset=%u green_len=%u\n"
                        "blue_offset=%u blue_len=%u\nbytes=%lu\n",
                        w, h, bpp, stride,
                        ro[0], rl[0], ro[1], rl[1], ro[2], rl[2],
                        (unsigned long)len);
                fclose(fp);
            }
        }
    }
}

/* Called from logsplit_tick (3 s cadence); self-throttles to FB_GAP. */
static void fb_tick(void)
{
    char mk[700];
    time_t now = time(NULL);
    FILE *t;

    if (!g_ls_dir[0]) return;
    if (!g_fb_armed) return;              /* no phone has subscribed yet */
    if (g_fb_n >= FB_MAXDUMPS) return;
    if (g_fb_last && now - g_fb_last < FB_GAP) return;

    snprintf(mk, sizeof mk, "%s/fb.dump", g_ls_dir);
    t = fopen(mk, "rb");
    if (!t) return;
    fclose(t);

    g_fb_last = now;
    g_fb_n++;
    if (fork() == 0) {
        fb_dump_once(g_ls_dir);
        _exit(0);
    }
}

static void logsplit_tick(void)
{
    time_t now = time(NULL);
    char path[640];
    FILE *src = NULL, *dst = NULL;
    long sz, dpos, todo;
    char *buf = NULL;
    size_t n, w;

    /* 3 s, not 1 s: fsync on tfat can take tens of ms, and st_slice()
     * runs every 100 ms during the selftest -- a 1 s cadence would spend
     * a measurable slice of every second in the mirror. 3 s still lands
     * well inside the CarPlay session window and costs ~3% of a tick. */
    if (g_ls_last && now - g_ls_last < 3) return;
    g_ls_last = now;

    /* Incremental rescue of the SD-card logs. Self-throttled to 30 s and
     * a no-op once every file has been brought out (see sdcopy_pass). */
    sdcopy_pass();

    if (!g_ls_dir[0]) {
        if (!ls_find_mount(g_ls_dir, sizeof g_ls_dir)) return;
        if (g_ls_round < 0) {
            g_ls_round = ls_choose_round(g_ls_dir);
            dlog("logsplit: round=%d dir=%s (logsplit 版)", g_ls_round,
                 g_ls_dir);
        }
    }

    /* v3diag2k-fb: Plan C existence probe (see fb_tick's header). */
    fb_tick();

    snprintf(path, sizeof path, "%s/cphudd-%d.log", g_ls_dir, g_ls_round);
    dst = fopen(path, "ab+");
    if (!dst) {
        /* stick yanked (or remounted elsewhere): re-probe, keep N */
        g_ls_dir[0] = '\0';
        return;
    }
    if (fseek(dst, 0, SEEK_END) != 0) { fclose(dst); return; }
    dpos = ftell(dst);
    if (dpos < 0) { fclose(dst); return; }

    src = fopen("/tmp/cphudd.log", "rb");
    if (!src) { fclose(dst); return; }
    if (fseek(src, 0, SEEK_END) != 0) { fclose(src); fclose(dst); return; }
    sz = ftell(src);
    if (sz <= dpos) { fclose(src); fclose(dst); return; }
    if (fseek(src, dpos, SEEK_SET) != 0) { fclose(src); fclose(dst); return; }

    todo = sz - dpos;
    if (todo > LS_MAXCHUNK) todo = LS_MAXCHUNK;
    buf = (char *)malloc((size_t)todo);
    if (!buf) { fclose(src); fclose(dst); return; }
    n = fread(buf, 1, (size_t)todo, src);
    fclose(src);
    if (!n) { free(buf); fclose(dst); return; }

    /* Mirror complete lines only: a half-written record stays in /tmp and
     * is picked up next tick, so the mirror never splits a log line. */
    w = n;
    while (w && buf[w - 1] != '\n') w--;
    if (!w) { free(buf); fclose(dst); return; }

    if (fwrite(buf, 1, w, dst) == w) {
        fflush(dst);
        fsync(fileno(dst));     /* tfat: same rule that made pkg 7 survive */
    }
    free(buf);
    fclose(dst);
}
