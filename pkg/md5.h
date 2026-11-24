/* Minimal MD5 (RFC 1321) -- header-only, static, used ONLY to tag the
 * hot-swap image so the on-car log can be compared against the md5sum
 * of cphudd.new on a PC. No libc dependency beyond memcpy/memset, so
 * the GLIBC_2.4 baseline of cphudd is preserved. */
#ifndef CPHUDD_MD5_H
#define CPHUDD_MD5_H
#include <string.h>

typedef struct {
    unsigned int state[4];
    unsigned long long bytes;
    unsigned char buf[64];
    size_t fill;
} md5_ctx;

static const unsigned int md5_k[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
    0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
    0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
    0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
    0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
    0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
    0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
    0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
    0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
    0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
    0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
    0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
    0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
    0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
    0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
};
static const unsigned char md5_s[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

static unsigned int md5_rol(unsigned int x, int c)
{
    return (x << c) | (x >> (32 - c));
}

static void md5_block(md5_ctx *c, const unsigned char *p)
{
    unsigned int m[16], a, b, cc, d, f, tmp;
    int i, g;
    for (i = 0; i < 16; i++)
        m[i] = (unsigned int)p[i * 4] |
               ((unsigned int)p[i * 4 + 1] << 8) |
               ((unsigned int)p[i * 4 + 2] << 16) |
               ((unsigned int)p[i * 4 + 3] << 24);
    a = c->state[0]; b = c->state[1]; cc = c->state[2]; d = c->state[3];
    for (i = 0; i < 64; i++) {
        if (i < 16)      { f = (b & cc) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & cc); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ cc ^ d;          g = (3 * i + 5) & 15; }
        else             { f = cc ^ (b | ~d);       g = (7 * i) & 15; }
        tmp = d; d = cc; cc = b;
        b = b + md5_rol(a + f + md5_k[i] + m[g], md5_s[i]);
        a = tmp;
    }
    c->state[0] += a; c->state[1] += b;
    c->state[2] += cc; c->state[3] += d;
}

static void md5_init(md5_ctx *c)
{
    c->state[0] = 0x67452301u; c->state[1] = 0xefcdab89u;
    c->state[2] = 0x98badcfeu; c->state[3] = 0x10325476u;
    c->bytes = 0;
    c->fill = 0;
}

static void md5_update(md5_ctx *c, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    c->bytes += (unsigned long long)len;
    while (len) {
        size_t take = 64 - c->fill;
        if (take > len) take = len;
        memcpy(c->buf + c->fill, p, take);
        c->fill += take;
        p += take;
        len -= take;
        if (c->fill == 64) { md5_block(c, c->buf); c->fill = 0; }
    }
}

static void md5_final(md5_ctx *c, unsigned char out[16])
{
    unsigned long long bits = c->bytes * 8;
    unsigned char pad[72];
    size_t padlen;
    int i;
    pad[0] = 0x80;
    padlen = (c->fill < 56) ? (56 - c->fill) : (120 - c->fill);
    memset(pad + 1, 0, padlen - 1);
    for (i = 0; i < 8; i++)
        pad[padlen + i] = (unsigned char)(bits >> (8 * i));
    md5_update(c, pad, padlen + 8);
    for (i = 0; i < 16; i++)
        out[i] = (unsigned char)(c->state[i / 4] >> (8 * (i % 4)));
}
#endif /* CPHUDD_MD5_H */
