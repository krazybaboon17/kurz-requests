/*
 * requests.c — Cross-platform C HTTP/1.1 & HTTPS engine for Kurz (kurz-requests).
 *
 * - http://  : Built-in pure C HTTP/1.1 client over POSIX sockets / Winsock2.
 *              Supports keep-safe timeouts, chunked decoding, redirects (301/302/303/307/308),
 *              relative Location resolution, binary bodies, custom headers & methods.
 * - https:// : Dynamically loads libcurl via dlopen on macOS/Linux (zero link-time deps),
 *              and uses built-in WinHTTP on Windows.
 * - Also includes URL encoding/decoding, Base64 encoding, multipart/form-data builder,
 *   and an embedded loopback HTTP test server for fast, offline CI testing.
 */

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
typedef SOCKET kr_sock_t;
#define KR_INVALID_SOCK INVALID_SOCKET
#define kr_close_sock(s) closesocket(s)
#define kr_sleep_ms(ms) Sleep((DWORD)(ms))
#else
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
typedef int kr_sock_t;
#define KR_INVALID_SOCK (-1)
#define kr_close_sock(s) close(s)
static void kr_sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}
#endif

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- Portable helpers ---------------- */

static double kr_now_ms(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq;
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart * 1000.0 / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
#endif
}

static char *kr_strdup(const char *s) {
    if (!s) s = "";
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n + 1);
    return p;
}

static int kr_stricmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static int kr_strnicmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0 || cb == 0) return ca - cb;
    }
    return 0;
}

static bool kr_has_ci(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0) return true;
    for (const char *p = hay; *p; p++) {
        if (kr_strnicmp(p, needle, nlen) == 0) return true;
    }
    return false;
}

static bool kr_has_crlf(const char *s) {
    if (!s) return false;
    for (const char *p = s; *p; p++) {
        if (*p == '\r' || *p == '\n') return true;
    }
    return false;
}

static bool kr_has_ctl_or_space(const char *s) {
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p <= 0x20 || *p == 0x7F) return true;
    }
    return false;
}

static void kr_trim(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
    size_t start = 0;
    while (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') start++;
    if (start > 0) memmove(s, s + start, len - start + 1);
}

static void kr_sock_init(void) {
#ifdef _WIN32
    static bool inited = false;
    if (!inited) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        inited = true;
    }
#endif
}

/* ---------------- Dynamic byte buffer ---------------- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} Buf;

static void buf_init(Buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void buf_free(Buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool buf_reserve(Buf *b, size_t extra) {
    if (extra >= SIZE_MAX - b->len) return false;
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return true;
    size_t new_cap = b->cap ? b->cap : 256;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = need;
            break;
        }
        new_cap *= 2;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, new_cap);
    if (!p) return false;
    b->data = p;
    b->cap = new_cap;
    return true;
}

static bool buf_append(Buf *b, const void *src, size_t n) {
    if (!buf_reserve(b, n)) return false;
    if (n > 0) memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

static bool buf_append_str(Buf *b, const char *s) {
    return buf_append(b, s, strlen(s));
}

static bool buf_append_char(Buf *b, char c) {
    return buf_append(b, &c, 1);
}

static void buf_reset(Buf *b) {
    b->len = 0;
    if (b->data) b->data[0] = '\0';
}

/* ---------------- Global last response ---------------- */

typedef struct {
    int64_t status;
    char *reason;
    char *final_url;
    Buf headers;
    Buf cookies;
    Buf cookies_scoped;
    Buf body;
    double elapsed_ms;
} ResponseState;

static ResponseState g_resp;
static char *g_util_buf = NULL;
static Buf g_multipart;
static char *g_multipart_boundary = NULL;

static void resp_reset(void) {
    g_resp.status = 0;
    free(g_resp.reason);
    g_resp.reason = kr_strdup("");
    free(g_resp.final_url);
    g_resp.final_url = kr_strdup("");
    buf_reset(&g_resp.headers);
    buf_reset(&g_resp.cookies);
    buf_reset(&g_resp.cookies_scoped);
    if (g_resp.body.cap > 1048576) {
        buf_free(&g_resp.body);
    } else {
        buf_reset(&g_resp.body);
    }
    g_resp.elapsed_ms = 0.0;
}

static void set_util_str(Buf *b) {
    free(g_util_buf);
    if (b->data) {
        g_util_buf = (char *)b->data;
        b->data = NULL;
        b->len = 0;
        b->cap = 0;
    } else {
        g_util_buf = kr_strdup("");
    }
}

/* ---------------- Cookie parsing from Set-Cookie ---------------- */

static void collect_cookie_line(Buf *cookies, Buf *scoped, const char *host, const char *value) {
    while (*value == ' ' || *value == '\t') value++;
    const char *semi = strchr(value, ';');
    size_t len = semi ? (size_t)(semi - value) : strlen(value);
    while (len > 0 && (value[len - 1] == ' ' || value[len - 1] == '\t' || value[len - 1] == '\r')) len--;
    const char *eq = (const char *)memchr(value, '=', len);
    if (eq && eq > value) {
        buf_append(cookies, value, len);
        buf_append_char(cookies, '\n');
        if (scoped && host && *host) {
            for (const char *p = host; *p; p++) {
                buf_append_char(scoped, (char)tolower((unsigned char)*p));
            }
            buf_append_char(scoped, '\t');
            buf_append(scoped, value, len);
            buf_append_char(scoped, '\n');
        }
    }
}

static bool parse_content_length(const char *val, long long *out) {
    if (!val) return false;
    while (*val == ' ' || *val == '\t') val++;
    if (!isdigit((unsigned char)*val)) return false;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(val, &end, 10);
    if (errno != 0 || v < 0 || !end) return false;
    while (*end == ' ' || *end == '\t') end++;
    if (*end != '\0') return false;
    *out = v;
    return true;
}

static void strip_request_headers(const char *headers, Buf *out, bool strip_creds, bool strip_body_hdrs) {
    buf_reset(out);
    if (!headers || !*headers) return;
    const char *p = headers;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        while (llen > 0 && p[llen - 1] == '\r') llen--;
        if (llen > 0) {
            const char *colon = (const char *)memchr(p, ':', llen);
            bool drop = false;
            if (colon) {
                size_t klen = (size_t)(colon - p);
                while (klen > 0 && (p[klen - 1] == ' ' || p[klen - 1] == '\t')) klen--;
                if (strip_creds &&
                    ((klen == 13 && kr_strnicmp(p, "Authorization", 13) == 0) ||
                     (klen == 19 && kr_strnicmp(p, "Proxy-Authorization", 19) == 0) ||
                     (klen == 6 && kr_strnicmp(p, "Cookie", 6) == 0))) {
                    drop = true;
                }
                if (strip_body_hdrs &&
                    ((klen == 12 && kr_strnicmp(p, "Content-Type", 12) == 0) ||
                     (klen == 14 && kr_strnicmp(p, "Content-Length", 14) == 0) ||
                     (klen == 17 && kr_strnicmp(p, "Transfer-Encoding", 17) == 0))) {
                    drop = true;
                }
            }
            if (!drop) {
                buf_append(out, p, llen);
                buf_append_char(out, '\n');
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
}

/* ---------------- URL parsing & encoding ---------------- */

typedef struct {
    char scheme[16];
    char host[256];
    char port[16];
    int port_num;
    char path[4096];
} ParsedUrl;

static bool parse_url(const char *url, ParsedUrl *out, char *err, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    const char *p = strstr(url, "://");
    if (!p) {
        snprintf(err, err_cap, "invalid URL (missing http:// or https://): %s", url);
        return false;
    }
    size_t slen = (size_t)(p - url);
    if (slen == 0 || slen >= sizeof(out->scheme)) {
        snprintf(err, err_cap, "invalid URL scheme");
        return false;
    }
    for (size_t i = 0; i < slen; i++) out->scheme[i] = (char)tolower((unsigned char)url[i]);
    out->scheme[slen] = '\0';

    if (strcmp(out->scheme, "http") != 0 && strcmp(out->scheme, "https") != 0) {
        snprintf(err, err_cap, "unsupported URL scheme: %s", out->scheme);
        return false;
    }

    p += 3;
    const char *host_start = p;
    const char *host_end = p;

    if (*p == '[') {
        /* IPv6 literal */
        host_start = p + 1;
        const char *close_br = strchr(host_start, ']');
        if (!close_br) {
            snprintf(err, err_cap, "invalid IPv6 address in URL");
            return false;
        }
        size_t hlen = (size_t)(close_br - host_start);
        if (hlen == 0 || hlen >= sizeof(out->host)) {
            snprintf(err, err_cap, "host too long");
            return false;
        }
        memcpy(out->host, host_start, hlen);
        out->host[hlen] = '\0';
        p = close_br + 1;
    } else {
        while (*host_end && *host_end != '/' && *host_end != '?' && *host_end != '#' && *host_end != ':') {
            host_end++;
        }
        size_t hlen = (size_t)(host_end - host_start);
        if (hlen == 0 || hlen >= sizeof(out->host)) {
            snprintf(err, err_cap, "invalid host in URL");
            return false;
        }
        memcpy(out->host, host_start, hlen);
        out->host[hlen] = '\0';
        p = host_end;
    }

    if (*p == ':') {
        p++;
        const char *port_start = p;
        while (*p && isdigit((unsigned char)*p)) p++;
        size_t plen = (size_t)(p - port_start);
        if (plen == 0 || plen >= sizeof(out->port)) {
            snprintf(err, err_cap, "invalid port in URL");
            return false;
        }
        memcpy(out->port, port_start, plen);
        out->port[plen] = '\0';
        out->port_num = atoi(out->port);
        if (out->port_num < 1 || out->port_num > 65535) {
            snprintf(err, err_cap, "port out of range: %s", out->port);
            return false;
        }
    } else {
        out->port_num = (strcmp(out->scheme, "https") == 0) ? 443 : 80;
        snprintf(out->port, sizeof(out->port), "%d", out->port_num);
    }

    if (*p == '\0' || *p == '#') {
        strcpy(out->path, "/");
    } else if (*p == '?') {
        const char *hash = strchr(p, '#');
        size_t qlen = hash ? (size_t)(hash - p) : strlen(p);
        if (qlen + 2 >= sizeof(out->path)) {
            snprintf(err, err_cap, "URL path too long");
            return false;
        }
        out->path[0] = '/';
        memcpy(out->path + 1, p, qlen);
        out->path[qlen + 1] = '\0';
    } else {
        const char *hash = strchr(p, '#');
        size_t rlen = hash ? (size_t)(hash - p) : strlen(p);
        if (rlen >= sizeof(out->path)) {
            snprintf(err, err_cap, "URL path too long");
            return false;
        }
        memcpy(out->path, p, rlen);
        out->path[rlen] = '\0';
    }
    return true;
}

static bool same_origin(const ParsedUrl *a, const ParsedUrl *b) {
    return strcmp(a->scheme, b->scheme) == 0 &&
           kr_stricmp(a->host, b->host) == 0 &&
           a->port_num == b->port_num;
}

static bool resolve_redirect_url(const ParsedUrl *base, const char *location, char *out, size_t out_cap) {
    if (!location || !*location) return false;
    if (strstr(location, "://")) {
        if (strlen(location) >= out_cap) return false;
        strcpy(out, location);
        return true;
    }
    int default_port = (strcmp(base->scheme, "https") == 0) ? 443 : 80;
    char origin[320];
    bool is_ipv6 = strchr(base->host, ':') != NULL;
    if (base->port_num == default_port) {
        if (is_ipv6) snprintf(origin, sizeof(origin), "%s://[%s]", base->scheme, base->host);
        else snprintf(origin, sizeof(origin), "%s://%s", base->scheme, base->host);
    } else {
        if (is_ipv6) snprintf(origin, sizeof(origin), "%s://[%s]:%d", base->scheme, base->host, base->port_num);
        else snprintf(origin, sizeof(origin), "%s://%s:%d", base->scheme, base->host, base->port_num);
    }
    if (location[0] == '/' && location[1] == '/') {
        return snprintf(out, out_cap, "%s:%s", base->scheme, location) < (int)out_cap;
    }
    if (location[0] == '/') {
        return snprintf(out, out_cap, "%s%s", origin, location) < (int)out_cap;
    }
    /* Relative to current directory */
    char dir[4096];
    strncpy(dir, base->path, sizeof(dir) - 1);
    dir[sizeof(dir) - 1] = '\0';
    char *q = strchr(dir, '?');
    if (q) *q = '\0';
    char *slash = strrchr(dir, '/');
    if (slash) slash[1] = '\0';
    else strcpy(dir, "/");
    return snprintf(out, out_cap, "%s%s%s", origin, dir, location) < (int)out_cap;
}

static bool is_unreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.' || c == '~';
}

const char *kurz_req_url_encode(const char *s, bool plus_space) {
    static const char hex[] = "0123456789ABCDEF";
    Buf b;
    buf_init(&b);
    if (!s) s = "";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (is_unreserved(*p)) {
            buf_append_char(&b, (char)*p);
        } else if (plus_space && *p == ' ') {
            buf_append_char(&b, '+');
        } else {
            char enc[3] = {'%', hex[(*p >> 4) & 0xF], hex[*p & 0xF]};
            buf_append(&b, enc, 3);
        }
    }
    set_util_str(&b);
    return g_util_buf;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

const char *kurz_req_url_decode(const char *s, bool plus_space) {
    Buf b;
    buf_init(&b);
    if (!s) s = "";
    size_t len = strlen(s);
    for (size_t i = 0; i < len; i++) {
        if (plus_space && s[i] == '+') {
            buf_append_char(&b, ' ');
        } else if (s[i] == '%' && i + 2 < len) {
            int hi = hex_val(s[i + 1]);
            int lo = hex_val(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                buf_append_char(&b, (char)((hi << 4) | lo));
                i += 2;
            } else {
                buf_append_char(&b, s[i]);
            }
        } else {
            buf_append_char(&b, s[i]);
        }
    }
    set_util_str(&b);
    return g_util_buf;
}

const char *kurz_req_base64(const char *s) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!s) s = "";
    const unsigned char *in = (const unsigned char *)s;
    size_t len = strlen(s);
    Buf b;
    buf_init(&b);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        buf_append_char(&b, tbl[(v >> 18) & 63]);
        buf_append_char(&b, tbl[(v >> 12) & 63]);
        buf_append_char(&b, (i + 1 < len) ? tbl[(v >> 6) & 63] : '=');
        buf_append_char(&b, (i + 2 < len) ? tbl[v & 63] : '=');
    }
    set_util_str(&b);
    return g_util_buf;
}

/* ---------------- Header line helpers ---------------- */

static bool header_list_has(const char *header_lines, const char *name) {
    if (!header_lines || !*header_lines) return false;
    size_t nlen = strlen(name);
    const char *p = header_lines;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        const char *colon = (const char *)memchr(p, ':', llen);
        if (colon) {
            size_t klen = (size_t)(colon - p);
            while (klen > 0 && (p[klen - 1] == ' ' || p[klen - 1] == '\t')) klen--;
            if (klen == nlen && kr_strnicmp(p, name, nlen) == 0) return true;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

/* ---------------- Socket helpers with timeout ---------------- */

static void set_sock_timeouts(kr_sock_t s, int timeout_ms) {
    if (timeout_ms <= 0) timeout_ms = 30000;
#ifdef _WIN32
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static kr_sock_t connect_with_timeout(const char *host, const char *port, int timeout_ms, char *err, size_t err_cap) {
    kr_sock_init();
    struct addrinfo hints, *res = NULL, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0) {
#ifdef _WIN32
        snprintf(err, err_cap, "cannot resolve host '%s' (WSA error %d)", host, gai);
#else
        snprintf(err, err_cap, "cannot resolve host '%s': %s", host, gai_strerror(gai));
#endif
        return KR_INVALID_SOCK;
    }

    kr_sock_t sock = KR_INVALID_SOCK;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == KR_INVALID_SOCK) continue;

#ifdef _WIN32
        u_long nonblock = 1;
        ioctlsocket(sock, FIONBIO, &nonblock);
        int rc = connect(sock, rp->ai_addr, (int)rp->ai_addrlen);
        if (rc == 0) {
            nonblock = 0;
            ioctlsocket(sock, FIONBIO, &nonblock);
            break;
        }
        int werr = WSAGetLastError();
        if (werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS) {
            fd_set wset, eset;
            FD_ZERO(&wset);
            FD_ZERO(&eset);
            FD_SET(sock, &wset);
            FD_SET(sock, &eset);
            struct timeval tv;
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            int sel = select(0, NULL, &wset, &eset, &tv);
            if (sel > 0) {
                if (!FD_ISSET(sock, &eset) && FD_ISSET(sock, &wset)) {
                    int so_err = 0;
                    int so_len = sizeof(so_err);
                    getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len);
                    if (so_err == 0) {
                        nonblock = 0;
                        ioctlsocket(sock, FIONBIO, &nonblock);
                        break;
                    }
                }
            } else if (sel == 0) {
                kr_close_sock(sock);
                sock = KR_INVALID_SOCK;
                freeaddrinfo(res);
                snprintf(err, err_cap, "connection timed out after %d ms", timeout_ms);
                return KR_INVALID_SOCK;
            }
        }
#else
        int flags = fcntl(sock, F_GETFL, 0);
        if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(sock, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) {
            if (flags >= 0) fcntl(sock, F_SETFL, flags);
            break;
        }
        if (errno == EINPROGRESS) {
            struct pollfd pfd;
            pfd.fd = sock;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 30000);
            if (pr > 0) {
                int so_err = 0;
                socklen_t so_len = sizeof(so_err);
                getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &so_len);
                if (so_err == 0) {
                    if (flags >= 0) fcntl(sock, F_SETFL, flags);
                    break;
                }
            } else if (pr == 0) {
                kr_close_sock(sock);
                sock = KR_INVALID_SOCK;
                freeaddrinfo(res);
                snprintf(err, err_cap, "connection timed out after %d ms", timeout_ms);
                return KR_INVALID_SOCK;
            }
        }
#endif
        kr_close_sock(sock);
        sock = KR_INVALID_SOCK;
    }

    freeaddrinfo(res);
    if (sock == KR_INVALID_SOCK) {
        snprintf(err, err_cap, "could not connect to %s:%s", host, port);
        return KR_INVALID_SOCK;
    }
    set_sock_timeouts(sock, timeout_ms);
    return sock;
}

static bool send_all(kr_sock_t s, const uint8_t *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = send(s, (const char *)(data + sent), (int)(len - sent), 0);
        if (n <= 0) return false;
#else
        ssize_t n = send(s, data + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
#endif
        sent += (size_t)n;
    }
    return true;
}

/* ---------------- Chunked transfer decoder ---------------- */

static bool decode_chunked(const uint8_t *in, size_t in_len, Buf *out) {
    size_t pos = 0;
    while (pos < in_len) {
        /* Read chunk size line */
        const uint8_t *eol = NULL;
        for (size_t i = pos; i + 1 < in_len; i++) {
            if (in[i] == '\r' && in[i + 1] == '\n') {
                eol = in + i;
                break;
            }
        }
        if (!eol) return false;
        const uint8_t *p = in + pos;
        while (p < eol && (*p == ' ' || *p == '\t')) p++;
        uint64_t chunk_size = 0;
        bool has_digit = false;
        while (p < eol) {
            int d = hex_val((char)*p);
            if (d < 0) break;
            if (chunk_size > (UINT64_MAX >> 4)) return false;
            chunk_size = (chunk_size << 4) | (uint64_t)d;
            has_digit = true;
            p++;
        }
        if (!has_digit) return false;
        while (p < eol && (*p == ' ' || *p == '\t')) p++;
        if (p < eol && *p != ';') return false;

        pos = (size_t)(eol - in) + 2;
        if (chunk_size == 0) {
            size_t tpos = pos;
            while (tpos < in_len) {
                const uint8_t *teol = NULL;
                for (size_t i = tpos; i + 1 < in_len; i++) {
                    if (in[i] == '\r' && in[i + 1] == '\n') {
                        teol = in + i;
                        break;
                    }
                }
                if (!teol) return false;
                if (teol == in + tpos) return true;
                tpos = (size_t)(teol - in) + 2;
            }
            return false;
        }
        size_t remaining = in_len - pos;
        if (remaining < 2 || chunk_size > (uint64_t)(remaining - 2)) return false;
        if (!buf_append(out, in + pos, (size_t)chunk_size)) return false;
        pos += (size_t)chunk_size;
        if (in[pos] != '\r' || in[pos + 1] != '\n') return false;
        pos += 2;
    }
    return false;
}

/* ---------------- Pure C HTTP/1.1 request (http://) ---------------- */

static bool http1_request_once(
    const char *method,
    const ParsedUrl *u,
    const char *header_lines,
    const uint8_t *body,
    size_t body_len,
    int timeout_ms,
    char *location_out,
    size_t location_cap,
    char *err,
    size_t err_cap
) {
    location_out[0] = '\0';
    double deadline = kr_now_ms() + (timeout_ms > 0 ? timeout_ms : 30000);

    kr_sock_t sock = connect_with_timeout(u->host, u->port, timeout_ms, err, err_cap);
    if (sock == KR_INVALID_SOCK) return false;

    Buf req;
    buf_init(&req);
    buf_append_str(&req, method);
    buf_append_str(&req, " ");
    buf_append_str(&req, u->path);
    buf_append_str(&req, " HTTP/1.1\r\n");

    if (!header_list_has(header_lines, "Host")) {
        char host_hdr[320];
        bool is_ipv6 = strchr(u->host, ':') != NULL;
        if (u->port_num == 80) {
            if (is_ipv6) snprintf(host_hdr, sizeof(host_hdr), "Host: [%s]\r\n", u->host);
            else snprintf(host_hdr, sizeof(host_hdr), "Host: %s\r\n", u->host);
        } else {
            if (is_ipv6) snprintf(host_hdr, sizeof(host_hdr), "Host: [%s]:%d\r\n", u->host, u->port_num);
            else snprintf(host_hdr, sizeof(host_hdr), "Host: %s:%d\r\n", u->host, u->port_num);
        }
        buf_append_str(&req, host_hdr);
    }

    if (!header_list_has(header_lines, "User-Agent")) {
        buf_append_str(&req, "User-Agent: kurz-requests/1.0\r\n");
    }
    if (!header_list_has(header_lines, "Accept")) {
        buf_append_str(&req, "Accept: */*\r\n");
    }
    if (!header_list_has(header_lines, "Connection")) {
        buf_append_str(&req, "Connection: close\r\n");
    }

    if (header_lines && *header_lines) {
        const char *p = header_lines;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            while (llen > 0 && p[llen - 1] == '\r') llen--;
            if (llen > 0) {
                if (memchr(p, '\r', llen) != NULL) {
                    buf_free(&req);
                    kr_close_sock(sock);
                    snprintf(err, err_cap, "header cannot contain CR or LF characters");
                    return false;
                }
                buf_append(&req, p, llen);
                buf_append_str(&req, "\r\n");
            }
            if (!nl) break;
            p = nl + 1;
        }
    }

    if ((body_len > 0 || kr_stricmp(method, "POST") == 0 || kr_stricmp(method, "PUT") == 0 || kr_stricmp(method, "PATCH") == 0) &&
        !header_list_has(header_lines, "Content-Length") &&
        !header_list_has(header_lines, "Transfer-Encoding")) {
        char cl[64];
        snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n", body_len);
        buf_append_str(&req, cl);
    }

    buf_append_str(&req, "\r\n");
    if (body_len > 0 && body != NULL) {
        buf_append(&req, body, body_len);
    }

    bool ok = send_all(sock, req.data, req.len);
    buf_free(&req);
    if (!ok) {
        kr_close_sock(sock);
        snprintf(err, err_cap, "failed to send HTTP request");
        return false;
    }

    /* Read response */
    Buf raw;
    buf_init(&raw);
    uint8_t tmp[16384];
    bool timed_out = false;
    for (;;) {
        double rem = deadline - kr_now_ms();
        if (rem <= 0) {
            timed_out = true;
            break;
        }
        int rem_ms = (int)rem;
        if (rem_ms < 1) rem_ms = 1;
        set_sock_timeouts(sock, rem_ms);

#ifdef _WIN32
        int n = recv(sock, (char *)tmp, sizeof(tmp), 0);
        if (n > 0) {
            if (!buf_append(&raw, tmp, (size_t)n)) {
                buf_free(&raw);
                kr_close_sock(sock);
                snprintf(err, err_cap, "out of memory reading response");
                return false;
            }
        } else if (n == 0) {
            break;
        } else {
            int werr = WSAGetLastError();
            if (werr == WSAETIMEDOUT) timed_out = true;
            break;
        }
#else
        ssize_t n = recv(sock, tmp, sizeof(tmp), 0);
        if (n > 0) {
            if (!buf_append(&raw, tmp, (size_t)n)) {
                buf_free(&raw);
                kr_close_sock(sock);
                snprintf(err, err_cap, "out of memory reading response");
                return false;
            }
        } else if (n == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) timed_out = true;
            break;
        }
#endif
    }
    kr_close_sock(sock);

    if (timed_out) {
        buf_free(&raw);
        snprintf(err, err_cap, "request timed out after %d ms", timeout_ms);
        return false;
    }

    if (raw.len == 0) {
        buf_free(&raw);
        snprintf(err, err_cap, "empty response from server");
        return false;
    }

    /* Split headers and body */
    const uint8_t *hdr_end = NULL;
    size_t sep_len = 0;
    for (size_t i = 0; i + 3 < raw.len; i++) {
        if (raw.data[i] == '\r' && raw.data[i + 1] == '\n' && raw.data[i + 2] == '\r' && raw.data[i + 3] == '\n') {
            hdr_end = raw.data + i;
            sep_len = 4;
            break;
        }
    }
    if (!hdr_end) {
        for (size_t i = 0; i + 1 < raw.len; i++) {
            if (raw.data[i] == '\n' && raw.data[i + 1] == '\n') {
                hdr_end = raw.data + i;
                sep_len = 2;
                break;
            }
        }
    }
    if (!hdr_end) {
        buf_free(&raw);
        snprintf(err, err_cap, "malformed HTTP response (missing header terminator)");
        return false;
    }

    size_t hdr_len = (size_t)(hdr_end - raw.data);
    char *hdr_copy = (char *)malloc(hdr_len + 1);
    if (!hdr_copy) {
        buf_free(&raw);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    memcpy(hdr_copy, raw.data, hdr_len);
    hdr_copy[hdr_len] = '\0';

    /* Clear per-hop headers/body, keep cookies across redirects */
    buf_reset(&g_resp.headers);
    buf_reset(&g_resp.body);
    free(g_resp.reason);
    g_resp.reason = kr_strdup("");

    bool is_chunked = false;
    long long content_length = -1;

    char *line = hdr_copy;
    bool first = true;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        size_t l = strlen(line);
        if (l > 0 && line[l - 1] == '\r') line[--l] = '\0';

        if (first) {
            first = false;
            int status = 0;
            char *sp = strchr(line, ' ');
            if (!sp || sscanf(sp + 1, "%d", &status) != 1) {
                free(hdr_copy);
                buf_free(&raw);
                snprintf(err, err_cap, "malformed HTTP status line: %s", line);
                return false;
            }
            g_resp.status = status;
            char *sp2 = strchr(sp + 1, ' ');
            if (sp2) {
                while (*sp2 == ' ') sp2++;
                free(g_resp.reason);
                g_resp.reason = kr_strdup(sp2);
            }
        } else if (l > 0) {
            char *colon = strchr(line, ':');
            if (colon) {
                *colon = '\0';
                char *key = line;
                char *val = colon + 1;
                kr_trim(key);
                kr_trim(val);
                buf_append_str(&g_resp.headers, key);
                buf_append_str(&g_resp.headers, ": ");
                buf_append_str(&g_resp.headers, val);
                buf_append_char(&g_resp.headers, '\n');

                if (kr_stricmp(key, "Transfer-Encoding") == 0 && kr_has_ci(val, "chunked")) {
                    is_chunked = true;
                } else if (kr_stricmp(key, "Content-Length") == 0) {
                    long long cl = -1;
                    if (parse_content_length(val, &cl)) content_length = cl;
                } else if (kr_stricmp(key, "Location") == 0) {
                    strncpy(location_out, val, location_cap - 1);
                    location_out[location_cap - 1] = '\0';
                } else if (kr_stricmp(key, "Set-Cookie") == 0) {
                    collect_cookie_line(&g_resp.cookies, &g_resp.cookies_scoped, u->host, val);
                }
            }
        }

        if (!nl) break;
        line = nl + 1;
    }
    free(hdr_copy);

    /* Body */
    const uint8_t *body_ptr = hdr_end + sep_len;
    size_t raw_body_len = raw.len - (size_t)(body_ptr - raw.data);
    bool no_body = (kr_stricmp(method, "HEAD") == 0) ||
                   g_resp.status == 204 || g_resp.status == 304 ||
                   (g_resp.status >= 100 && g_resp.status < 200);

    if (!no_body) {
        if (is_chunked) {
            if (raw_body_len == 0 || !decode_chunked(body_ptr, raw_body_len, &g_resp.body)) {
                buf_free(&raw);
                snprintf(err, err_cap, "incomplete or malformed chunked response");
                return false;
            }
        } else {
            if (content_length >= 0 && raw_body_len < (size_t)content_length) {
                buf_free(&raw);
                snprintf(err, err_cap, "incomplete response: received %zu of %lld bytes", raw_body_len, content_length);
                return false;
            }
            if (raw_body_len > 0) {
                size_t take = raw_body_len;
                if (content_length >= 0 && (size_t)content_length < take) take = (size_t)content_length;
                buf_append(&g_resp.body, body_ptr, take);
            }
        }
    }

    buf_free(&raw);
    return true;
}

/* ---------------- HTTPS via libcurl (dlopen) on macOS/Linux ---------------- */

#ifndef _WIN32

typedef void CURL;
struct curl_slist {
    char *data;
    struct curl_slist *next;
};

#define KR_CURLOPT_URL 10002
#define KR_CURLOPT_WRITEDATA 10001
#define KR_CURLOPT_HTTPHEADER 10023
#define KR_CURLOPT_HEADERDATA 10029
#define KR_CURLOPT_CUSTOMREQUEST 10036
#define KR_CURLOPT_POSTFIELDS 10015
#define KR_CURLOPT_POSTFIELDSIZE_LARGE 30120
#define KR_CURLOPT_WRITEFUNCTION 20011
#define KR_CURLOPT_HEADERFUNCTION 20079
#define KR_CURLOPT_FOLLOWLOCATION 52
#define KR_CURLOPT_MAXREDIRS 68
#define KR_CURLOPT_NOBODY 44
#define KR_CURLOPT_NOSIGNAL 99
#define KR_CURLOPT_TIMEOUT_MS 155
#define KR_CURLOPT_CONNECTTIMEOUT_MS 156
#define KR_CURLINFO_RESPONSE_CODE 0x200002
#define KR_CURLINFO_EFFECTIVE_URL 0x100001

typedef struct {
    bool tried;
    bool loaded;
    void *handle;
    CURL *(*easy_init)(void);
    int (*easy_setopt)(CURL *, int, ...);
    int (*easy_perform)(CURL *);
    int (*easy_getinfo)(CURL *, int, ...);
    void (*easy_cleanup)(CURL *);
    const char *(*easy_strerror)(int);
    struct curl_slist *(*slist_append)(struct curl_slist *, const char *);
    void (*slist_free_all)(struct curl_slist *);
} CurlApi;

static CurlApi g_curl;

static bool load_curl(char *err, size_t err_cap) {
    if (g_curl.loaded) return true;
    if (g_curl.tried) {
        snprintf(err, err_cap, "HTTPS requires libcurl, which could not be loaded on this system");
        return false;
    }
    g_curl.tried = true;
#ifdef __APPLE__
    const char *candidates[] = {"/usr/lib/libcurl.dylib", "libcurl.dylib", "/usr/lib/libcurl.4.dylib", NULL};
#else
    const char *candidates[] = {"libcurl.so.4", "libcurl.so", "libcurl-gnutls.so.4", NULL};
#endif
    for (int i = 0; candidates[i]; i++) {
        g_curl.handle = dlopen(candidates[i], RTLD_LAZY);
        if (g_curl.handle) break;
    }
    if (!g_curl.handle) {
        snprintf(err, err_cap, "HTTPS requires libcurl (not found on this system)");
        return false;
    }
    g_curl.easy_init = (CURL *(*)(void))dlsym(g_curl.handle, "curl_easy_init");
    g_curl.easy_setopt = (int (*)(CURL *, int, ...))dlsym(g_curl.handle, "curl_easy_setopt");
    g_curl.easy_perform = (int (*)(CURL *))dlsym(g_curl.handle, "curl_easy_perform");
    g_curl.easy_getinfo = (int (*)(CURL *, int, ...))dlsym(g_curl.handle, "curl_easy_getinfo");
    g_curl.easy_cleanup = (void (*)(CURL *))dlsym(g_curl.handle, "curl_easy_cleanup");
    g_curl.easy_strerror = (const char *(*)(int))dlsym(g_curl.handle, "curl_easy_strerror");
    g_curl.slist_append = (struct curl_slist *(*)(struct curl_slist *, const char *))dlsym(g_curl.handle, "curl_slist_append");
    g_curl.slist_free_all = (void (*)(struct curl_slist *))dlsym(g_curl.handle, "curl_slist_free_all");

    if (!g_curl.easy_init || !g_curl.easy_setopt || !g_curl.easy_perform ||
        !g_curl.easy_getinfo || !g_curl.easy_cleanup || !g_curl.slist_append || !g_curl.slist_free_all) {
        snprintf(err, err_cap, "loaded libcurl is missing required symbols");
        return false;
    }
    g_curl.loaded = true;
    return true;
}

static size_t curl_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t total = size * nmemb;
    Buf *b = (Buf *)userdata;
    if (!buf_append(b, ptr, total)) return 0;
    return total;
}

typedef struct {
    const char *host;
    char *location_out;
    size_t location_cap;
    long long content_length;
    bool is_chunked;
    bool has_content_encoding;
} CurlCtx;

static size_t curl_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t total = size * nmemb;
    CurlCtx *ctx = (CurlCtx *)userdata;
    char *line = (char *)malloc(total + 1);
    if (!line) return 0;
    memcpy(line, ptr, total);
    line[total] = '\0';
    kr_trim(line);

    if (strncmp(line, "HTTP/", 5) == 0) {
        buf_reset(&g_resp.headers);
        free(g_resp.reason);
        g_resp.reason = kr_strdup("");
        if (ctx->location_out && ctx->location_cap > 0) ctx->location_out[0] = '\0';
        ctx->content_length = -1;
        ctx->is_chunked = false;
        ctx->has_content_encoding = false;
        char *sp = strchr(line, ' ');
        if (sp) {
            char *sp2 = strchr(sp + 1, ' ');
            if (sp2) {
                while (*sp2 == ' ') sp2++;
                free(g_resp.reason);
                g_resp.reason = kr_strdup(sp2);
            }
        }
    } else if (*line) {
        char *colon = strchr(line, ':');
        if (colon) {
            *colon = '\0';
            char *key = line;
            char *val = colon + 1;
            kr_trim(key);
            kr_trim(val);
            buf_append_str(&g_resp.headers, key);
            buf_append_str(&g_resp.headers, ": ");
            buf_append_str(&g_resp.headers, val);
            buf_append_char(&g_resp.headers, '\n');
            if (kr_stricmp(key, "Transfer-Encoding") == 0 && kr_has_ci(val, "chunked")) {
                ctx->is_chunked = true;
            } else if (kr_stricmp(key, "Content-Length") == 0) {
                long long cl = -1;
                if (parse_content_length(val, &cl)) ctx->content_length = cl;
            } else if (kr_stricmp(key, "Content-Encoding") == 0 && *val && kr_stricmp(val, "identity") != 0) {
                ctx->has_content_encoding = true;
            } else if (kr_stricmp(key, "Location") == 0 && ctx->location_out && ctx->location_cap > 0) {
                strncpy(ctx->location_out, val, ctx->location_cap - 1);
                ctx->location_out[ctx->location_cap - 1] = '\0';
            } else if (kr_stricmp(key, "Set-Cookie") == 0) {
                collect_cookie_line(&g_resp.cookies, &g_resp.cookies_scoped, ctx->host, val);
            }
        }
    }
    free(line);
    return total;
}

static bool curl_request_once(
    const char *method,
    const ParsedUrl *u,
    const char *url,
    const char *header_lines,
    const uint8_t *body,
    size_t body_len,
    int timeout_ms,
    char *location_out,
    size_t location_cap,
    char *err,
    size_t err_cap
) {
    location_out[0] = '\0';
    if (!load_curl(err, err_cap)) return false;
    CURL *c = g_curl.easy_init();
    if (!c) {
        snprintf(err, err_cap, "curl_easy_init failed");
        return false;
    }

    /* Clear per-hop headers/body, keep cookies across redirects */
    buf_reset(&g_resp.headers);
    buf_reset(&g_resp.body);
    free(g_resp.reason);
    g_resp.reason = kr_strdup("");

    CurlCtx ctx;
    ctx.host = u->host;
    ctx.location_out = location_out;
    ctx.location_cap = location_cap;
    ctx.content_length = -1;
    ctx.is_chunked = false;
    ctx.has_content_encoding = false;

    g_curl.easy_setopt(c, KR_CURLOPT_URL, url);
    g_curl.easy_setopt(c, KR_CURLOPT_NOSIGNAL, 1L);
    g_curl.easy_setopt(c, KR_CURLOPT_TIMEOUT_MS, (long)(timeout_ms > 0 ? timeout_ms : 30000));
    g_curl.easy_setopt(c, KR_CURLOPT_CONNECTTIMEOUT_MS, (long)(timeout_ms > 0 ? timeout_ms : 30000));
    g_curl.easy_setopt(c, KR_CURLOPT_FOLLOWLOCATION, 0L);
    g_curl.easy_setopt(c, KR_CURLOPT_WRITEFUNCTION, curl_write_cb);
    g_curl.easy_setopt(c, KR_CURLOPT_WRITEDATA, &g_resp.body);
    g_curl.easy_setopt(c, KR_CURLOPT_HEADERFUNCTION, curl_header_cb);
    g_curl.easy_setopt(c, KR_CURLOPT_HEADERDATA, &ctx);

    if (kr_stricmp(method, "HEAD") == 0) {
        g_curl.easy_setopt(c, KR_CURLOPT_NOBODY, 1L);
    } else if (kr_stricmp(method, "GET") != 0) {
        g_curl.easy_setopt(c, KR_CURLOPT_CUSTOMREQUEST, method);
    }

    if (body_len > 0 && body != NULL) {
        g_curl.easy_setopt(c, KR_CURLOPT_POSTFIELDS, (const char *)body);
        g_curl.easy_setopt(c, KR_CURLOPT_POSTFIELDSIZE_LARGE, (int64_t)body_len);
    }

    struct curl_slist *slist = NULL;
    if (!header_list_has(header_lines, "User-Agent")) {
        slist = g_curl.slist_append(slist, "User-Agent: kurz-requests/1.0");
    }
    if (header_lines && *header_lines) {
        const char *p = header_lines;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            while (llen > 0 && p[llen - 1] == '\r') llen--;
            if (llen > 0) {
                char *h = (char *)malloc(llen + 1);
                if (h) {
                    memcpy(h, p, llen);
                    h[llen] = '\0';
                    slist = g_curl.slist_append(slist, h);
                    free(h);
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }
    if (slist) g_curl.easy_setopt(c, KR_CURLOPT_HTTPHEADER, slist);

    int rc = g_curl.easy_perform(c);
    if (rc != 0) {
        const char *msg = g_curl.easy_strerror ? g_curl.easy_strerror(rc) : "curl error";
        snprintf(err, err_cap, "%s", msg);
        if (slist) g_curl.slist_free_all(slist);
        g_curl.easy_cleanup(c);
        return false;
    }

    long status_code = 0;
    g_curl.easy_getinfo(c, KR_CURLINFO_RESPONSE_CODE, &status_code);
    g_resp.status = (int64_t)status_code;

    char *eff = NULL;
    g_curl.easy_getinfo(c, KR_CURLINFO_EFFECTIVE_URL, &eff);
    if (eff && *eff) {
        free(g_resp.final_url);
        g_resp.final_url = kr_strdup(eff);
    }

    if (slist) g_curl.slist_free_all(slist);
    g_curl.easy_cleanup(c);

    bool no_body = (kr_stricmp(method, "HEAD") == 0) ||
                   g_resp.status == 204 || g_resp.status == 304 ||
                   (g_resp.status >= 100 && g_resp.status < 200);
    if (!no_body && !ctx.is_chunked && !ctx.has_content_encoding &&
        ctx.content_length >= 0 && g_resp.body.len < (size_t)ctx.content_length) {
        snprintf(err, err_cap, "incomplete response: received %zu of %lld bytes", g_resp.body.len, ctx.content_length);
        return false;
    }
    return true;
}

#else /* _WIN32: HTTPS via WinHTTP */

static wchar_t *utf8_to_wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static char *wide_to_utf8(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return kr_strdup("");
    char *s = (char *)malloc((size_t)n);
    if (!s) return kr_strdup("");
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}

static bool winhttp_request_once(
    const char *method,
    const ParsedUrl *u,
    const char *url,
    const char *header_lines,
    const uint8_t *body,
    size_t body_len,
    int timeout_ms,
    bool secure,
    char *location_out,
    size_t location_cap,
    char *err,
    size_t err_cap
) {
    location_out[0] = '\0';
    if (body_len > (size_t)0xFFFFFFFFUL) {
        snprintf(err, err_cap, "request body too large for WinHTTP");
        return false;
    }

    int tmo = timeout_ms > 0 ? timeout_ms : 30000;
    HINTERNET hSession = WinHttpOpen(L"kurz-requests/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        snprintf(err, err_cap, "WinHttpOpen failed (%lu)", GetLastError());
        return false;
    }
    WinHttpSetTimeouts(hSession, tmo, tmo, tmo, tmo);

    /* Always handle redirects and cookies in our own loop so cross-origin
       redirects strip Authorization/Cookie and scope Set-Cookie per host. */
    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));

    wchar_t *whost = utf8_to_wide(u->host);
    wchar_t *wpath = utf8_to_wide(u->path);
    wchar_t *wmethod = utf8_to_wide(method);
    if (!whost || !wpath || !wmethod) {
        free(whost); free(wpath); free(wmethod);
        WinHttpCloseHandle(hSession);
        snprintf(err, err_cap, "out of memory preparing WinHTTP request");
        return false;
    }

    HINTERNET hConn = WinHttpConnect(hSession, whost, (INTERNET_PORT)u->port_num, 0);
    if (!hConn) {
        free(whost); free(wpath); free(wmethod);
        WinHttpCloseHandle(hSession);
        snprintf(err, err_cap, "WinHttpConnect failed (%lu)", GetLastError());
        return false;
    }

    HINTERNET hReq = WinHttpOpenRequest(hConn, wmethod, wpath, NULL, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES,
                                        secure ? WINHTTP_FLAG_SECURE : 0);
    free(whost); free(wpath); free(wmethod);
    if (!hReq) {
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        snprintf(err, err_cap, "WinHttpOpenRequest failed (%lu)", GetLastError());
        return false;
    }

    WinHttpSetOption(hReq, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));
    DWORD disable_cookies = WINHTTP_DISABLE_COOKIES;
    WinHttpSetOption(hReq, WINHTTP_OPTION_DISABLE_FEATURE, &disable_cookies, sizeof(disable_cookies));

    if (header_lines && *header_lines) {
        const char *p = header_lines;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            while (llen > 0 && p[llen - 1] == '\r') llen--;
            if (llen > 0) {
                char *h = (char *)malloc(llen + 3);
                if (h) {
                    memcpy(h, p, llen);
                    h[llen] = '\r';
                    h[llen + 1] = '\n';
                    h[llen + 2] = '\0';
                    wchar_t *wh = utf8_to_wide(h);
                    if (wh) {
                        WinHttpAddRequestHeaders(hReq, wh, (DWORD)-1L, WINHTTP_ADDREQ_FLAG_ADD);
                        free(wh);
                    }
                    free(h);
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }

    BOOL ok = WinHttpSendRequest(
        hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
        body_len > 0 ? (LPVOID)body : WINHTTP_NO_REQUEST_DATA,
        (DWORD)body_len, (DWORD)body_len, 0
    );
    if (ok) ok = WinHttpReceiveResponse(hReq, NULL);
    if (!ok) {
        DWORD e = GetLastError();
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        if (e == ERROR_WINHTTP_TIMEOUT) {
            snprintf(err, err_cap, "request timed out after %d ms", timeout_ms);
        } else {
            snprintf(err, err_cap, "WinHTTP request failed (%lu)", e);
        }
        return false;
    }

    /* Clear per-hop headers/body, keep cookies across redirects */
    buf_reset(&g_resp.headers);
    buf_reset(&g_resp.body);
    free(g_resp.reason);
    g_resp.reason = kr_strdup("");

    DWORD status = 0, status_sz = sizeof(status);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX);
    g_resp.status = (int64_t)status;

    DWORD rsz = 0;
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_TEXT, WINHTTP_HEADER_NAME_BY_INDEX, NULL, &rsz, WINHTTP_NO_HEADER_INDEX);
    if (rsz > 0) {
        wchar_t *wr = (wchar_t *)malloc(rsz);
        if (wr && WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_TEXT, WINHTTP_HEADER_NAME_BY_INDEX, wr, &rsz, WINHTTP_NO_HEADER_INDEX)) {
            free(g_resp.reason);
            g_resp.reason = wide_to_utf8(wr);
        }
        free(wr);
    }

    bool is_chunked = false;
    long long content_length = -1;

    DWORD hsz = 0;
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, NULL, &hsz, WINHTTP_NO_HEADER_INDEX);
    if (hsz > 0) {
        wchar_t *wh = (wchar_t *)malloc(hsz);
        if (wh && WinHttpQueryHeaders(hReq, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, wh, &hsz, WINHTTP_NO_HEADER_INDEX)) {
            char *uh = wide_to_utf8(wh);
            char *line = uh;
            bool first = true;
            while (line && *line) {
                char *nl = strchr(line, '\n');
                if (nl) *nl = '\0';
                kr_trim(line);
                if (first) {
                    first = false;
                } else if (*line) {
                    char *colon = strchr(line, ':');
                    if (colon) {
                        *colon = '\0';
                        char *k = line;
                        char *v = colon + 1;
                        kr_trim(k);
                        kr_trim(v);
                        buf_append_str(&g_resp.headers, k);
                        buf_append_str(&g_resp.headers, ": ");
                        buf_append_str(&g_resp.headers, v);
                        buf_append_char(&g_resp.headers, '\n');
                        if (kr_stricmp(k, "Transfer-Encoding") == 0 && kr_has_ci(v, "chunked")) {
                            is_chunked = true;
                        } else if (kr_stricmp(k, "Content-Length") == 0) {
                            long long cl = -1;
                            if (parse_content_length(v, &cl)) content_length = cl;
                        } else if (kr_stricmp(k, "Location") == 0 && location_cap > 0) {
                            strncpy(location_out, v, location_cap - 1);
                            location_out[location_cap - 1] = '\0';
                        } else if (kr_stricmp(k, "Set-Cookie") == 0) {
                            collect_cookie_line(&g_resp.cookies, &g_resp.cookies_scoped, u->host, v);
                        }
                    }
                }
                if (!nl) break;
                line = nl + 1;
            }
            free(uh);
        }
        free(wh);
    }

    free(g_resp.final_url);
    g_resp.final_url = kr_strdup(url);

    bool no_body = (kr_stricmp(method, "HEAD") == 0) ||
                   g_resp.status == 204 || g_resp.status == 304 ||
                   (g_resp.status >= 100 && g_resp.status < 200);
    if (!no_body) {
        for (;;) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(hReq, &avail)) {
                DWORD e = GetLastError();
                WinHttpCloseHandle(hReq);
                WinHttpCloseHandle(hConn);
                WinHttpCloseHandle(hSession);
                if (e == ERROR_WINHTTP_TIMEOUT) {
                    snprintf(err, err_cap, "request timed out after %d ms", timeout_ms);
                } else {
                    snprintf(err, err_cap, "WinHTTP query data failed (%lu)", e);
                }
                return false;
            }
            if (avail == 0) break;
            uint8_t *chunk = (uint8_t *)malloc(avail);
            if (!chunk) {
                WinHttpCloseHandle(hReq);
                WinHttpCloseHandle(hConn);
                WinHttpCloseHandle(hSession);
                snprintf(err, err_cap, "out of memory reading response");
                return false;
            }
            DWORD got = 0;
            if (!WinHttpReadData(hReq, chunk, avail, &got)) {
                DWORD e = GetLastError();
                free(chunk);
                WinHttpCloseHandle(hReq);
                WinHttpCloseHandle(hConn);
                WinHttpCloseHandle(hSession);
                if (e == ERROR_WINHTTP_TIMEOUT) {
                    snprintf(err, err_cap, "request timed out after %d ms", timeout_ms);
                } else {
                    snprintf(err, err_cap, "WinHTTP read failed (%lu)", e);
                }
                return false;
            }
            if (got > 0 && !buf_append(&g_resp.body, chunk, got)) {
                free(chunk);
                WinHttpCloseHandle(hReq);
                WinHttpCloseHandle(hConn);
                WinHttpCloseHandle(hSession);
                snprintf(err, err_cap, "out of memory reading response");
                return false;
            }
            free(chunk);
            if (got == 0) break;
        }
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSession);

    if (!no_body && !is_chunked && content_length >= 0 && g_resp.body.len < (size_t)content_length) {
        snprintf(err, err_cap, "incomplete response: received %zu of %lld bytes", g_resp.body.len, content_length);
        return false;
    }
    return true;
}

#endif

/* ---------------- Public Kurz C entry points ---------------- */

static const char *req_send_loop(
    const char *method,
    const char *url,
    const char *header_lines,
    uint8_t *body,
    int64_t body_len,
    int64_t timeout_ms,
    bool follow_redirects,
    int64_t max_redirects,
    bool force_platform_http
) {
    static char err[512];
    err[0] = '\0';
    resp_reset();

    if (!method || !*method) return "HTTP method cannot be empty";
    if (!url || !*url) return "URL cannot be empty";
    if (kr_has_ctl_or_space(method)) return "HTTP method cannot contain spaces or control characters";
    if (kr_has_crlf(url)) return "URL cannot contain CR or LF characters";

    int tmo = timeout_ms > 0 ? (int)timeout_ms : 30000;
    int max_r = max_redirects >= 0 ? (int)max_redirects : 10;
    double start = kr_now_ms();
    double deadline = start + (double)tmo;

    char cur_url[4608];
    if (strlen(url) >= sizeof(cur_url)) return "URL too long";
    strcpy(cur_url, url);

    char cur_method[32];
    size_t mlen = strlen(method);
    if (mlen >= sizeof(cur_method)) return "HTTP method too long";
    for (size_t i = 0; i < mlen; i++) cur_method[i] = (char)toupper((unsigned char)method[i]);
    cur_method[mlen] = '\0';

    Buf cur_headers;
    buf_init(&cur_headers);
    if (header_lines && *header_lines) {
        buf_append_str(&cur_headers, header_lines);
    }

    const uint8_t *cur_body = body;
    size_t cur_body_len = (body_len > 0) ? (size_t)body_len : 0;

    for (int hop = 0; hop <= max_r; hop++) {
        double rem = deadline - kr_now_ms();
        if (rem <= 0) {
            buf_free(&cur_headers);
            g_resp.elapsed_ms = kr_now_ms() - start;
            snprintf(err, sizeof(err), "request timed out after %d ms", tmo);
            return err;
        }
        int rem_ms = (int)rem;
        if (rem_ms < 1) rem_ms = 1;

        ParsedUrl u;
        if (!parse_url(cur_url, &u, err, sizeof(err))) {
            buf_free(&cur_headers);
            g_resp.elapsed_ms = kr_now_ms() - start;
            return err;
        }
        free(g_resp.final_url);
        g_resp.final_url = kr_strdup(cur_url);

        const char *hdr_arg = cur_headers.data ? (const char *)cur_headers.data : "";
        char location[4608];
        location[0] = '\0';

        bool ok = false;
        bool is_https = strcmp(u.scheme, "https") == 0;
        if (is_https || force_platform_http) {
#ifdef _WIN32
            ok = winhttp_request_once(cur_method, &u, cur_url, hdr_arg, cur_body, cur_body_len,
                                      rem_ms, is_https, location, sizeof(location), err, sizeof(err));
#else
            ok = curl_request_once(cur_method, &u, cur_url, hdr_arg, cur_body, cur_body_len,
                                   rem_ms, location, sizeof(location), err, sizeof(err));
#endif
        } else {
            ok = http1_request_once(cur_method, &u, hdr_arg, cur_body, cur_body_len,
                                    rem_ms, location, sizeof(location), err, sizeof(err));
        }

        if (!ok) {
            buf_free(&cur_headers);
            g_resp.elapsed_ms = kr_now_ms() - start;
            return err;
        }

        bool is_redir = (g_resp.status == 301 || g_resp.status == 302 || g_resp.status == 303 ||
                         g_resp.status == 307 || g_resp.status == 308);
        if (!follow_redirects || !is_redir || location[0] == '\0') {
            buf_free(&cur_headers);
            g_resp.elapsed_ms = kr_now_ms() - start;
            return "";
        }

        if (hop == max_r) {
            buf_free(&cur_headers);
            g_resp.elapsed_ms = kr_now_ms() - start;
            snprintf(err, sizeof(err), "exceeded maximum redirects (%d)", max_r);
            return err;
        }

        char next_url[4608];
        if (!resolve_redirect_url(&u, location, next_url, sizeof(next_url)) || kr_has_crlf(next_url)) {
            buf_free(&cur_headers);
            g_resp.elapsed_ms = kr_now_ms() - start;
            snprintf(err, sizeof(err), "invalid redirect location: %s", location);
            return err;
        }

        ParsedUrl next_u;
        if (!parse_url(next_url, &next_u, err, sizeof(err))) {
            buf_free(&cur_headers);
            g_resp.elapsed_ms = kr_now_ms() - start;
            return err;
        }

        bool cross_origin = !same_origin(&u, &next_u);
        bool downgrade_to_get = (g_resp.status == 303 && strcmp(cur_method, "GET") != 0 && strcmp(cur_method, "HEAD") != 0) ||
                                ((g_resp.status == 301 || g_resp.status == 302) && strcmp(cur_method, "POST") == 0);

        /* Strip credentials/cookies on cross-origin redirects and body headers on POST->GET */
        if (cross_origin || downgrade_to_get) {
            Buf stripped;
            buf_init(&stripped);
            strip_request_headers(hdr_arg, &stripped, cross_origin, downgrade_to_get);
            buf_free(&cur_headers);
            cur_headers = stripped;
        }

        strcpy(cur_url, next_url);

        if (downgrade_to_get) {
            strcpy(cur_method, "GET");
            cur_body = NULL;
            cur_body_len = 0;
        }
    }

    buf_free(&cur_headers);
    g_resp.elapsed_ms = kr_now_ms() - start;
    return "";
}

const char *kurz_req_send(
    const char *method,
    const char *url,
    const char *header_lines,
    uint8_t *body,
    int64_t body_len,
    int64_t timeout_ms,
    bool follow_redirects,
    int64_t max_redirects
) {
    return req_send_loop(method, url, header_lines, body, body_len, timeout_ms, follow_redirects, max_redirects, false);
}

const char *kurz_req_test_platform_send(
    const char *method,
    const char *url,
    const char *header_lines,
    int64_t timeout_ms,
    bool follow_redirects,
    int64_t max_redirects
) {
    return req_send_loop(method, url, header_lines, NULL, 0, timeout_ms, follow_redirects, max_redirects, true);
}

int64_t kurz_req_status(void) { return g_resp.status; }
const char *kurz_req_reason(void) { return g_resp.reason ? g_resp.reason : ""; }
const char *kurz_req_url(void) { return g_resp.final_url ? g_resp.final_url : ""; }
const char *kurz_req_headers(void) { return g_resp.headers.data ? (const char *)g_resp.headers.data : ""; }
const char *kurz_req_cookies(void) { return g_resp.cookies.data ? (const char *)g_resp.cookies.data : ""; }
const char *kurz_req_cookies_scoped(void) { return g_resp.cookies_scoped.data ? (const char *)g_resp.cookies_scoped.data : ""; }
const char *kurz_req_body_text(void) { return g_resp.body.data ? (const char *)g_resp.body.data : ""; }
int64_t kurz_req_body_len(void) { return (int64_t)g_resp.body.len; }
double kurz_req_elapsed_ms(void) { return g_resp.elapsed_ms; }

void kurz_req_release_body(void) {
    buf_free(&g_resp.body);
}

int64_t kurz_req_body_copy(uint8_t *out, int64_t count) {
    if (!out || count <= 0 || !g_resp.body.data || g_resp.body.len == 0) return 0;
    size_t n = g_resp.body.len;
    if ((size_t)count < n) n = (size_t)count;
    memcpy(out, g_resp.body.data, n);
    return (int64_t)n;
}

const char *kurz_req_save_body(const char *path) {
    static char err[512];
    if (!path || !*path) return "file path cannot be empty";
    FILE *f = fopen(path, "wb");
    if (!f) {
        snprintf(err, sizeof(err), "cannot open file for writing: %s", path);
        return err;
    }
    if (g_resp.body.len > 0 && g_resp.body.data) {
        size_t w = fwrite(g_resp.body.data, 1, g_resp.body.len, f);
        if (w != g_resp.body.len) {
            fclose(f);
            snprintf(err, sizeof(err), "failed to write full file: %s", path);
            return err;
        }
    }
    fclose(f);
    return "";
}

/* ---------------- Multipart/form-data builder ---------------- */

void kurz_req_multipart_begin(const char *boundary) {
    buf_reset(&g_multipart);
    free(g_multipart_boundary);
    g_multipart_boundary = kr_strdup(boundary ? boundary : "----KurzRequestsBoundary");
}

static void buf_append_safe_quoted(Buf *b, const char *s) {
    if (!s) return;
    for (const char *p = s; *p; p++) {
        if (*p == '\r' || *p == '\n' || *p == '"') buf_append_char(b, '_');
        else buf_append_char(b, *p);
    }
}

void kurz_req_multipart_field(const char *name, const char *value) {
    if (!g_multipart_boundary) kurz_req_multipart_begin("----KurzRequestsBoundary");
    buf_append_str(&g_multipart, "--");
    buf_append_str(&g_multipart, g_multipart_boundary);
    buf_append_str(&g_multipart, "\r\nContent-Disposition: form-data; name=\"");
    buf_append_safe_quoted(&g_multipart, name ? name : "");
    buf_append_str(&g_multipart, "\"\r\n\r\n");
    buf_append_str(&g_multipart, value ? value : "");
    buf_append_str(&g_multipart, "\r\n");
}

const char *kurz_req_multipart_file(const char *field, const char *filename, const char *content_type, const char *path) {
    static char err[512];
    if (!g_multipart_boundary) kurz_req_multipart_begin("----KurzRequestsBoundary");
    if (kr_has_crlf(content_type)) return "content_type cannot contain CR or LF characters";
    FILE *f = fopen(path, "rb");
    if (!f) {
        snprintf(err, sizeof(err), "cannot open file for upload: %s", path);
        return err;
    }
    buf_append_str(&g_multipart, "--");
    buf_append_str(&g_multipart, g_multipart_boundary);
    buf_append_str(&g_multipart, "\r\nContent-Disposition: form-data; name=\"");
    buf_append_safe_quoted(&g_multipart, field ? field : "file");
    buf_append_str(&g_multipart, "\"; filename=\"");
    buf_append_safe_quoted(&g_multipart, filename ? filename : "file");
    buf_append_str(&g_multipart, "\"\r\nContent-Type: ");
    buf_append_str(&g_multipart, (content_type && *content_type) ? content_type : "application/octet-stream");
    buf_append_str(&g_multipart, "\r\n\r\n");

    uint8_t tmp[8192];
    size_t n;
    while ((n = fread(tmp, 1, sizeof(tmp), f)) > 0) {
        if (!buf_append(&g_multipart, tmp, n)) {
            fclose(f);
            return "out of memory reading upload file";
        }
    }
    fclose(f);
    buf_append_str(&g_multipart, "\r\n");
    return "";
}

void kurz_req_multipart_finish(void) {
    if (!g_multipart_boundary) return;
    buf_append_str(&g_multipart, "--");
    buf_append_str(&g_multipart, g_multipart_boundary);
    buf_append_str(&g_multipart, "--\r\n");
}

const char *kurz_req_multipart_send(
    const char *method,
    const char *url,
    const char *header_lines,
    int64_t timeout_ms,
    bool follow_redirects,
    int64_t max_redirects
) {
    return kurz_req_send(method, url, header_lines, g_multipart.data, (int64_t)g_multipart.len,
                         timeout_ms, follow_redirects, max_redirects);
}

/* ---------------- Embedded loopback HTTP test server ---------------- */

static kr_sock_t g_srv_sock = KR_INVALID_SOCK;
static volatile bool g_srv_running = false;
static int g_srv_port = 0;
static char g_srv_last_method[32];
static char g_srv_last_path[2048];
static char g_srv_last_headers[8192];
static char g_srv_last_body[16384];

#ifdef _WIN32
static HANDLE g_srv_thread = NULL;
#else
static pthread_t g_srv_thread;
#endif

static void srv_send_raw(kr_sock_t c, const char *status, const char *extra_hdrs, const void *body, size_t body_len) {
    Buf r;
    buf_init(&r);
    buf_append_str(&r, "HTTP/1.1 ");
    buf_append_str(&r, status);
    buf_append_str(&r, "\r\nConnection: close\r\n");
    if (extra_hdrs && *extra_hdrs) buf_append_str(&r, extra_hdrs);
    char cl[64];
    snprintf(cl, sizeof(cl), "Content-Length: %zu\r\n\r\n", body_len);
    buf_append_str(&r, cl);
    if (body && body_len > 0) buf_append(&r, body, body_len);
    send_all(c, r.data, r.len);
    buf_free(&r);
}

static void srv_handle_client(kr_sock_t c) {
    Buf req;
    buf_init(&req);
    uint8_t tmp[4096];
    size_t hdr_end_pos = 0;
    long long content_len = 0;

    set_sock_timeouts(c, 5000);
    for (;;) {
#ifdef _WIN32
        int n = recv(c, (char *)tmp, sizeof(tmp), 0);
#else
        ssize_t n = recv(c, tmp, sizeof(tmp), 0);
#endif
        if (n <= 0) break;
        buf_append(&req, tmp, (size_t)n);
        if (hdr_end_pos == 0) {
            for (size_t i = 0; i + 3 < req.len; i++) {
                if (req.data[i] == '\r' && req.data[i + 1] == '\n' && req.data[i + 2] == '\r' && req.data[i + 3] == '\n') {
                    hdr_end_pos = i + 4;
                    const char *cl = (const char *)req.data;
                    while (cl < (const char *)req.data + i) {
                        if (kr_strnicmp(cl, "content-length:", 15) == 0) {
                            content_len = atoll(cl + 15);
                            break;
                        }
                        const char *nl = strchr(cl, '\n');
                        if (!nl) break;
                        cl = nl + 1;
                    }
                    break;
                }
            }
        }
        if (hdr_end_pos > 0 && req.len >= hdr_end_pos + (size_t)content_len) break;
    }

    if (hdr_end_pos == 0) {
        buf_free(&req);
        kr_close_sock(c);
        return;
    }

    size_t hlen = hdr_end_pos - 4;
    char *hdrs = (char *)malloc(hlen + 1);
    memcpy(hdrs, req.data, hlen);
    hdrs[hlen] = '\0';

    const uint8_t *bptr = req.data + hdr_end_pos;
    size_t blen = req.len - hdr_end_pos;
    if (blen >= sizeof(g_srv_last_body)) blen = sizeof(g_srv_last_body) - 1;
    memcpy(g_srv_last_body, bptr, blen);
    g_srv_last_body[blen] = '\0';

    g_srv_last_method[0] = '\0';
    g_srv_last_path[0] = '\0';
    g_srv_last_headers[0] = '\0';

    char *line = hdrs;
    bool first = true;
    size_t ho = 0;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        kr_trim(line);
        if (first) {
            first = false;
            sscanf(line, "%31s %2047s", g_srv_last_method, g_srv_last_path);
        } else if (*line && ho + strlen(line) + 2 < sizeof(g_srv_last_headers)) {
            ho += (size_t)snprintf(g_srv_last_headers + ho, sizeof(g_srv_last_headers) - ho, "%s\n", line);
        }
        if (!nl) break;
        line = nl + 1;
    }
    free(hdrs);

    /* Strip query string for route matching */
    char route[2048];
    strncpy(route, g_srv_last_path, sizeof(route) - 1);
    route[sizeof(route) - 1] = '\0';
    char *q = strchr(route, '?');
    if (q) *q = '\0';

    if (strcmp(route, "/ping") == 0) {
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\n", "pong", 4);
    } else if (strcmp(route, "/echo") == 0) {
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\nX-Echo-Method: yes\r\n", g_srv_last_body, strlen(g_srv_last_body));
    } else if (strcmp(route, "/json") == 0) {
        const char *j = "{\"ok\":true,\"name\":\"kurz\"}";
        srv_send_raw(c, "200 OK", "Content-Type: application/json; charset=utf-8\r\n", j, strlen(j));
    } else if (strncmp(route, "/status/", 8) == 0) {
        int code = atoi(route + 8);
        char st[64];
        snprintf(st, sizeof(st), "%d Status", code);
        srv_send_raw(c, st, "Content-Type: text/plain\r\n", st, strlen(st));
    } else if (strncmp(route, "/redirect/", 10) == 0) {
        int n = atoi(route + 10);
        char loc[128];
        if (n > 1) snprintf(loc, sizeof(loc), "Location: /redirect/%d\r\n", n - 1);
        else snprintf(loc, sizeof(loc), "Location: /final\r\n");
        srv_send_raw(c, "302 Found", loc, "", 0);
    } else if (strcmp(route, "/redirect307") == 0) {
        srv_send_raw(c, "307 Temporary Redirect", "Location: /echo\r\n", "", 0);
    } else if (strcmp(route, "/final") == 0) {
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\n", "arrived", 7);
    } else if (strcmp(route, "/chunked") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                           "5\r\nhello\r\n1\r\n \r\n7\r\nchunked\r\n0\r\n\r\n";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strcmp(route, "/cookies/set") == 0) {
        srv_send_raw(c, "200 OK",
                     "Content-Type: text/plain\r\nSet-Cookie: session=abc123; Path=/; HttpOnly\r\nSet-Cookie: theme=dark; Path=/\r\n",
                     "cookies set", 11);
    } else if (strcmp(route, "/cookies/get") == 0) {
        const char *val = "";
        const char *p = g_srv_last_headers;
        char found[1024] = "";
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t l = nl ? (size_t)(nl - p) : strlen(p);
            if (kr_strnicmp(p, "cookie:", 7) == 0) {
                size_t cp = l - 7;
                if (cp >= sizeof(found)) cp = sizeof(found) - 1;
                memcpy(found, p + 7, cp);
                found[cp] = '\0';
                kr_trim(found);
                val = found;
                break;
            }
            if (!nl) break;
            p = nl + 1;
        }
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\n", val, strlen(val));
    } else if (strcmp(route, "/auth") == 0) {
        char found[1024] = "";
        const char *p = g_srv_last_headers;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t l = nl ? (size_t)(nl - p) : strlen(p);
            if (kr_strnicmp(p, "authorization:", 14) == 0) {
                size_t cp = l - 14;
                if (cp >= sizeof(found)) cp = sizeof(found) - 1;
                memcpy(found, p + 14, cp);
                found[cp] = '\0';
                kr_trim(found);
                break;
            }
            if (!nl) break;
            p = nl + 1;
        }
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\n", found, strlen(found));
    } else if (strcmp(route, "/binary") == 0) {
        uint8_t data[256];
        for (int i = 0; i < 256; i++) data[i] = (uint8_t)i;
        srv_send_raw(c, "200 OK", "Content-Type: application/octet-stream\r\n", data, 256);
    } else if (strcmp(route, "/binary_b") == 0) {
        uint8_t data[256];
        for (int i = 0; i < 256; i++) data[i] = (uint8_t)(255 - i);
        srv_send_raw(c, "200 OK", "Content-Type: application/octet-stream\r\n", data, 256);
    } else if (strcmp(route, "/truncated") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhello";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strcmp(route, "/bad_chunked") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n5\r\nhello\r\n";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strcmp(route, "/bad_chunked_fe") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nFFFFFFFFFFFFFFFE\r\nhello\r\n0\r\n\r\n";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strcmp(route, "/bad_chunked_ff") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nFFFFFFFFFFFFFFFF\r\nhello\r\n0\r\n\r\n";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strcmp(route, "/bad_chunked_neg") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n-1\r\nhello\r\n0\r\n\r\n";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strcmp(route, "/bad_chunked_noterm") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strcmp(route, "/chunked_trailer") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strcmp(route, "/large_1m") == 0) {
        const char *hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n";
        send_all(c, (const uint8_t *)hdr, strlen(hdr));
        uint8_t block[65536];
        memset(block, 'A', sizeof(block));
        for (int i = 0; i < 16; i++) {
            if (!send_all(c, block, sizeof(block))) break;
        }
    } else if (strncmp(route, "/redirect_cross_cookie/", 23) == 0) {
        int port = atoi(route + 23);
        char hdrs_buf[320];
        snprintf(hdrs_buf, sizeof(hdrs_buf), "Set-Cookie: from_a=val_a; Path=/\r\nLocation: http://localhost:%d/dump_and_set_b\r\n", port);
        srv_send_raw(c, "302 Found", hdrs_buf, "", 0);
    } else if (strcmp(route, "/dump_and_set_b") == 0) {
        char auth_v[512] = "";
        char cookie_v[512] = "";
        const char *p = g_srv_last_headers;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t l = nl ? (size_t)(nl - p) : strlen(p);
            if (kr_strnicmp(p, "authorization:", 14) == 0) {
                size_t cp = l - 14;
                if (cp >= sizeof(auth_v)) cp = sizeof(auth_v) - 1;
                memcpy(auth_v, p + 14, cp);
                auth_v[cp] = '\0';
                kr_trim(auth_v);
            } else if (kr_strnicmp(p, "cookie:", 7) == 0) {
                size_t cp = l - 7;
                if (cp >= sizeof(cookie_v)) cp = sizeof(cookie_v) - 1;
                memcpy(cookie_v, p + 7, cp);
                cookie_v[cp] = '\0';
                kr_trim(cookie_v);
            }
            if (!nl) break;
            p = nl + 1;
        }
        char body[1100];
        snprintf(body, sizeof(body), "AUTH=%s|COOKIE=%s", auth_v, cookie_v);
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\nSet-Cookie: from_b=val_b; Path=/\r\n", body, strlen(body));
    } else if (strncmp(route, "/redirect_cross/", 16) == 0) {
        int port = atoi(route + 16);
        char loc[256];
        snprintf(loc, sizeof(loc), "Location: http://localhost:%d/dump_sensitive\r\n", port);
        srv_send_raw(c, "302 Found", loc, "", 0);
    } else if (strcmp(route, "/dump_sensitive") == 0) {
        char auth_v[512] = "";
        char cookie_v[512] = "";
        const char *p = g_srv_last_headers;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t l = nl ? (size_t)(nl - p) : strlen(p);
            if (kr_strnicmp(p, "authorization:", 14) == 0) {
                size_t cp = l - 14;
                if (cp >= sizeof(auth_v)) cp = sizeof(auth_v) - 1;
                memcpy(auth_v, p + 14, cp);
                auth_v[cp] = '\0';
                kr_trim(auth_v);
            } else if (kr_strnicmp(p, "cookie:", 7) == 0) {
                size_t cp = l - 7;
                if (cp >= sizeof(cookie_v)) cp = sizeof(cookie_v) - 1;
                memcpy(cookie_v, p + 7, cp);
                cookie_v[cp] = '\0';
                kr_trim(cookie_v);
            }
            if (!nl) break;
            p = nl + 1;
        }
        char body[1100];
        snprintf(body, sizeof(body), "AUTH=%s|COOKIE=%s", auth_v, cookie_v);
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\n", body, strlen(body));
    } else if (strcmp(route, "/headers") == 0) {
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\nX-Custom-Header: KurzRocks\r\n", "ok", 2);
    } else if (strcmp(route, "/head") == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 42\r\nConnection: close\r\n\r\n";
        send_all(c, (const uint8_t *)resp, strlen(resp));
    } else if (strncmp(route, "/slow/", 6) == 0) {
        int ms = atoi(route + 6);
        if (ms > 0 && ms <= 5000) kr_sleep_ms(ms);
        srv_send_raw(c, "200 OK", "Content-Type: text/plain\r\n", "done", 4);
    } else {
        srv_send_raw(c, "404 Not Found", "Content-Type: text/plain\r\n", "not found", 9);
    }

    buf_free(&req);
    kr_close_sock(c);
}

#ifdef _WIN32
static DWORD WINAPI srv_loop(LPVOID arg) {
    (void)arg;
#else
static void *srv_loop(void *arg) {
    (void)arg;
#endif
    while (g_srv_running) {
        kr_sock_t srv = g_srv_sock;
        if (srv == KR_INVALID_SOCK) break;
#ifdef _WIN32
        fd_set rset;
        FD_ZERO(&rset);
        FD_SET(srv, &rset);
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
        int ready = select(0, &rset, NULL, NULL, &tv);
        if (ready <= 0) continue;
#else
        struct pollfd pfd;
        pfd.fd = srv;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int ready = poll(&pfd, 1, 50);
        if (ready <= 0) continue;
#endif
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        kr_sock_t c = accept(srv, (struct sockaddr *)&cli, &clen);
        if (c == KR_INVALID_SOCK) {
            if (!g_srv_running) break;
            continue;
        }
        srv_handle_client(c);
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

int64_t kurz_req_test_start(void) {
    if (g_srv_running) return g_srv_port;
    kr_sock_init();
    g_srv_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (g_srv_sock == KR_INVALID_SOCK) return -1;
    int yes = 1;
    setsockopt(g_srv_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl((uint32_t)0x7f000001U);
    addr.sin_port = 0;

    if (bind(g_srv_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(g_srv_sock, 16) != 0) {
        kr_close_sock(g_srv_sock);
        g_srv_sock = KR_INVALID_SOCK;
        return -1;
    }

    socklen_t alen = sizeof(addr);
    getsockname(g_srv_sock, (struct sockaddr *)&addr, &alen);
    g_srv_port = ntohs(addr.sin_port);
    g_srv_running = true;

#ifdef _WIN32
    g_srv_thread = CreateThread(NULL, 0, srv_loop, NULL, 0, NULL);
    if (!g_srv_thread) {
        g_srv_running = false;
        kr_close_sock(g_srv_sock);
        g_srv_sock = KR_INVALID_SOCK;
        return -1;
    }
#else
    pthread_create(&g_srv_thread, NULL, srv_loop, NULL);
#endif
    return g_srv_port;
}

void kurz_req_test_stop(void) {
    if (!g_srv_running) return;
    g_srv_running = false;
    kr_sock_t s = g_srv_sock;
    g_srv_sock = KR_INVALID_SOCK;
    if (s != KR_INVALID_SOCK) {
        kr_close_sock(s);
    }
#ifdef _WIN32
    if (g_srv_thread) {
        WaitForSingleObject(g_srv_thread, 2000);
        CloseHandle(g_srv_thread);
        g_srv_thread = NULL;
    }
#else
    pthread_join(g_srv_thread, NULL);
#endif
    g_srv_port = 0;
}

const char *kurz_req_test_last_method(void) { return g_srv_last_method; }
const char *kurz_req_test_last_path(void) { return g_srv_last_path; }
const char *kurz_req_test_last_body(void) { return g_srv_last_body; }

const char *kurz_req_test_last_header(const char *name) {
    static char found[2048];
    found[0] = '\0';
    if (!name || !*name) return found;
    size_t nlen = strlen(name);
    const char *p = g_srv_last_headers;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        const char *colon = (const char *)memchr(p, ':', l);
        if (colon) {
            size_t klen = (size_t)(colon - p);
            while (klen > 0 && (p[klen - 1] == ' ' || p[klen - 1] == '\t')) klen--;
            if (klen == nlen && kr_strnicmp(p, name, nlen) == 0) {
                const char *v = colon + 1;
                size_t vlen = l - (size_t)(v - p);
                while (vlen > 0 && (*v == ' ' || *v == '\t')) { v++; vlen--; }
                if (vlen >= sizeof(found)) vlen = sizeof(found) - 1;
                memcpy(found, v, vlen);
                found[vlen] = '\0';
                return found;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return found;
}
