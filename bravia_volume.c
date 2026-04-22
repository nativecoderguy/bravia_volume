/*
 * bravia_volume.c — Sony Bravia Volume Limiter via Google Cast (Pure C)
 *
 * Uses the Cast V2 protocol: TLS on port 8009, hand-rolled protobuf,
 * mDNS discovery for _googlecast._tcp.local with port-8009 fallback scan.
 *
 * One persistent Cast TLS connection per TV.  Volume capped reactively
 * (on incoming RECEIVER_STATUS) and polled as backup.
 *
 * Build: make        (needs: brew install openssl@3)
 *
 * Run:   ./bravia_volume
 *        Web UI: http://<your-mac-ip>:8080
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <signal.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <pthread.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

/* ── tunables ──────────────────────────────────────────────────── */
#define MAX_TVS          16
#define CAST_PORT        8009
#define MDNS_ADDR        "224.0.0.251"
#define MDNS_PORT        5353
#define DEFAULT_LIMIT    15      /* 0-100 */
#define NORMAL_POLL_MS   500
#define FAST_POLL_MS     100
#define FAST_WINDOW_MS   (5 * 60 * 1000)
#define PING_INTERVAL_MS 5000
#define RECONNECT_WAIT_S 10
#define REDISCOVER_S     180
#define CACHE_FILE       "bravia_tvs.txt"
#define WEB_PORT         8080

/* Google Cast namespaces */
#define NS_CONN  "urn:x-cast:com.google.cast.tp.connection"
#define NS_HEART "urn:x-cast:com.google.cast.tp.heartbeat"
#define NS_RECV  "urn:x-cast:com.google.cast.receiver"

/* ── types ─────────────────────────────────────────────────────── */
typedef struct {
    char          ip[64];
    char          name[128];
    int           limit;         /* 0-100 */
    int           volume;        /* 0-100, -1 = unknown */
    unsigned long last_adj_ms;
    pthread_t     tid;
    bool          active;
    bool          tid_valid;
} tv_t;

typedef struct {
    int      fd;
    SSL     *ssl;
} conn_t;

typedef struct {
    char ns[128];
    char payload[8192];
} cast_msg_t;

/* ── globals ───────────────────────────────────────────────────── */
static volatile sig_atomic_t g_running   = 1;
static pthread_mutex_t       g_mu        = PTHREAD_MUTEX_INITIALIZER;
static tv_t                  g_tvs[MAX_TVS];
static int                   g_tv_count  = 0;
static SSL_CTX              *g_ssl_ctx   = NULL;

/* ── utilities ─────────────────────────────────────────────────── */
static void on_sig(int s) { (void)s; g_running = 0; }

static unsigned long ms_now(void) {
    struct timeval tv; gettimeofday(&tv, NULL);
    return (unsigned long)(tv.tv_sec * 1000UL + tv.tv_usec / 1000UL);
}
static void ms_sleep(unsigned ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

/* ── JSON helpers ──────────────────────────────────────────────── */
/* Match "key":"value" literally */
static bool json_has(const char *s, const char *key, const char *val) {
    char pat[128]; snprintf(pat, sizeof(pat), "\"%s\":\"%s\"", key, val);
    return strstr(s, pat) != NULL;
}

/* Extract "level": N.NN from inside a "volume":{…} block */
static float cast_volume_level(const char *s) {
    const char *v = strstr(s, "\"volume\""); if (!v) return -1.f;
    const char *l = strstr(v, "\"level\"");  if (!l) return -1.f;
    l += 7; while (*l == ':' || *l == ' ') l++;
    float f = strtof(l, NULL);
    return (f >= 0.f && f <= 1.f) ? f : -1.f;
}

/* ── Minimal protobuf encoder ──────────────────────────────────── */
static uint8_t *pb_vi(uint8_t *p, uint64_t v) {
    while (v > 0x7f) { *p++ = (v & 0x7f) | 0x80; v >>= 7; }
    *p++ = (uint8_t)v; return p;
}
static uint8_t *pb_tag(uint8_t *p, int f, int wt) {
    return pb_vi(p, ((uint64_t)f << 3) | wt);
}
static uint8_t *pb_str(uint8_t *p, int f, const char *s) {
    size_t n = strlen(s);
    p = pb_tag(p, f, 2); p = pb_vi(p, n);
    memcpy(p, s, n); return p + n;
}
static uint8_t *pb_i32(uint8_t *p, int f, int32_t v) {
    p = pb_tag(p, f, 0); return pb_vi(p, (uint64_t)(uint32_t)v);
}

/* Build CastMessage → buf (4-byte BE length prefix + protobuf).
   Returns total bytes or -1 on overflow. */
static int cast_pack(uint8_t *buf, size_t bufsz,
                     const char *src, const char *dst,
                     const char *ns,  const char *payload)
{
    uint8_t *p = buf + 4;
    p = pb_i32(p, 1, 0);        /* protocol_version = 0          */
    p = pb_str(p, 2, src);      /* source_id                      */
    p = pb_str(p, 3, dst);      /* destination_id                 */
    p = pb_str(p, 4, ns);       /* namespace                      */
    p = pb_i32(p, 5, 0);        /* payload_type = STRING          */
    p = pb_str(p, 6, payload);  /* payload_utf8                   */
    if ((size_t)(p - buf) > bufsz) return -1;
    uint32_t ml = (uint32_t)(p - buf - 4);
    buf[0] = ml >> 24; buf[1] = ml >> 16; buf[2] = ml >> 8; buf[3] = ml;
    return (int)(p - buf);
}

/* ── Minimal protobuf decoder ──────────────────────────────────── */
static void cast_unpack(const uint8_t *buf, size_t len, cast_msg_t *out) {
    out->ns[0] = out->payload[0] = 0;
    size_t pos = 0;
    while (pos < len) {
        uint64_t tag = 0; int sh = 0;
        while (pos < len) {
            uint8_t b = buf[pos++]; tag |= (uint64_t)(b & 0x7f) << sh;
            if (!(b & 0x80)) break; sh += 7;
        }
        int field = (int)(tag >> 3), wt = (int)(tag & 7);
        if (wt == 0) { while (pos < len && (buf[pos++] & 0x80)); }
        else if (wt == 2) {
            uint64_t sl = 0; sh = 0;
            while (pos < len) {
                uint8_t b = buf[pos++]; sl |= (uint64_t)(b & 0x7f) << sh;
                if (!(b & 0x80)) break; sh += 7;
            }
            if (field == 4) {                       /* namespace */
                size_t c = sl < sizeof(out->ns) - 1 ? sl : sizeof(out->ns) - 1;
                memcpy(out->ns, buf + pos, c); out->ns[c] = 0;
            } else if (field == 6) {                /* payload_utf8 */
                size_t c = sl < sizeof(out->payload) - 1 ? sl : sizeof(out->payload) - 1;
                memcpy(out->payload, buf + pos, c); out->payload[c] = 0;
            }
            pos += (size_t)sl;
        } else if (wt == 1) { pos += 8; }
          else if (wt == 5) { pos += 4; }
          else break;
    }
}

/* ── TLS / Cast connection ─────────────────────────────────────── */
static void ssl_init(void) {
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_library_init(); SSL_load_error_strings(); OpenSSL_add_all_algorithms();
    g_ssl_ctx = SSL_CTX_new(TLSv1_2_client_method());
#else
    g_ssl_ctx = SSL_CTX_new(TLS_client_method());
#endif
    if (g_ssl_ctx)
        SSL_CTX_set_verify(g_ssl_ctx, SSL_VERIFY_NONE, NULL); /* Cast self-signed cert */
}

static bool conn_open(conn_t *c, const char *ip) {
    memset(c, 0, sizeof(*c)); c->fd = -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd < 0) return false;

    /* Non-blocking connect with 5s timeout */
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(CAST_PORT);
    inet_pton(AF_INET, ip, &a.sin_addr);
    int r = connect(fd, (struct sockaddr *)&a, sizeof(a));
    if (r < 0 && errno == EINPROGRESS) {
        fd_set wfds; FD_ZERO(&wfds); FD_SET(fd, &wfds);
        struct timeval tv = {5, 0};
        if (select(fd + 1, NULL, &wfds, NULL, &tv) <= 0) { close(fd); return false; }
        int err = 0; socklen_t el = sizeof(err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
        if (err) { close(fd); return false; }
    } else if (r < 0) { close(fd); return false; }

    /* Restore blocking + 1s recv/send timeout */
    fcntl(fd, F_SETFL, fl);
    struct timeval sto = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &sto, sizeof(sto));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sto, sizeof(sto));

    /* TLS handshake */
    SSL *ssl = SSL_new(g_ssl_ctx); if (!ssl) { close(fd); return false; }
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) <= 0) { SSL_free(ssl); close(fd); return false; }

    c->fd = fd; c->ssl = ssl;
    return true;
}

static void conn_close(conn_t *c) {
    if (c->ssl) { SSL_shutdown(c->ssl); SSL_free(c->ssl); c->ssl = NULL; }
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
}

/* Send one Cast message */
static bool cast_send(conn_t *c, const char *src, const char *dst,
                      const char *ns, const char *payload)
{
    uint8_t buf[65536];
    int n = cast_pack(buf, sizeof(buf), src, dst, ns, payload);
    if (n < 0) return false;
    return SSL_write(c->ssl, buf, n) == n;
}

/* Receive one Cast message.  Returns true if got a message.
   Returns false on timeout (normal) or real error (caller detects via
   next failed send). */
static bool cast_recv(conn_t *c, cast_msg_t *out) {
    /* Read 4-byte big-endian length header */
    uint8_t hdr[4]; int total = 0;
    while (total < 4) {
        int n = SSL_read(c->ssl, hdr + total, 4 - total);
        if (n <= 0) return false; /* timeout or disconnect */
        total += n;
    }
    uint32_t ml = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16)
                | ((uint32_t)hdr[2] << 8)  |  (uint32_t)hdr[3];
    if (ml == 0 || ml > 65535) return false;

    uint8_t *buf = malloc(ml); if (!buf) return false;
    total = 0;
    while ((uint32_t)total < ml) {
        int n = SSL_read(c->ssl, buf + total, ml - total);
        if (n <= 0) { free(buf); return false; }
        total += n;
    }
    cast_unpack(buf, ml, out);
    free(buf);
    return true;
}

/* ── TV management + IP cache ──────────────────────────────────── */
static void cache_save(void) {
    FILE *f = fopen(CACHE_FILE, "w"); if (!f) return;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_tv_count; i++)
        if (g_tvs[i].active) fprintf(f, "%s\n", g_tvs[i].ip);
    pthread_mutex_unlock(&g_mu);
    fclose(f);
}

static void *tv_thread(void *arg); /* forward */

static bool tv_add(const char *ip) {
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_tv_count; i++)
        if (strcmp(g_tvs[i].ip, ip) == 0) { pthread_mutex_unlock(&g_mu); return false; }
    if (g_tv_count >= MAX_TVS) { pthread_mutex_unlock(&g_mu); return false; }

    tv_t *tv = &g_tvs[g_tv_count++];
    memset(tv, 0, sizeof(*tv));
    strncpy(tv->ip, ip, sizeof(tv->ip) - 1);
    snprintf(tv->name, sizeof(tv->name), "Sony TV @ %s", ip);
    tv->limit  = DEFAULT_LIMIT;
    tv->volume = -1;
    tv->active = true;
    pthread_mutex_unlock(&g_mu);

    printf("[+] TV added: %s — spawning Cast thread\n", ip);
    cache_save();
    pthread_create(&tv->tid, NULL, tv_thread, tv);
    tv->tid_valid = true;
    return true;
}

static void cache_load(void) {
    FILE *f = fopen(CACHE_FILE, "r"); if (!f) return;
    printf("[*] Loading cached TVs from %s\n", CACHE_FILE);
    char line[64];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (line[0]) { printf("[*]   cached: %s\n", line); tv_add(line); }
    }
    fclose(f);
}

/* ── TV Cast control thread (one per TV) ───────────────────────── */
static void *tv_thread(void *arg) {
    tv_t *tv = (tv_t *)arg;
    int req_id = 1;

    while (g_running && tv->active) {
        printf("[*] %s: connecting on Cast port %d ...\n", tv->ip, CAST_PORT);
        conn_t c;
        if (!conn_open(&c, tv->ip)) {
            printf("[!] %s: connection failed — retry in %ds\n",
                   tv->ip, RECONNECT_WAIT_S);
            for (int i = 0; i < RECONNECT_WAIT_S && g_running; i++) sleep(1);
            continue;
        }
        printf("[+] %s: Cast connected (TLS OK)\n", tv->ip);

        /* Establish Cast session */
        cast_send(&c, "sender-0", "receiver-0", NS_CONN,
                  "{\"type\":\"CONNECT\",\"userAgent\":\"BraviaVolumeLimiter/1.0\"}");
        {
            char gs[80];
            snprintf(gs, sizeof(gs), "{\"type\":\"GET_STATUS\",\"requestId\":%d}", req_id++);
            cast_send(&c, "sender-0", "receiver-0", NS_RECV, gs);
        }

        unsigned long last_ping   = ms_now();
        unsigned long last_status = ms_now();
        unsigned long last_adj    = tv->last_adj_ms; /* inherit from before reconnect */
        bool healthy = true;

        while (g_running && tv->active && healthy) {
            bool fast = last_adj && (ms_now() - last_adj < FAST_WINDOW_MS);

            /* ── receive (1s timeout via SO_RCVTIMEO) ── */
            cast_msg_t msg = {0};
            if (cast_recv(&c, &msg) && msg.payload[0]) {

                /* Respond to heartbeat PING */
                if (strcmp(msg.ns, NS_HEART) == 0 &&
                    json_has(msg.payload, "type", "PING"))
                {
                    if (!cast_send(&c, "sender-0", "receiver-0",
                                   NS_HEART, "{\"type\":\"PONG\"}"))
                        { healthy = false; break; }
                }

                /* Process RECEIVER_STATUS */
                if (strcmp(msg.ns, NS_RECV) == 0 &&
                    json_has(msg.payload, "type", "RECEIVER_STATUS"))
                {
                    float level = cast_volume_level(msg.payload);
                    if (level >= 0.f) {
                        int vol = (int)(level * 100.f + 0.5f);

                        pthread_mutex_lock(&g_mu);
                        tv->volume = vol;
                        int limit  = tv->limit;
                        pthread_mutex_unlock(&g_mu);

                        printf("[V] %s (%s) vol=%d limit=%d%s\n",
                               tv->ip, tv->name, vol, limit,
                               fast ? " [FAST]" : "");

                        if (vol > limit) {
                            printf("[!] %s: vol %d > limit %d — capping\n",
                                   tv->ip, vol, limit);
                            char sv[128];
                            snprintf(sv, sizeof(sv),
                                "{\"type\":\"SET_VOLUME\",\"requestId\":%d,"
                                "\"volume\":{\"level\":%.4f}}",
                                req_id++, limit / 100.0);
                            if (!cast_send(&c, "sender-0", "receiver-0", NS_RECV, sv))
                                { healthy = false; break; }
                            last_adj = ms_now();
                            pthread_mutex_lock(&g_mu);
                            tv->last_adj_ms = last_adj;
                            pthread_mutex_unlock(&g_mu);
                        }
                    }
                }

                /* Device-initiated CLOSE → reconnect */
                if (json_has(msg.payload, "type", "CLOSE"))
                    { healthy = false; break; }
            }

            /* ── periodic PING ── */
            if (ms_now() - last_ping > PING_INTERVAL_MS) {
                if (!cast_send(&c, "sender-0", "receiver-0",
                               NS_HEART, "{\"type\":\"PING\"}"))
                    { healthy = false; break; }
                last_ping = ms_now();
            }

            /* ── periodic GET_STATUS poll (backup to events) ── */
            unsigned long poll_ms = fast ? FAST_POLL_MS : NORMAL_POLL_MS;
            if (ms_now() - last_status > poll_ms) {
                char gs[80];
                snprintf(gs, sizeof(gs),
                    "{\"type\":\"GET_STATUS\",\"requestId\":%d}", req_id++);
                if (!cast_send(&c, "sender-0", "receiver-0", NS_RECV, gs))
                    { healthy = false; break; }
                last_status = ms_now();
            }
        }

        conn_close(&c);
        printf("[*] %s: disconnected — reconnecting in 5s\n", tv->ip);
        for (int i = 0; i < 5 && g_running; i++) sleep(1);
    }
    return NULL;
}

/* ── mDNS discovery ────────────────────────────────────────────── */
static int mdns_build_query(uint8_t *buf, size_t bufsz) {
    if (bufsz < 48) return -1;
    memset(buf, 0, 12); buf[5] = 1;  /* QDCOUNT = 1 */
    uint8_t *p = buf + 12;
#define WL(s) do { size_t _n=strlen(s); *p++=(uint8_t)_n; memcpy(p,s,_n); p+=_n; } while(0)
    WL("_googlecast"); WL("_tcp"); WL("local"); *p++ = 0;
#undef WL
    *p++ = 0; *p++ = 12; /* QTYPE PTR */
    *p++ = 0; *p++ = 1;  /* QCLASS IN */
    return (int)(p - buf);
}

static void mdns_discover(void) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0); if (sock < 0) return;
    int yes = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes));

    struct sockaddr_in local = {0};
    local.sin_family      = AF_INET;
    local.sin_addr.s_addr = INADDR_ANY;
    local.sin_port        = htons(MDNS_PORT);
    bool b5353 = (bind(sock, (struct sockaddr *)&local, sizeof(local)) == 0);
    if (!b5353) {
        local.sin_port = 0; /* fallback to ephemeral port */
        bind(sock, (struct sockaddr *)&local, sizeof(local));
    }

    if (b5353) {
        struct ip_mreq mr = {0};
        inet_pton(AF_INET, MDNS_ADDR, &mr.imr_multiaddr);
        mr.imr_interface.s_addr = INADDR_ANY;
        setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof(mr));
    }

    int ttl = 4;
    setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

    struct timeval rtv = {6, 500000}; /* 6.5s to collect replies */
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

    /* Build query; if not bound to 5353, set QU bit so device responds unicast */
    uint8_t qbuf[64]; int qlen = mdns_build_query(qbuf, sizeof(qbuf));
    if (!b5353 && qlen > 0) { qbuf[qlen-2] = 0x80; qbuf[qlen-1] = 0x01; }

    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET; dst.sin_port = htons(MDNS_PORT);
    inet_pton(AF_INET, MDNS_ADDR, &dst.sin_addr);

    printf("[*] mDNS: querying _googlecast._tcp.local (5353 bound=%s)...\n",
           b5353 ? "yes" : "no");
    for (int r = 0; r < 3 && g_running; r++) {
        sendto(sock, qbuf, qlen, 0, (struct sockaddr *)&dst, sizeof(dst));
        if (r < 2) ms_sleep(400);
    }

    /* Collect responses — filter to Cast-related packets only */
    uint8_t pkt[4096]; struct sockaddr_in src; socklen_t slen;
    static const uint8_t CAST_LABEL[] =
        { 0x0b,'_','g','o','o','g','l','e','c','a','s','t' };

    while (g_running) {
        slen = sizeof(src);
        ssize_t n = recvfrom(sock, pkt, sizeof(pkt)-1, 0,
                             (struct sockaddr *)&src, &slen);
        if (n <= 0) break; /* timeout */

        /* Skip DNS queries; we want responses (QR bit set) */
        if (n < 12 || (pkt[2] & 0x80) == 0) continue;

        /* Must contain _googlecast label */
        bool is_cast = false;
        for (ssize_t i = 0; i + (ssize_t)sizeof(CAST_LABEL) <= n; i++) {
            if (memcmp(pkt + i, CAST_LABEL, sizeof(CAST_LABEL)) == 0)
                { is_cast = true; break; }
        }
        if (!is_cast) continue;

        char ip[64]; inet_ntop(AF_INET, &src.sin_addr, ip, sizeof(ip));
        if (strncmp(ip, "127.", 4) == 0) continue;

        pthread_mutex_lock(&g_mu);
        bool known = false;
        for (int i = 0; i < g_tv_count; i++)
            if (strcmp(g_tvs[i].ip, ip) == 0) { known = true; break; }
        pthread_mutex_unlock(&g_mu);

        if (!known) {
            printf("[+] mDNS: Cast device at %s\n", ip);
            tv_add(ip);
        }
    }

    if (b5353) {
        struct ip_mreq mr = {0};
        inet_pton(AF_INET, MDNS_ADDR, &mr.imr_multiaddr);
        mr.imr_interface.s_addr = INADDR_ANY;
        setsockopt(sock, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mr, sizeof(mr));
    }
    close(sock);
}

/* ── Port-8009 subnet scan (fallback) ─────────────────────────── */
static bool port8009_open(const char *ip) {
    int s = socket(AF_INET, SOCK_STREAM, 0); if (s < 0) return false;
    int fl = fcntl(s, F_GETFL, 0); fcntl(s, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(CAST_PORT);
    inet_pton(AF_INET, ip, &a.sin_addr);
    int r = connect(s, (struct sockaddr *)&a, sizeof(a));
    bool ok = false;
    if (r == 0) { ok = true; }
    else if (errno == EINPROGRESS) {
        fd_set wfds; FD_ZERO(&wfds); FD_SET(s, &wfds);
        struct timeval tv = {0, 200000}; /* 200ms */
        if (select(s + 1, NULL, &wfds, NULL, &tv) > 0) {
            int err = 0; socklen_t el = sizeof(err);
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el);
            ok = (err == 0);
        }
    }
    close(s); return ok;
}

static bool local_subnet(char *out, size_t olen) {
    struct ifaddrs *ifa; if (getifaddrs(&ifa) < 0) return false;
    bool ok = false;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        char ip[64];
        inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr,
                  ip, sizeof(ip));
        if (strncmp(ip, "127.", 4) == 0) continue;
        char *dot = strrchr(ip, '.'); if (!dot) continue;
        size_t plen = (size_t)(dot - ip); if (plen >= olen) continue;
        memcpy(out, ip, plen); out[plen] = 0; ok = true; break;
    }
    freeifaddrs(ifa); return ok;
}

static void port_scan(void) {
    char subnet[64];
    if (!local_subnet(subnet, sizeof(subnet))) return;
    printf("[*] Port scan %s.1-254:%d ...\n", subnet, CAST_PORT);
    for (int h = 1; h <= 254 && g_running; h++) {
        char ip[64]; snprintf(ip, sizeof(ip), "%s.%d", subnet, h);
        pthread_mutex_lock(&g_mu);
        bool known = false;
        for (int i = 0; i < g_tv_count; i++)
            if (strcmp(g_tvs[i].ip, ip) == 0) { known = true; break; }
        pthread_mutex_unlock(&g_mu);
        if (known) continue;
        if (port8009_open(ip)) {
            printf("[+] Port %d open: %s\n", CAST_PORT, ip);
            tv_add(ip);
        }
    }
    printf("[*] Scan done\n");
}

/* ── Discovery thread ──────────────────────────────────────────── */
static void *discovery_thread(void *arg) {
    (void)arg;
    while (g_running) {
        mdns_discover();
        pthread_mutex_lock(&g_mu); int cnt = g_tv_count; pthread_mutex_unlock(&g_mu);
        if (cnt == 0 && g_running) port_scan(); /* fallback only if mDNS finds nothing */
        for (int i = 0; i < REDISCOVER_S && g_running; i++) sleep(1);
    }
    return NULL;
}

/* ── Embedded web server ────────────────────────────────────────── */
static const char HTML[] =
"<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
"<meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>Bravia Volume Limiter</title><style>"
"*{box-sizing:border-box;margin:0;padding:0}"
"body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
"background:linear-gradient(135deg,#0f0c29 0%,#302b63 50%,#24243e 100%);"
"min-height:100vh;color:#eee;padding:1.5rem}"
"h1{text-align:center;font-size:1.7rem;font-weight:800;margin-bottom:1.6rem;"
"background:linear-gradient(90deg,#12c2e9,#c471ed,#f64f59);"
"-webkit-background-clip:text;-webkit-text-fill-color:transparent}"
".card{background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.13);"
"border-radius:18px;padding:1.4rem;margin-bottom:1.1rem;"
"backdrop-filter:blur(12px);box-shadow:0 4px 30px rgba(0,0,0,.3);"
"transition:transform .15s;}"
".card:hover{transform:translateY(-2px)}"
".tv-name{font-size:1.1rem;font-weight:700;margin-bottom:.25rem}"
".tv-meta{font-size:.8rem;color:#aaa;margin-bottom:1.1rem}"
".row{display:flex;justify-content:space-between;align-items:center;margin-bottom:.45rem}"
"label{font-size:.85rem;font-weight:600;letter-spacing:.03em}"
".val{color:#c471ed;font-weight:800;font-size:1.25rem}"
"input[type=range]{-webkit-appearance:none;width:100%;background:transparent;margin-top:.3rem}"
"input[type=range]::-webkit-slider-runnable-track{"
"height:7px;background:rgba(255,255,255,.15);border-radius:4px}"
"input[type=range]::-webkit-slider-thumb{"
"-webkit-appearance:none;width:24px;height:24px;border-radius:50%;"
"background:linear-gradient(135deg,#c471ed,#f64f59);"
"margin-top:-9px;cursor:pointer;box-shadow:0 0 10px rgba(196,113,237,.5)}"
".empty{text-align:center;margin-top:3rem;color:#888;line-height:1.8}"
".toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%);"
"background:rgba(18,194,233,.92);color:#000;padding:9px 22px;"
"border-radius:999px;font-weight:700;opacity:0;transition:opacity .3s;"
"pointer-events:none;z-index:99}"
"</style></head><body>"
"<h1>&#x1F4FA; Bravia Volume Limiter</h1>"
"<div id='list'><p class='empty'>Discovering Cast devices via mDNS&hellip;<br>"
"Check the terminal for status.</p></div>"
"<div id='toast' class='toast'>Limit saved &#x2713;</div>"
"<script>"
"async function load(){"
"try{"
"const r=await fetch('/api/tvs'),tvs=await r.json();"
"const el=document.getElementById('list');"
"if(!tvs.length){"
"el.innerHTML=\"<p class='empty'>No Cast devices found yet.<br>Check terminal output.</p>\";"
"return;}"
"el.innerHTML='';"
"tvs.forEach(tv=>{"
"const id=tv.ip.replace(/\\./g,'-');"
"const vol=tv.vol>=0?tv.vol+'%':'--';"
"el.innerHTML+=`<div class='card'>"
"<div class='tv-name'>${tv.name}</div>"
"<div class='tv-meta'>${tv.ip} &bull; Current volume: <b>${vol}</b></div>"
"<div class='row'><label>Max Volume</label>"
"<span class='val' id='v${id}'>${tv.limit}</span></div>"
"<input type='range' min='0' max='100' value='${tv.limit}'"
" oninput=\"document.getElementById('v${id}').textContent=this.value\""
" onchange=\"save('${tv.ip}',this.value)\">"
"</div>`;"
"});"
"}catch(e){console.error(e);}"
"}"
"async function save(ip,lim){"
"await fetch('/api/set_limit?ip='+ip+'&limit='+lim,{method:'POST'});"
"const t=document.getElementById('toast');"
"t.style.opacity=1;setTimeout(()=>t.style.opacity=0,2000);"
"}"
"setInterval(load,3000);load();"
"</script></body></html>";

static void *web_thread(void *arg) {
    (void)arg;
    int srv = socket(AF_INET, SOCK_STREAM, 0); if (srv < 0) return NULL;
    int opt = 1; setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = INADDR_ANY;
    sa.sin_port = htons(WEB_PORT);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        listen(srv, 16) < 0) { close(srv); return NULL; }
    printf("[+] Web UI: http://0.0.0.0:%d\n", WEB_PORT);

    while (g_running) {
        struct timeval tv = {1, 0}; fd_set fds;
        FD_ZERO(&fds); FD_SET(srv, &fds);
        if (select(srv + 1, &fds, NULL, NULL, &tv) <= 0) continue;
        int cl = accept(srv, NULL, NULL); if (cl < 0) continue;

        char req[2048] = {0}; read(cl, req, sizeof(req) - 1);

        if (strncmp(req, "GET /api/tvs ", 13) == 0) {
            char body[8192]; int o = sprintf(body, "[");
            pthread_mutex_lock(&g_mu);
            for (int i = 0, first = 1; i < g_tv_count; i++) {
                if (!g_tvs[i].active) continue;
                o += snprintf(body + o, sizeof(body) - o,
                    "%s{\"ip\":\"%s\",\"name\":\"%s\",\"limit\":%d,\"vol\":%d}",
                    first ? "" : ",",
                    g_tvs[i].ip,
                    g_tvs[i].name[0] ? g_tvs[i].name : "Sony TV",
                    g_tvs[i].limit,
                    g_tvs[i].volume);
                first = 0;
            }
            pthread_mutex_unlock(&g_mu);
            o += sprintf(body + o, "]");
            char rsp[8320];
            int rn = snprintf(rsp, sizeof(rsp),
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "Access-Control-Allow-Origin: *\r\n"
                "Connection: close\r\n\r\n%s", body);
            write(cl, rsp, rn);

        } else if (strncmp(req, "POST /api/set_limit?", 20) == 0) {
            char ip[64] = {0}; int lim = -1;
            char *is = strstr(req, "ip=");
            if (is) {
                is += 3; int j = 0;
                while (j < 63 && is[j] && is[j] != '&' && is[j] != ' ')
                    { ip[j] = is[j]; j++; }
                ip[j] = 0;
            }
            char *ls = strstr(req, "limit="); if (ls) lim = atoi(ls + 6);
            if (ip[0] && lim >= 0) {
                pthread_mutex_lock(&g_mu);
                for (int i = 0; i < g_tv_count; i++)
                    if (strcmp(g_tvs[i].ip, ip) == 0) { g_tvs[i].limit = lim; break; }
                pthread_mutex_unlock(&g_mu);
                printf("[*] Limit for %s set to %d\n", ip, lim);
            }
            const char *ok = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nOK";
            write(cl, ok, strlen(ok));

        } else if (strncmp(req, "GET / ", 6) == 0 ||
                   strncmp(req, "GET /index", 10) == 0) {
            char hdr[128];
            int hn = snprintf(hdr, sizeof(hdr),
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                "Connection: close\r\n\r\n");
            write(cl, hdr, hn);
            write(cl, HTML, sizeof(HTML) - 1);

        } else {
            const char *nf = "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n";
            write(cl, nf, strlen(nf));
        }
        close(cl);
    }
    close(srv); return NULL;
}

/* ── main ──────────────────────────────────────────────────────── */
int main(int argc, char *argv[]) {
    (void)argc; (void)argv;

    signal(SIGINT,  on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGPIPE, SIG_IGN); /* ignore broken pipe on SSL_write */

    ssl_init();
    if (!g_ssl_ctx) { fprintf(stderr, "[!] SSL init failed — install openssl@3\n"); return 1; }

    printf("╔══════════════════════════════════════════════╗\n");
    printf("║  Sony Bravia Volume Limiter  (Cast / Pure C) ║\n");
    printf("║  Discovery: mDNS _googlecast._tcp.local      ║\n");
    printf("║  Control  : Cast V2 TLS port %d             ║\n", CAST_PORT);
    printf("║  Web UI   : http://[your-mac-ip]:%d         ║\n", WEB_PORT);
    printf("║  Ctrl+C   : quit                             ║\n");
    printf("╚══════════════════════════════════════════════╝\n\n");

    /* Load cached IPs → spawn Cast threads immediately */
    cache_load();

    pthread_t disc_tid, web_tid;
    pthread_create(&disc_tid, NULL, discovery_thread, NULL);
    pthread_create(&web_tid,  NULL, web_thread,        NULL);

    while (g_running) sleep(1);

    printf("\n[*] Shutting down...\n");
    pthread_join(disc_tid, NULL);
    pthread_join(web_tid,  NULL);
    /* TV threads will exit when g_running=0 via their internal checks */
    if (g_ssl_ctx) SSL_CTX_free(g_ssl_ctx);
    return 0;
}
