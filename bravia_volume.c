/*
 * bravia_volume - Sony Bravia TV Volume Limiter
 *
 * Discovers Sony Bravia TVs via SSDP + subnet scan, polls volume
 * every 32ms, and caps volume at 20 if it exceeds that threshold.
 *
 * Supports both PSK and cookie-based (PIN registration) auth.
 * If PSK fails for write operations, the program will attempt
 * to register with the TV using a PIN displayed on screen.
 *
 * Build:
 *   cc -o bravia_volume bravia_volume.c -lcurl -lpthread
 *
 * Usage:
 *   ./bravia_volume [PSK]
 *
 *   PSK = Pre-Shared Key configured on your TV(s) under
 *         Settings > Network > IP Control > Pre-Shared Key
 *         Default: "0000"
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <ifaddrs.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <curl/curl.h>
#include <pthread.h>
#include <sys/wait.h>

/* ── Configuration ─────────────────────────────────────────── */

#define MAX_TVS              16
#define VOLUME_LIMIT         12
#define POLL_INTERVAL_MS     1000
#define DISPLAY_INTERVAL_MS  1000 /* print status every 1 s */
#define SSDP_MCAST_ADDR     "239.255.255.250"
#define SSDP_PORT            1900
#define SSDP_TIMEOUT_SEC     4
#define SSDP_RETRIES         3
#define DISCOVER_INTERVAL_S  60   /* re-discover every 60 s */
#define HTTP_TIMEOUT_MS      2000
#define PROBE_TIMEOUT_MS     500  /* fast timeout for subnet scan */
#define COOKIE_FILE          "/tmp/bravia_cookies.txt"

/* ── Types ─────────────────────────────────────────────────── */

typedef struct {
    char ip[64];
    char cookie[256];  /* auth cookie from registration */
    bool active;
    bool registered;   /* true if we successfully registered */
    bool psk_works;    /* true if PSK auth works for writes */
} bravia_tv_t;

/* ── Globals ───────────────────────────────────────────────── */

static bravia_tv_t g_tvs[MAX_TVS];
static int         g_tv_count = 0;
static const char *g_psk      = "0000";
static volatile sig_atomic_t g_running = 1;
static pthread_mutex_t g_tv_mutex = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_cast_helper_pid = -1;

/* ── Forward declarations ──────────────────────────────────── */

static void sleep_ms(unsigned int ms);

/* ── Signal handler ────────────────────────────────────────── */

static void on_signal(int sig) {
    (void)sig;
    g_running = 0;
    if (g_cast_helper_pid > 0) {
        kill(g_cast_helper_pid, SIGINT);
    }
}

/* ── CURL write callback (captures response body) ──────────── */

typedef struct {
    char  *data;
    size_t len;
} buf_t;

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t bytes = size * nmemb;
    buf_t *buf = (buf_t *)userdata;
    char *tmp = realloc(buf->data, buf->len + bytes + 1);
    if (!tmp) return 0;
    buf->data = tmp;
    memcpy(buf->data + buf->len, ptr, bytes);
    buf->len += bytes;
    buf->data[buf->len] = '\0';
    return bytes;
}

/* ── CURL header callback (captures Set-Cookie) ────────────── */

typedef struct {
    char cookie[256];
} cookie_capture_t;

static size_t header_cb(char *buffer, size_t size, size_t nitems, void *userdata) {
    size_t bytes = size * nitems;
    cookie_capture_t *cc = (cookie_capture_t *)userdata;
    if (strncasecmp(buffer, "Set-Cookie:", 11) == 0) {
        const char *val = buffer + 11;
        while (*val == ' ') val++;
        /* Copy just the cookie name=value part (up to ; or \r\n) */
        size_t i = 0;
        while (val[i] && val[i] != ';' && val[i] != '\r' && val[i] != '\n' && i < sizeof(cc->cookie) - 1) {
            cc->cookie[i] = val[i];
            i++;
        }
        cc->cookie[i] = '\0';
    }
    return bytes;
}

/* ── Tiny JSON helpers (no dependency) ─────────────────────── */

/* Find "volume":<number> in a JSON string and return the number.
 * Returns -1 on failure. */
static int json_get_volume(const char *json) {
    const char *p = json;
    while ((p = strstr(p, "\"volume\"")) != NULL) {
        p += strlen("\"volume\"");
        /* skip colon and whitespace */
        while (*p == ':' || *p == ' ' || *p == '\t') p++;
        /* value could be a number or a quoted string like "25" */
        if (*p == '"') {
            p++;
            return atoi(p);
        }
        if (*p >= '0' && *p <= '9') {
            return atoi(p);
        }
    }
    return -1;
}

/* ── HTTP helpers using libcurl ────────────────────────────── */

/* POST with PSK authentication */
static buf_t http_post_psk(const char *url, const char *body, long timeout_ms) {
    buf_t resp = { .data = NULL, .len = 0 };
    CURL *curl = curl_easy_init();
    if (!curl) return resp;

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    char psk_hdr[128];
    snprintf(psk_hdr, sizeof(psk_hdr), "X-Auth-PSK: %s", g_psk);
    hdrs = curl_slist_append(hdrs, psk_hdr);

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode rc = curl_easy_perform(curl);
    if (rc != CURLE_OK) {
        free(resp.data);
        resp.data = NULL;
        resp.len  = 0;
    }

    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    return resp;
}

/* POST with cookie-based authentication */
static buf_t http_post_cookie(const char *url, const char *body, const char *cookie, long timeout_ms) {
    buf_t resp = { .data = NULL, .len = 0 };
    CURL *curl = curl_easy_init();
    if (!curl) return resp;

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    if (cookie && cookie[0]) {
        char cookie_hdr[320];
        snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: %s", cookie);
        hdrs = curl_slist_append(hdrs, cookie_hdr);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode rc = curl_easy_perform(curl);
    if (rc != CURLE_OK) {
        free(resp.data);
        resp.data = NULL;
        resp.len  = 0;
    }

    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    return resp;
}

/* ── Registration flow ─────────────────────────────────────── */

/* Register with a Bravia TV using PIN-based auth.
 * Returns true on success and fills cookie_out with the auth cookie.
 * The PIN is displayed on the TV screen. */
static bool register_with_tv(const char *ip, char *cookie_out, size_t cookie_len) {
    char url[256];
    snprintf(url, sizeof(url), "http://%s/sony/accessControl", ip);

    const char *body =
        "{\"method\":\"actRegister\",\"id\":8,\"version\":\"1.0\","
        "\"params\":[{\"clientid\":\"bravia_volume:abcd1234\","
        "\"nickname\":\"VolumeLimit\",\"level\":\"private\"},[]]}";

    printf("\n");
    printf("╔══════════════════════════════════════════════╗\n");
    printf("║  TV at %s requires PIN registration    ║\n", ip);
    printf("║  A PIN should appear on your TV screen.     ║\n");
    printf("║  Enter the PIN here:                        ║\n");
    printf("╚══════════════════════════════════════════════╝\n");

    /* First call without auth to trigger PIN display on TV */
    buf_t resp = { .data = NULL, .len = 0 };
    CURL *curl = curl_easy_init();
    if (!curl) return false;

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)HTTP_TIMEOUT_MS);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)HTTP_TIMEOUT_MS);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    curl_easy_perform(curl);
    free(resp.data);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);

    /* Prompt user for PIN */
    printf("PIN> ");
    fflush(stdout);
    char pin[32];
    if (!fgets(pin, sizeof(pin), stdin)) return false;
    /* Remove trailing newline */
    pin[strcspn(pin, "\r\n")] = '\0';

    /* Second call WITH Basic auth (user empty, password = pin) */
    curl = curl_easy_init();
    if (!curl) return false;

    resp.data = NULL;
    resp.len = 0;
    cookie_capture_t cc = { .cookie = "" };

    hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");

    char userpwd[64];
    snprintf(userpwd, sizeof(userpwd), ":%s", pin);

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &cc);
    curl_easy_setopt(curl, CURLOPT_USERPWD, userpwd);
    curl_easy_setopt(curl, CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 10000L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 5000L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    long http_code = 0;
    CURLcode rc = curl_easy_perform(curl);
    if (rc == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    }

    bool success = false;
    if (http_code == 200 && cc.cookie[0]) {
        strncpy(cookie_out, cc.cookie, cookie_len - 1);
        cookie_out[cookie_len - 1] = '\0';
        printf("[+] Registration successful! Cookie: %s\n", cookie_out);
        success = true;
    } else if (http_code == 200) {
        /* Some TVs return 200 without a cookie — try using PSK after this */
        printf("[+] Registration accepted (no cookie needed)\n");
        success = true;
    } else {
        printf("[E] Registration failed (HTTP %ld)\n", http_code);
        if (resp.data) printf("    Response: %s\n", resp.data);
    }

    free(resp.data);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    return success;
}

/* ── Volume get / set ──────────────────────────────────────── */

static int get_volume(const char *ip) {
    char url[256];
    snprintf(url, sizeof(url), "http://%s/sony/audio", ip);

    const char *body =
        "{\"method\":\"getVolumeInformation\","
        "\"id\":1,\"params\":[\"\"],\"version\":\"1.0\"}";

    /* getVolumeInformation usually works without any auth */
    buf_t resp = http_post_psk(url, body, HTTP_TIMEOUT_MS);
    if (!resp.data) return -1;

    int vol = json_get_volume(resp.data);
    free(resp.data);
    return vol;
}

/* Try to set volume, using the best available auth for this TV */
static bool set_volume_for_tv(bravia_tv_t *tv, int vol) {
    char url[256];
    snprintf(url, sizeof(url), "http://%s/sony/audio", tv->ip);

    char body[256];
    snprintf(body, sizeof(body),
        "{\"method\":\"setAudioVolume\",\"id\":1,"
        "\"params\":[{\"target\":\"speaker\",\"volume\":\"%d\"}],"
        "\"version\":\"1.0\"}", vol);

    buf_t resp = { .data = NULL, .len = 0 };

    /* Strategy 1: Use cookie if we have one from registration */
    if (tv->registered && tv->cookie[0]) {
        resp = http_post_cookie(url, body, tv->cookie, HTTP_TIMEOUT_MS);
        if (resp.data) {
            /* Check for success (no error field, or result field present) */
            if (strstr(resp.data, "\"result\"") || !strstr(resp.data, "\"error\"")) {
                free(resp.data);
                return true;
            }
            /* If we got 403/error, the cookie may have expired */
            if (strstr(resp.data, "403") || strstr(resp.data, "Forbidden")) {
                printf("[W] Cookie expired for %s, need re-registration\n", tv->ip);
                tv->registered = false;
                tv->cookie[0] = '\0';
            }
            free(resp.data);
            resp.data = NULL;
        }
    }

    /* Strategy 2: Try PSK auth */
    if (!tv->registered || tv->psk_works) {
        resp = http_post_psk(url, body, HTTP_TIMEOUT_MS);
        if (resp.data) {
            if (strstr(resp.data, "\"result\"") || !strstr(resp.data, "\"error\"")) {
                tv->psk_works = true;
                free(resp.data);
                return true;
            }
            free(resp.data);
        }
    }

    return false;
}

/* ── Discovery helpers ─────────────────────────────────────── */

static void add_tv(const char *ip) {
    pthread_mutex_lock(&g_tv_mutex);
    for (int i = 0; i < g_tv_count; i++) {
        if (strcmp(g_tvs[i].ip, ip) == 0) {
            g_tvs[i].active = true;
            pthread_mutex_unlock(&g_tv_mutex);
            return;
        }
    }
    if (g_tv_count < MAX_TVS) {
        memset(&g_tvs[g_tv_count], 0, sizeof(bravia_tv_t));
        strncpy(g_tvs[g_tv_count].ip, ip, sizeof(g_tvs[0].ip) - 1);
        g_tvs[g_tv_count].active = true;
        g_tv_count++;
        printf("[+] Discovered Bravia TV at %s\n", ip);
    }
    pthread_mutex_unlock(&g_tv_mutex);
}

/* Extract IP from an SSDP LOCATION header */
static bool extract_ip_from_location(const char *buf, char *ip, size_t iplen) {
    const char *loc = strcasestr(buf, "LOCATION:");
    if (!loc) return false;
    loc += strlen("LOCATION:");
    while (*loc == ' ') loc++;
    const char *start = strstr(loc, "http://");
    if (!start) return false;
    start += strlen("http://");
    const char *end = start;
    while (*end && *end != ':' && *end != '/' && *end != '\r' && *end != '\n') end++;
    size_t len = (size_t)(end - start);
    if (len == 0 || len >= iplen) return false;
    memcpy(ip, start, len);
    ip[len] = '\0';
    return true;
}

static bool is_sony_device(const char *buf) {
    return (strcasestr(buf, "sony") != NULL);
}

/* Verify that an IP has the Bravia audio API by trying getVolumeInformation.
 * This works even without auth on most Bravia TVs. */
static bool verify_bravia_by_volume(const char *ip, long timeout_ms) {
    char url[256];
    snprintf(url, sizeof(url), "http://%s/sony/audio", ip);

    const char *body =
        "{\"method\":\"getVolumeInformation\","
        "\"id\":1,\"params\":[\"\"],\"version\":\"1.0\"}";

    buf_t resp = { .data = NULL, .len = 0 };
    CURL *curl = curl_easy_init();
    if (!curl) return false;

    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    char psk_hdr[128];
    snprintf(psk_hdr, sizeof(psk_hdr), "X-Auth-PSK: %s", g_psk);
    hdrs = curl_slist_append(hdrs, psk_hdr);

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode rc = curl_easy_perform(curl);
    bool is_bravia = false;
    if (rc == CURLE_OK && resp.data) {
        /* If we get a volume response, it's definitely a Bravia */
        is_bravia = (strstr(resp.data, "\"volume\"") != NULL);
        if (is_bravia) {
            int vol = json_get_volume(resp.data);
            printf("    (current volume: %d)\n", vol);
        }
    }
    free(resp.data);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    return is_bravia;
}

/* Get local subnet base (e.g. "192.168.1") from active interfaces */
static bool get_local_subnet(char *subnet, size_t len) {
    struct ifaddrs *ifas, *ifa;
    if (getifaddrs(&ifas) < 0) return false;
    bool found = false;
    for (ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        char ip[64];
        struct sockaddr_in *sa = (struct sockaddr_in *)ifa->ifa_addr;
        inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
        if (strncmp(ip, "127.", 4) == 0) continue;
        char *last_dot = strrchr(ip, '.');
        if (last_dot) {
            size_t plen = (size_t)(last_dot - ip);
            if (plen < len) {
                memcpy(subnet, ip, plen);
                subnet[plen] = '\0';
                found = true;
                break;
            }
        }
    }
    freeifaddrs(ifas);
    return found;
}

/* Scan the local /24 subnet for Bravia TVs */
static void subnet_scan(void) {
    char subnet[64];
    if (!get_local_subnet(subnet, sizeof(subnet))) {
        printf("[*] Could not determine local subnet for scan\n");
        return;
    }
    printf("[*] Subnet scan: probing %s.1-%s.254 ...\n", subnet, subnet);
    for (int host = 1; host <= 254 && g_running; host++) {
        char ip[64];
        snprintf(ip, sizeof(ip), "%s.%d", subnet, host);

        /* Skip our own IPs and known TVs */
        pthread_mutex_lock(&g_tv_mutex);
        bool known = false;
        for (int i = 0; i < g_tv_count; i++) {
            if (strcmp(g_tvs[i].ip, ip) == 0) { known = true; break; }
        }
        pthread_mutex_unlock(&g_tv_mutex);
        if (known) continue;

        /* Use volume probe — it's the most reliable way to find Bravias */
        if (verify_bravia_by_volume(ip, PROBE_TIMEOUT_MS)) {
            add_tv(ip);
        }
    }
    printf("[*] Subnet scan complete\n");
}

static void discover_tvs(void) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return;
    }

    int yes = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct timeval tv = { .tv_sec = SSDP_TIMEOUT_SEC, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dest = {
        .sin_family = AF_INET,
        .sin_port   = htons(SSDP_PORT),
    };
    inet_pton(AF_INET, SSDP_MCAST_ADDR, &dest.sin_addr);

    const char *search_targets[] = {
        "urn:schemas-sony-com:service:ScalarWebAPI:1",
        "urn:schemas-sony-com:service:IRCC:1",
        "urn:schemas-upnp-org:device:MediaRenderer:1",
        "ssdp:all",
    };
    int num_targets = (int)(sizeof(search_targets) / sizeof(search_targets[0]));

    printf("[*] Scanning for Sony Bravia TVs (SSDP) ...\n");

    for (int attempt = 0; attempt < SSDP_RETRIES && g_running; attempt++) {
        for (int t = 0; t < num_targets; t++) {
            char msearch[512];
            snprintf(msearch, sizeof(msearch),
                "M-SEARCH * HTTP/1.1\r\n"
                "HOST: 239.255.255.250:1900\r\n"
                "MAN: \"ssdp:discover\"\r\n"
                "MX: 3\r\n"
                "ST: %s\r\n"
                "\r\n", search_targets[t]);
            sendto(sock, msearch, strlen(msearch), 0,
                   (struct sockaddr *)&dest, sizeof(dest));
        }
        if (attempt < SSDP_RETRIES - 1)
            sleep_ms(500);
    }

    /* Collect SSDP responses */
    char buf[2048];
    struct sockaddr_in sender;
    socklen_t slen;

    while (1) {
        slen = sizeof(sender);
        ssize_t n = recvfrom(sock, buf, sizeof(buf) - 1, 0,
                             (struct sockaddr *)&sender, &slen);
        if (n <= 0) break;
        buf[n] = '\0';

        char ip[64];
        if (is_sony_device(buf)) {
            if (extract_ip_from_location(buf, ip, sizeof(ip))) {
                /* Check if already known */
                pthread_mutex_lock(&g_tv_mutex);
                bool known = false;
                for (int i = 0; i < g_tv_count; i++) {
                    if (strcmp(g_tvs[i].ip, ip) == 0) { known = true; break; }
                }
                pthread_mutex_unlock(&g_tv_mutex);
                if (!known && verify_bravia_by_volume(ip, HTTP_TIMEOUT_MS)) {
                    add_tv(ip);
                }
            } else {
                inet_ntop(AF_INET, &sender.sin_addr, ip, sizeof(ip));
                pthread_mutex_lock(&g_tv_mutex);
                bool known = false;
                for (int i = 0; i < g_tv_count; i++) {
                    if (strcmp(g_tvs[i].ip, ip) == 0) { known = true; break; }
                }
                pthread_mutex_unlock(&g_tv_mutex);
                if (!known && verify_bravia_by_volume(ip, HTTP_TIMEOUT_MS)) {
                    add_tv(ip);
                }
            }
        } else {
            /* Non-Sony SSDP response — still try if not known */
            inet_ntop(AF_INET, &sender.sin_addr, ip, sizeof(ip));
            pthread_mutex_lock(&g_tv_mutex);
            bool known = false;
            for (int i = 0; i < g_tv_count; i++) {
                if (strcmp(g_tvs[i].ip, ip) == 0) { known = true; break; }
            }
            pthread_mutex_unlock(&g_tv_mutex);
            if (!known && verify_bravia_by_volume(ip, PROBE_TIMEOUT_MS)) {
                add_tv(ip);
            }
        }
    }

    close(sock);

    /* Fallback: full subnet scan */
    subnet_scan();
}

/* ── Precise sleep helper ──────────────────────────────────── */

static void sleep_ms(unsigned int ms) {
    struct timespec ts = {
        .tv_sec  = ms / 1000,
        .tv_nsec = (ms % 1000) * 1000000L,
    };
    nanosleep(&ts, NULL);
}

/* ── Discovery thread ──────────────────────────────────────── */

static void *discovery_thread(void *arg) {
    (void)arg;
    while (g_running) {
        discover_tvs();
        for (int i = 0; i < DISCOVER_INTERVAL_S && g_running; i++) {
            sleep(1);
        }
    }
    return NULL;
}

/* ── Cast Helper Process ───────────────────────────────────── */

static void start_cast_helper(void) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork cast helper");
        return;
    }
    
    if (pid == 0) {
        /* Child process */
        const char *python_path = "/Users/osmanazam/TV hack/.venv/bin/python3";
        const char *script_path = "/Users/osmanazam/TV hack/bravia_cast_helper.py";
        
        execl(python_path, "python3", "-u", script_path, NULL);
        /* If execl fails, we still need to exit */
        fprintf(stderr, "[E] Failed to launch Cast helper via %s\n", python_path);
        exit(1);
    } else {
        g_cast_helper_pid = pid;
    }
}

/* ── Main ──────────────────────────────────────────────────── */

int main(int argc, char *argv[]) {
    if (argc > 1) {
        g_psk = argv[1];
    }

    printf("╔══════════════════════════════════════════════╗\n");
    printf("║   Sony Bravia Volume Limiter                ║\n");
    printf("║   Volume cap : %-4d                         ║\n", VOLUME_LIMIT);
    printf("║   Poll rate  : %d ms                        ║\n", POLL_INTERVAL_MS);
    printf("║   PSK        : %s                           ║\n", g_psk);
    printf("║   Ctrl+C to quit                            ║\n");
    printf("╚══════════════════════════════════════════════╝\n\n");

    signal(SIGINT,  on_signal);
    signal(SIGTERM, on_signal);

    curl_global_init(CURL_GLOBAL_ALL);

    /* Launch background discovery thread */
    pthread_t disc_tid;
    pthread_create(&disc_tid, NULL, discovery_thread, NULL);

    /* Launch the python cast helper */
    start_cast_helper();

    /* Main polling loop */
    unsigned long poll_cycle = 0;
    const unsigned long display_every = DISPLAY_INTERVAL_MS / POLL_INTERVAL_MS;

    while (g_running) {
        pthread_mutex_lock(&g_tv_mutex);
        int count = g_tv_count;
        bravia_tv_t snapshot[MAX_TVS];
        memcpy(snapshot, g_tvs, sizeof(g_tvs));
        pthread_mutex_unlock(&g_tv_mutex);

        bool do_display = (poll_cycle % display_every == 0);

        for (int i = 0; i < count && g_running; i++) {
            if (!snapshot[i].active) continue;

            int vol = get_volume(snapshot[i].ip);
            if (vol < 0) {
                if (do_display) {
                    printf("[ ] %s  -- unreachable --\n", snapshot[i].ip);
                }
                continue;
            }

            if (do_display) {
                printf("[i] %s  volume = %d\n", snapshot[i].ip, vol);
            }

            if (vol > VOLUME_LIMIT) {
                printf("[!] %s volume=%d > %d → setting to %d\n",
                       snapshot[i].ip, vol, VOLUME_LIMIT, VOLUME_LIMIT);

                /* Need to use the actual global TV entry for auth state */
                pthread_mutex_lock(&g_tv_mutex);
                bravia_tv_t *real_tv = NULL;
                for (int j = 0; j < g_tv_count; j++) {
                    if (strcmp(g_tvs[j].ip, snapshot[i].ip) == 0) {
                        real_tv = &g_tvs[j];
                        break;
                    }
                }
                pthread_mutex_unlock(&g_tv_mutex);

                if (real_tv) {
                    if (!set_volume_for_tv(real_tv, VOLUME_LIMIT)) {
                        /* Volume set failed — need to register */
                        printf("[W] PSK auth failed for %s. Attempting PIN registration ...\n",
                               real_tv->ip);
                        char cookie[256] = "";
                        if (register_with_tv(real_tv->ip, cookie, sizeof(cookie))) {
                            pthread_mutex_lock(&g_tv_mutex);
                            strncpy(real_tv->cookie, cookie, sizeof(real_tv->cookie) - 1);
                            real_tv->registered = true;
                            pthread_mutex_unlock(&g_tv_mutex);
                            /* Retry the set with the new cookie */
                            if (!set_volume_for_tv(real_tv, VOLUME_LIMIT)) {
                                fprintf(stderr, "[E] Still failed to set volume on %s after registration\n",
                                        real_tv->ip);
                            }
                        } else {
                            fprintf(stderr, "[E] Registration failed for %s\n", real_tv->ip);
                        }
                    }
                }
            }
        }

        if (do_display && count == 0) {
            printf("[ ] No TVs discovered yet via REST API ...\n");
        }

        poll_cycle++;
        sleep_ms(POLL_INTERVAL_MS);
    }

    printf("\n[*] Shutting down ...\n");
    if (g_cast_helper_pid > 0) {
        int status;
        waitpid(g_cast_helper_pid, &status, 0);
    }
    pthread_join(disc_tid, NULL);
    curl_global_cleanup();
    return 0;
}
