/* doh-resolver: minimal DNS-over-HTTPS forwarding resolver.
 *
 * Listens for DNS queries on UDP and TCP (default port 53) and forwards
 * them verbatim to DoH endpoints using libcurl multi. Every query is
 * sent to all configured servers at once; the first valid response
 * wins and the rest are cancelled. Responses are relayed as-is; when
 * every upstream fails, SERVFAIL is returned so clients never hang.
 *
 * Usage: doh-resolver [port] [bind-address]
 *   defaults: port 53, bind 0.0.0.0 (argv overrides the config file)
 *
 * All configuration lives in one INI file: /etc/doh-resolver/doh-resolver.ini
 *   listen  = host:port
 *   servers = comma-separated "ip|name" pairs (required); ip is the cached
 *             server address, name is the TLS SNI hostname. Optional third
 *             field "ip|name|path" overrides the DoH path (default
 *             /dns-query). Entries without an IP are ignored, so the process
 *             never performs normal DNS lookups. If the ini is missing or
 *             has no servers, built-in defaults are used.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <curl/curl.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_DNS 65535
#define MAX_CONN 32
#define MAX_EASY (MAX_CONN * 2)
#define MAX_SERVERS 16
#define CONFIG_FILE "/etc/doh-resolver/doh-resolver.ini"
#define NEGATIVE_CACHE_TTL 60

static char *servers[MAX_SERVERS];
static char *server_ips[MAX_SERVERS];
static int nservers;
static CURLM *multi;
static CURL *easy_pool[MAX_EASY];
static int easy_pool_n;
static int udp_fd = -1, listen_fd = -1;
static volatile sig_atomic_t stop;

static char config_listen[64];

static const char *default_servers[] = {
    "185.43.135.1|odvr.nic.cz",
    "193.17.47.1|odvr.nic.cz",
    "91.239.100.100|anycast.uncensoreddns.org",
};

struct conn;

struct request;

struct attempt {
    CURL *easy;
    struct curl_slist *headers;
    struct curl_slist *resolve;
    unsigned char *resp;
    size_t rlen, rcap;
    int server;
    struct request *owner;
};

struct request {
    int is_tcp;
    struct sockaddr_storage addr;
    socklen_t addrlen;
    struct conn *conn;
    unsigned char *query;
    size_t qlen;
    struct attempt *attempts; /* array of nservers, one per upstream */
    int pending;              /* attempts still running */
    char *key;
    struct request *next;
};

struct conn {
    int fd; /* -1 when closed but a request is still outstanding */
    int used;
    int busy;
    size_t inlen;
    unsigned char *inbuf; /* 2 + MAX_DNS */
    struct request *req;
};

static struct conn *conns[MAX_CONN];
static struct request *requests;

struct cache_ent {
    char *key;
    unsigned char *resp;
    size_t len;
    time_t expires; /* zero for positive, process-lifetime entries */
    struct cache_ent *next;
};
static struct cache_ent *cache_head;
static unsigned long cache_hits;

static void on_signal(int sig)
{
    (void)sig;
    stop = 1;
}

/* ---------- config ---------- */

static void add_server_full(const char *url, const char *ip)
{
    int i;

    if (nservers >= MAX_SERVERS)
        return;
    for (i = 0; i < nservers; i++) {
        if (strcmp(servers[i], url))
            continue;
        if (!server_ips[i] && !ip)
            return;
        if (server_ips[i] && ip && !strcmp(server_ips[i], ip))
            return;
    }
    servers[nservers] = strdup(url);
    server_ips[nservers] = ip ? strdup(ip) : NULL;
    nservers++;
}

static void add_server_entry(const char *entry)
{
    char tmp[1024];
    char *sep, *ip, *name, *path;
    char url[1024];

    snprintf(tmp, sizeof tmp, "%s", entry);
    sep = strchr(tmp, '|');
    if (!sep) {
        fprintf(stderr, "ignoring '%s' (no cached IP)\n", entry);
        return;
    }
    *sep = 0;
    ip = tmp;
    name = sep + 1;
    path = strchr(name, '|');
    if (path) {
        *path = 0;
        path++;
    }
    if (path)
        snprintf(url, sizeof url, "https://%.200s%.700s", name, path);
    else
        snprintf(url, sizeof url, "https://%.200s/dns-query", name);
    add_server_full(url, ip);
}

static char *trim(char *s)
{
    char *e;

    while (*s == ' ' || *s == '\t')
        s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\n' ||
                     e[-1] == '\r'))
        *--e = 0;
    return s;
}

/* Minimal INI parser: key = value lines; sections and comments ignored. */
static void parse_config(void)
{
    FILE *f = fopen(CONFIG_FILE, "r");
    char line[1024];

    if (!f)
        return;
    while (fgets(line, sizeof line, f)) {
        char *p = trim(line), *eq, *key, *val;

        if (!*p || *p == '#' || *p == ';' || *p == '[')
            continue;
        eq = strchr(p, '=');
        if (!eq)
            continue;
        *eq = 0;
        key = trim(p);
        val = trim(eq + 1);
        if (!strcmp(key, "listen")) {
            snprintf(config_listen, sizeof config_listen, "%s", val);
        } else if (!strcmp(key, "servers")) {
            char *u = val, *save2 = NULL, *tok;

            for (tok = strtok_r(u, ",", &save2); tok;
                 tok = strtok_r(NULL, ",", &save2)) {
                char *t = trim(tok);

                if (*t)
                    add_server_entry(t);
            }
        }
    }
    fclose(f);
}

/* ---------- request handling ---------- */

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *ud)
{
    struct attempt *a = ud;
    size_t n = size * nmemb;

    if (a->rlen + n > a->rcap) {
        size_t ncap = (a->rlen + n) * 2;
        unsigned char *p = realloc(a->resp, ncap);

        if (!p)
            return 0;
        a->resp = p;
        a->rcap = ncap;
    }
    memcpy(a->resp + a->rlen, ptr, n);
    a->rlen += n;
    return n;
}

static int write_all(int fd, const void *buf, size_t len)
{
    const char *p = buf;

    while (len) {
        ssize_t n = write(fd, p, len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static CURL *acquire_easy(void)
{
    if (easy_pool_n)
        return easy_pool[--easy_pool_n];
    return curl_easy_init();
}

static void release_easy(CURL *easy)
{
    if (!easy)
        return;
    curl_easy_setopt(easy, CURLOPT_URL, "");
    curl_easy_setopt(easy, CURLOPT_POST, 0L);
    curl_easy_setopt(easy, CURLOPT_POSTFIELDS, NULL);
    curl_easy_setopt(easy, CURLOPT_HTTPHEADER, NULL);
    curl_easy_setopt(easy, CURLOPT_RESOLVE, NULL);
    curl_easy_setopt(easy, CURLOPT_WRITEDATA, NULL);
    curl_easy_setopt(easy, CURLOPT_PRIVATE, NULL);
    if (easy_pool_n < MAX_EASY)
        easy_pool[easy_pool_n++] = easy;
    else
        curl_easy_cleanup(easy);
}

static void cleanup_request(struct request *r)
{
    struct request **pp = &requests;
    int i;

    while (*pp && *pp != r)
        pp = &(*pp)->next;
    if (*pp)
        *pp = r->next;
    for (i = 0; i < nservers; i++) {
        struct attempt *a = &r->attempts[i];

        if (a->easy) {
            curl_multi_remove_handle(multi, a->easy);
            release_easy(a->easy);
        }
        if (a->headers)
            curl_slist_free_all(a->headers);
        if (a->resolve)
            curl_slist_free_all(a->resolve);
        free(a->resp);
    }
    free(r->attempts);
    free(r->query);
    free(r->key);
    free(r);
}

static int submit_attempt(struct request *r, int i)
{
    struct attempt *a = &r->attempts[i];

    a->owner = r;
    a->server = i;
    a->rcap = 4096;
    a->resp = malloc(a->rcap);
    if (!a->resp)
        return 0;
    a->easy = acquire_easy();
    if (!a->easy)
        return 0;
    a->headers = curl_slist_append(NULL, "Content-Type: application/dns-message");
    curl_easy_setopt(a->easy, CURLOPT_URL, servers[i]);
    curl_easy_setopt(a->easy, CURLOPT_POST, 1L);
    curl_easy_setopt(a->easy, CURLOPT_POSTFIELDS, r->query);
    curl_easy_setopt(a->easy, CURLOPT_POSTFIELDSIZE, (long)r->qlen);
    curl_easy_setopt(a->easy, CURLOPT_HTTPHEADER, a->headers);
    curl_easy_setopt(a->easy, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(a->easy, CURLOPT_WRITEDATA, a);
    curl_easy_setopt(a->easy, CURLOPT_TIMEOUT_MS, 5000L);
    curl_easy_setopt(a->easy, CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    curl_easy_setopt(a->easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(a->easy, CURLOPT_PRIVATE, a);
    if (server_ips[i]) {
        const char *url = servers[i];
        const char *host = strstr(url, "://");
        const char *slash;
        char hbuf[256], rbuf[512];
        size_t hostlen;

        host = host ? host + 3 : url;
        slash = strchr(host, '/');
        hostlen = slash ? (size_t)(slash - host) : strlen(host);
        if (hostlen >= sizeof hbuf)
            hostlen = sizeof hbuf - 1;
        memcpy(hbuf, host, hostlen);
        hbuf[hostlen] = 0;
        snprintf(rbuf, sizeof rbuf, "%s:443:%s", hbuf, server_ips[i]);
        a->resolve = curl_slist_append(NULL, rbuf);
        curl_easy_setopt(a->easy, CURLOPT_RESOLVE, a->resolve);
    }
    if (curl_multi_add_handle(multi, a->easy) != CURLM_OK) {
        release_easy(a->easy);
        a->easy = NULL;
        return 0;
    }
    return 1;
}

static struct request *new_request(int is_tcp, const unsigned char *q,
                                   size_t qlen, const struct sockaddr_storage *addr,
                                   socklen_t alen, struct conn *c, const char *key)
{
    struct request *r = calloc(1, sizeof *r);
    int i;

    if (!r)
        return NULL;
    r->is_tcp = is_tcp;
    r->conn = c;
    r->key = key ? strdup(key) : NULL;
    r->query = malloc(qlen);
    if (!r->query || (key && !r->key)) {
        free(r->key);
        free(r->query);
        free(r);
        return NULL;
    }
    memcpy(r->query, q, qlen);
    r->qlen = qlen;
    if (addr) {
        memcpy(&r->addr, addr, alen);
        r->addrlen = alen;
    }
    r->attempts = calloc(nservers, sizeof *r->attempts);
    if (!r->attempts) {
        free(r->key);
        free(r->query);
        free(r);
        return NULL;
    }
    r->next = requests;
    requests = r;
    for (i = 0; i < nservers; i++)
        r->pending += submit_attempt(r, i);
    if (!r->pending) {
        cleanup_request(r);
        return NULL;
    }
    return r;
}

static size_t make_servfail(unsigned char *out, const unsigned char *q, size_t qlen)
{
    if (qlen < 12)
        return 0;
    memcpy(out, q, qlen);
    out[2] |= 0x80; /* QR: response */
    out[3] = (out[3] & 0xf0) | 0x02; /* RCODE: SERVFAIL */
    out[6] = out[7] = 0; /* ANCOUNT */
    out[8] = out[9] = 0; /* NSCOUNT */
    out[10] = out[11] = 0; /* ARCOUNT */
    return qlen;
}

static void send_tcp(struct conn *c, const unsigned char *buf, size_t len)
{
    unsigned char hdr[2];

    if (c->fd < 0)
        return;
    hdr[0] = (unsigned char)(len >> 8);
    hdr[1] = (unsigned char)len;
    if (write_all(c->fd, hdr, 2) == 0)
        write_all(c->fd, buf, len);
}

static void close_conn(struct conn *c)
{
    int i;

    if (c->fd >= 0)
        close(c->fd);
    c->fd = -1;
    c->used = 0;
    if (!c->busy) {
        for (i = 0; i < MAX_CONN; i++)
            if (conns[i] == c)
                conns[i] = NULL;
        free(c->inbuf);
        free(c);
    }
}

/* ---------- response cache: positive entries live for the process ---------- */

static int query_key(const unsigned char *q, size_t qlen, char *key, size_t keysize)
{
    size_t pos = 12, nlen = 0, i;
    char name[256];

    if (qlen < 12)
        return -1;
    while (pos < qlen) {
        unsigned int l = q[pos];

        if (l == 0) {
            pos++;
            break;
        }
        if (l & 0xC0 || pos + 1 + l > qlen)
            return -1;
        if (nlen + l + 1 >= sizeof name)
            return -1;
        for (i = 0; i < l; i++) {
            unsigned char c = q[pos + 1 + i];

            if (c >= 'A' && c <= 'Z')
                c += 32;
            name[nlen++] = (char)c;
        }
        name[nlen++] = '.';
        pos += 1 + l;
    }
    name[nlen] = 0;
    if (pos + 4 > qlen)
        return -1;
    snprintf(key, keysize, "%s|%u|%u", name,
             (unsigned int)(q[pos] << 8 | q[pos + 1]),
             (unsigned int)(q[pos + 2] << 8 | q[pos + 3]));
    return 0;
}

static size_t cache_lookup(const char *key, unsigned int qid, unsigned char *out,
                           size_t outcap)
{
    struct cache_ent **pp = &cache_head;
    time_t now = time(NULL);

    while (*pp) {
        struct cache_ent *e = *pp;

        if (e->expires && now >= e->expires) {
            *pp = e->next;
            free(e->key);
            free(e->resp);
            free(e);
            continue;
        }
        if (!strcmp(e->key, key) && e->len <= outcap) {
            memcpy(out, e->resp, e->len);
            out[0] = (unsigned char)(qid >> 8);
            out[1] = (unsigned char)qid;
            cache_hits++;
            return e->len;
        }
        pp = &e->next;
    }
    return 0;
}

static void cache_store(const char *key, const unsigned char *resp, size_t len)
{
    struct cache_ent *e;
    unsigned char *copy;
    unsigned int rcode, answers;
    int negative, is_new = 0;

    if (len < 12)
        return;
    rcode = resp[3] & 0xF;
    answers = (unsigned int)((resp[6] << 8) | resp[7]);
    if (rcode != 0 && rcode != 3)
        return;
    negative = rcode == 3 || answers == 0;
    for (e = cache_head; e; e = e->next)
        if (!strcmp(e->key, key))
            break;
    if (e && negative && e->expires == 0)
        return; /* do not replace a positive entry with a negative one */
    copy = malloc(len);
    if (!copy)
        return;
    memcpy(copy, resp, len);
    if (!e) {
        e = calloc(1, sizeof *e);
        if (!e) {
            free(copy);
            return;
        }
        e->key = strdup(key);
        if (!e->key) {
            free(copy);
            free(e);
            return;
        }
        is_new = 1;
    }
    free(e->resp);
    e->resp = copy;
    e->len = len;
    e->expires = negative ? time(NULL) + NEGATIVE_CACHE_TTL : 0;
    if (is_new) {
        e->next = cache_head;
        cache_head = e;
    }
}

static void cache_free_all(void)
{
    unsigned long n = 0;

    while (cache_head) {
        struct cache_ent *e = cache_head;

        cache_head = e->next;
        free(e->key);
        free(e->resp);
        free(e);
        n++;
    }
    fprintf(stderr, "cache: %lu entries, %lu hits\n", n, cache_hits);
}

static void conn_consume(struct conn *c)
{
    if (c->inlen >= 2) {
        size_t qlen = ((size_t)c->inbuf[0] << 8) | c->inbuf[1];
        size_t used = 2 + qlen;

        if (c->inlen >= used) {
            memmove(c->inbuf, c->inbuf + used, c->inlen - used);
            c->inlen -= used;
        } else {
            c->inlen = 0;
        }
    } else {
        c->inlen = 0;
    }
}

static void conn_parse(struct conn *c);

static void release_conn(struct request *r)
{
    struct conn *c;

    if (!r->is_tcp)
        return;
    c = r->conn;
    c->busy = 0;
    c->req = NULL;
    if (c->used) {
        conn_consume(c);
        conn_parse(c);
    } else {
        free(c->inbuf);
        free(c);
    }
}

static void send_servfail(struct request *r)
{
    unsigned char sf[MAX_DNS];
    size_t sfl = make_servfail(sf, r->query, r->qlen);

    if (!sfl)
        return;
    if (r->is_tcp)
        send_tcp(r->conn, sf, sfl);
    else
        sendto(udp_fd, sf, sfl, 0, (struct sockaddr *)&r->addr, r->addrlen);
}

struct completion {
    struct attempt *a;
    int ok;
};

static void read_completions(void)
{
    struct completion *evs = NULL;
    size_t nev = 0, ecap = 0, i;
    int left, j;
    CURLMsg *msg;
    struct request *r, *next;

    /* Drain every queued message before releasing any handle: a handle
     * is only released once no queued message can reference it anymore,
     * which keeps the CURLINFO_PRIVATE lookups safe. */
    while ((msg = curl_multi_info_read(multi, &left))) {
        struct attempt *a = NULL;
        long code = 0;
        int ok;

        if (msg->msg != CURLMSG_DONE)
            continue;
        curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &a);
        if (!a)
            continue;
        curl_easy_getinfo(msg->easy_handle, CURLINFO_RESPONSE_CODE, &code);
        ok = (msg->data.result == CURLE_OK && code == 200 && a->rlen > 0);
        if (!ok)
            fprintf(stderr, "upstream %s failed: %s (http %ld)\n",
                    servers[a->server], curl_easy_strerror(msg->data.result),
                    code);
        if (nev == ecap) {
            size_t ncap = ecap ? ecap * 2 : 16;
            struct completion *p = realloc(evs, ncap * sizeof *p);

            if (!p) {
                /* Out of memory: finalize this attempt as a failure on
                 * the spot. Its own message is already consumed, so
                 * releasing the handle is safe. */
                curl_multi_remove_handle(multi, a->easy);
                release_easy(a->easy);
                a->easy = NULL;
                if (!--a->owner->pending) {
                    send_servfail(a->owner);
                    release_conn(a->owner);
                }
                continue;
            }
            evs = p;
            ecap = ncap;
        }
        evs[nev].a = a;
        evs[nev].ok = ok;
        nev++;
    }

    for (i = 0; i < nev; i++) {
        struct attempt *a = evs[i].a;
        struct request *req = a->owner;

        if (!a->easy)
            continue; /* cancelled when a sibling attempt won */
        curl_multi_remove_handle(multi, a->easy);
        release_easy(a->easy);
        a->easy = NULL;
        req->pending--;
        if (evs[i].ok) {
            /* First valid response wins; cancel the other attempts. */
            if (req->is_tcp)
                send_tcp(req->conn, a->resp, a->rlen);
            else
                sendto(udp_fd, a->resp, a->rlen, 0,
                       (struct sockaddr *)&req->addr, req->addrlen);
            if (req->key)
                cache_store(req->key, a->resp, a->rlen);
            for (j = 0; j < nservers; j++) {
                struct attempt *b = &req->attempts[j];

                if (b->easy) {
                    curl_multi_remove_handle(multi, b->easy);
                    release_easy(b->easy);
                    b->easy = NULL;
                }
            }
            req->pending = 0;
            release_conn(req);
        } else if (!req->pending) {
            /* Every upstream failed. */
            send_servfail(req);
            release_conn(req);
        }
    }
    free(evs);

    /* Reap requests whose attempts are all done. */
    for (r = requests; r; r = next) {
        next = r->next;
        if (!r->pending)
            cleanup_request(r);
    }
}

static void conn_parse(struct conn *c)
{
    size_t qlen;
    char key[300];

    if (c->busy || c->fd < 0 || c->inlen < 2)
        return;
    qlen = ((size_t)c->inbuf[0] << 8) | c->inbuf[1];
    if (qlen < 12) {
        close_conn(c);
        return;
    }
    if (c->inlen < 2 + qlen)
        return; /* wait for the rest */
    if (query_key(c->inbuf + 2, qlen, key, sizeof key) == 0) {
        unsigned int qid = ((unsigned int)c->inbuf[2] << 8) | c->inbuf[3];
        unsigned char out[MAX_DNS];
        size_t olen = cache_lookup(key, qid, out, sizeof out);

        if (olen) {
            send_tcp(c, out, olen);
            conn_consume(c);
            conn_parse(c);
            return;
        }
    }
    if (!new_request(1, c->inbuf + 2, qlen, NULL, 0, c, key)) {
        close_conn(c);
        return;
    }
    c->busy = 1;
}

static void handle_udp(void)
{
    unsigned char buf[MAX_DNS], out[MAX_DNS];
    struct sockaddr_storage cli;
    socklen_t alen = sizeof cli;
    ssize_t n = recvfrom(udp_fd, buf, sizeof buf, 0,
                         (struct sockaddr *)&cli, &alen);
    char key[300];

    if (n < 12)
        return;
    if (query_key(buf, (size_t)n, key, sizeof key) == 0) {
        unsigned int qid = ((unsigned int)buf[0] << 8) | buf[1];
        size_t olen = cache_lookup(key, qid, out, sizeof out);

        if (olen) {
            sendto(udp_fd, out, olen, 0, (struct sockaddr *)&cli, alen);
            return;
        }
    }
    if (!new_request(0, buf, (size_t)n, &cli, alen, NULL, key))
        fprintf(stderr, "out of memory\n");
}

static void handle_accept(void)
{
    struct timeval tv = { 2, 0 };
    struct conn *c;
    int fd = accept(listen_fd, NULL, NULL);
    int i, slot = -1;

    if (fd < 0)
        return;
    for (i = 0; i < MAX_CONN; i++)
        if (!conns[i]) {
            slot = i;
            break;
        }
    if (slot < 0) {
        close(fd);
        return;
    }
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    c = calloc(1, sizeof *c);
    if (!c) {
        close(fd);
        return;
    }
    c->inbuf = malloc(2 + MAX_DNS);
    if (!c->inbuf) {
        free(c);
        close(fd);
        return;
    }
    c->fd = fd;
    c->used = 1;
    conns[slot] = c;
}

static void handle_conn_read(struct conn *c)
{
    ssize_t n = read(c->fd, c->inbuf + c->inlen, (2 + MAX_DNS) - c->inlen);

    if (n <= 0) {
        close_conn(c);
        return;
    }
    c->inlen += (size_t)n;
    conn_parse(c);
}

static int make_udp(int port, const char *bind_addr)
{
    struct sockaddr_in a;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1;

    if (fd < 0) {
        perror("socket udp");
        exit(1);
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_addr, &a.sin_addr) != 1) {
        fprintf(stderr, "invalid bind address: %s\n", bind_addr);
        exit(1);
    }
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        perror("bind udp");
        exit(1);
    }
    return fd;
}

static int make_tcp_listener(int port, const char *bind_addr)
{
    struct sockaddr_in a;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;

    if (fd < 0) {
        perror("socket tcp");
        exit(1);
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_addr, &a.sin_addr) != 1) {
        fprintf(stderr, "invalid bind address: %s\n", bind_addr);
        exit(1);
    }
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(fd, 16) < 0) {
        perror("bind/listen tcp");
        exit(1);
    }
    return fd;
}

int main(int argc, char **argv)
{
    int port = 53;
    const char *bind_addr = "0.0.0.0";
    int i;

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    parse_config();
    if (nservers == 0) {
        size_t d;

        for (d = 0; d < sizeof default_servers / sizeof *default_servers; d++)
            add_server_entry(default_servers[d]);
        if (nservers)
            fprintf(stderr, "using built-in default servers\n");
    }
    if (nservers == 0) {
        fprintf(stderr, "no servers configured in %s\n", CONFIG_FILE);
        return 1;
    }
    if (config_listen[0]) {
        char *colon = strrchr(config_listen, ':');

        if (colon) {
            *colon = 0;
            port = atoi(colon + 1);
            bind_addr = config_listen;
        }
    }
    if (argc > 1)
        port = atoi(argv[1]);
    if (argc > 2)
        bind_addr = argv[2];
    fprintf(stderr, "using %d servers\n", nservers);
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != 0) {
        fprintf(stderr, "curl_global_init failed\n");
        return 1;
    }
    multi = curl_multi_init();
    curl_multi_setopt(multi, CURLMOPT_PIPELINING, CURLPIPE_MULTIPLEX);
    udp_fd = make_udp(port, bind_addr);
    listen_fd = make_tcp_listener(port, bind_addr);
    fprintf(stderr, "doh-resolver listening on %s:%d (%d servers)\n",
            bind_addr, port, nservers);

    while (!stop) {
        struct pollfd pfds[2 + MAX_CONN + 256];
        struct conn *cmap[2 + MAX_CONN];
        fd_set rfds, wfds, efds;
        int n = 0, my_n, maxfd = -1, still = 0, fd;

        memset(cmap, 0, sizeof cmap);
        pfds[n].fd = udp_fd;
        pfds[n].events = POLLIN;
        pfds[n].revents = 0;
        n++;
        pfds[n].fd = listen_fd;
        pfds[n].events = POLLIN;
        pfds[n].revents = 0;
        n++;
        for (i = 0; i < MAX_CONN; i++) {
            if (conns[i] && !conns[i]->busy && conns[i]->fd >= 0) {
                pfds[n].fd = conns[i]->fd;
                pfds[n].events = POLLIN;
                pfds[n].revents = 0;
                cmap[n] = conns[i];
                n++;
            }
        }
        my_n = n;
        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        curl_multi_fdset(multi, &rfds, &wfds, &efds, &maxfd);
        for (fd = 0; fd <= maxfd && n < (int)(sizeof pfds / sizeof *pfds);
             fd++) {
            short ev = 0;

            if (FD_ISSET(fd, &rfds))
                ev |= POLLIN;
            if (FD_ISSET(fd, &wfds))
                ev |= POLLOUT;
            if (ev) {
                pfds[n].fd = fd;
                pfds[n].events = ev;
                pfds[n].revents = 0;
                n++;
            }
        }
        poll(pfds, (nfds_t)n, 1000);
        if (pfds[0].revents & POLLIN)
            handle_udp();
        if (pfds[1].revents & POLLIN)
            handle_accept();
        for (i = 2; i < my_n; i++) {
            struct conn *c = cmap[i];

            if (!c || c->fd < 0)
                continue;
            if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                close_conn(c);
                continue;
            }
            if (pfds[i].revents & POLLIN)
                handle_conn_read(c);
        }
        curl_multi_perform(multi, &still);
        read_completions();
    }
    while (requests)
        cleanup_request(requests);
    cache_free_all();
    for (i = 0; i < MAX_CONN; i++) {
        struct conn *c = conns[i];

        if (c) {
            if (c->fd >= 0)
                close(c->fd);
            free(c->inbuf);
            free(c);
            conns[i] = NULL;
        }
    }
    for (i = 0; i < nservers; i++) {
        free(servers[i]);
        free(server_ips[i]);
    }
    if (udp_fd >= 0)
        close(udp_fd);
    if (listen_fd >= 0)
        close(listen_fd);
    while (easy_pool_n)
        curl_easy_cleanup(easy_pool[--easy_pool_n]);
    curl_multi_cleanup(multi);
    curl_global_cleanup();
    return 0;
}
