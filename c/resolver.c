/* doh-resolver: minimal DNS-over-HTTPS forwarding resolver.
 *
 * Listens for DNS queries on UDP and TCP (default port 53) and forwards
 * them verbatim to DoH endpoints using libcurl multi. Responses are
 * relayed as-is; when every upstream fails, SERVFAIL is returned so
 * clients never hang.
 *
 * Usage: doh-resolver [port] [bind-address]
 *   defaults: port 53, bind 0.0.0.0
 *
 * Upstreams, in order of precedence:
 *   1. /etc/doh-resolver/servers (one URL per line), explicit override
 *   2. server_names from /etc/dnscrypt-proxy/dnscrypt-proxy.toml, mapped
 *      to DoH URLs through /var/cache/dnscrypt-proxy/public-resolvers.md
 *   3. compiled-in defaults below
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
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_DNS 65535
#define MAX_CONN 32
#define MAX_SERVERS 16
#define SERVERS_FILE "/etc/doh-resolver/servers"
#define TOML_FILE "/etc/dnscrypt-proxy/dnscrypt-proxy.toml"
#define RESOLVERS_CACHE "/var/cache/dnscrypt-proxy/public-resolvers.md"

static const char *builtin_servers[] = {
    "https://1.1.1.1/dns-query",
    "https://dns.google/dns-query",
    "https://dns.quad9.net/dns-query",
};

static char *servers[MAX_SERVERS];
static int nservers;
static CURLM *multi;
static int udp_fd = -1, listen_fd = -1;
static volatile sig_atomic_t stop;

struct conn;

struct request {
    CURL *easy;
    struct curl_slist *headers;
    int is_tcp;
    int server;
    struct sockaddr_storage addr;
    socklen_t addrlen;
    struct conn *conn;
    unsigned char *query;
    size_t qlen;
    unsigned char *resp;
    size_t rlen, rcap;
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

static void on_signal(int sig)
{
    (void)sig;
    stop = 1;
}

/* ---------- upstream list ---------- */

static void add_server(const char *url)
{
    int i;

    if (nservers >= MAX_SERVERS)
        return;
    for (i = 0; i < nservers; i++)
        if (!strcmp(servers[i], url))
            return;
    servers[nservers++] = strdup(url);
}

static char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "r");
    char *buf;
    long sz;

    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (sz = ftell(f)) <= 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[sz] = 0;
    *len = (size_t)sz;
    fclose(f);
    return buf;
}

static int b64val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '-' || c == '+')
        return 62;
    if (c == '_' || c == '/')
        return 63;
    return -1;
}

static size_t b64decode(const char *in, unsigned char *out, size_t cap)
{
    size_t o = 0;
    uint32_t val = 0;
    int valb = -8;

    for (; *in && *in != '='; in++) {
        int v = b64val((unsigned char)*in);

        if (v < 0)
            break;
        val = (val << 6) + (uint32_t)v;
        valb += 6;
        if (valb >= 0) {
            if (o < cap)
                out[o++] = (unsigned char)((val >> valb) & 0xFF);
            valb -= 8;
        }
    }
    return o;
}

static int hostname_char(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '-';
}

/* Extract a DoH URL from a decoded sdns stamp, or NULL for other types.
 * DoH stamps carry a length-prefixed hostname immediately followed by a
 * length-prefixed "/dns-query" path; DNSCrypt stamps contain neither. */
static char *doh_url_from_stamp(const unsigned char *d, size_t n)
{
    static const char suffix[] = "/dns-query";
    size_t i;

    for (i = 0; i + sizeof suffix - 1 <= n; i++) {
        size_t start, hostlen, off;
        char *url;

        if (memcmp(d + i, suffix, sizeof suffix - 1) != 0)
            continue;
        if (i == 0 || d[i - 1] != sizeof suffix - 1)
            continue; /* path length prefix */
        start = i - 1;
        while (start > 0 && hostname_char(d[start - 1]))
            start--;
        hostlen = i - 1 - start;
        if (hostlen == 0 || hostlen > 255)
            continue;
        if (start == 0 || d[start - 1] != hostlen)
            continue; /* missing length prefix: not a hostname field */
        url = malloc(8 + hostlen + sizeof suffix);
        if (!url)
            return NULL;
        memcpy(url, "https://", 8);
        off = 8;
        memcpy(url + off, d + start, hostlen);
        off += hostlen;
        memcpy(url + off, suffix, sizeof suffix - 1);
        off += sizeof suffix - 1;
        url[off] = 0;
        return url;
    }
    return NULL;
}

static void add_servers_for_name(char *md, const char *name)
{
    char header[300];
    char *sec, *end, *s;
    size_t secend;

    snprintf(header, sizeof header, "\n## %s\n", name);
    sec = strstr(md, header);
    if (!sec) {
        fprintf(stderr, "upstream '%s' not found in resolver cache\n", name);
        return;
    }
    sec += strlen(header);
    end = strstr(sec, "\n## ");
    secend = end ? (size_t)(end - md) : strlen(md);
    s = sec;
    while (s < md + secend) {
        char *st = strstr(s, "sdns://");
        char *e, tmp[4096];
        unsigned char dec[3072];
        size_t slen, dlen;
        char *url;

        if (!st || st >= md + secend)
            break;
        st += 7;
        e = st;
        while (e < md + secend && *e != '\n' && *e != '\r' &&
               *e != ' ' && *e != '\t')
            e++;
        slen = (size_t)(e - st);
        if (slen > 0 && slen < sizeof tmp) {
            memcpy(tmp, st, slen);
            tmp[slen] = 0;
            dlen = b64decode(tmp, dec, sizeof dec);
            url = doh_url_from_stamp(dec, dlen);
            if (url) {
                add_server(url);
                free(url);
            }
        }
        s = e;
    }
}

static void servers_from_toml(void)
{
    size_t tlen, mdlen;
    char *toml = read_file(TOML_FILE, &tlen);
    char *p, *lb, *rb, *md;

    (void)tlen;
    if (!toml)
        return;
    p = strstr(toml, "\nserver_names");
    if (!p) {
        free(toml);
        return;
    }
    lb = strchr(p, '[');
    rb = lb ? strchr(lb, ']') : NULL;
    if (!rb) {
        free(toml);
        return;
    }
    md = read_file(RESOLVERS_CACHE, &mdlen);
    if (!md) {
        free(toml);
        return;
    }
    (void)mdlen;
    {
        char *q = lb + 1;

        while (q < rb) {
            char *e;

            if (*q != '\'') {
                q++;
                continue;
            }
            e = strchr(q + 1, '\'');
            if (!e || e > rb)
                break;
            *e = 0;
            add_servers_for_name(md, q + 1);
            q = e + 1;
        }
    }
    free(md);
    free(toml);
}

static int load_servers_file(const char *path)
{
    FILE *f = fopen(path, "r");
    char line[512];

    if (!f)
        return 0;
    while (nservers < MAX_SERVERS && fgets(line, sizeof line, f)) {
        char *p = line, *e;

        while (*p == ' ' || *p == '\t')
            p++;
        e = p + strlen(p);
        while (e > p && (e[-1] == '\n' || e[-1] == '\r' ||
                         e[-1] == ' ' || e[-1] == '\t'))
            *--e = 0;
        if (*p && *p != '#')
            add_server(p);
    }
    fclose(f);
    return nservers > 0;
}

static void load_servers(void)
{
    size_t i;

    if (load_servers_file(SERVERS_FILE)) {
        fprintf(stderr, "using %d upstreams from %s\n", nservers, SERVERS_FILE);
        return;
    }
    servers_from_toml();
    if (nservers) {
        fprintf(stderr, "using %d upstreams derived from %s\n", nservers,
                TOML_FILE);
        return;
    }
    for (i = 0; i < sizeof builtin_servers / sizeof *builtin_servers; i++)
        add_server(builtin_servers[i]);
    fprintf(stderr, "using %d built-in upstreams\n", nservers);
}

/* ---------- request handling ---------- */

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *ud)
{
    struct request *r = ud;
    size_t n = size * nmemb;

    if (r->rlen + n > r->rcap) {
        size_t ncap = (r->rlen + n) * 2;
        unsigned char *p = realloc(r->resp, ncap);

        if (!p)
            return 0;
        r->resp = p;
        r->rcap = ncap;
    }
    memcpy(r->resp + r->rlen, ptr, n);
    r->rlen += n;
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

static void submit_request(struct request *r)
{
    r->easy = curl_easy_init();
    r->headers = curl_slist_append(NULL, "Content-Type: application/dns-message");
    curl_easy_setopt(r->easy, CURLOPT_URL, servers[r->server]);
    curl_easy_setopt(r->easy, CURLOPT_POST, 1L);
    curl_easy_setopt(r->easy, CURLOPT_POSTFIELDS, r->query);
    curl_easy_setopt(r->easy, CURLOPT_POSTFIELDSIZE, (long)r->qlen);
    curl_easy_setopt(r->easy, CURLOPT_HTTPHEADER, r->headers);
    curl_easy_setopt(r->easy, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(r->easy, CURLOPT_WRITEDATA, r);
    curl_easy_setopt(r->easy, CURLOPT_TIMEOUT_MS, 5000L);
    curl_easy_setopt(r->easy, CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    curl_easy_setopt(r->easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(r->easy, CURLOPT_PRIVATE, r);
    curl_multi_add_handle(multi, r->easy);
}

static struct request *new_request(int is_tcp, const unsigned char *q,
                                   size_t qlen, const struct sockaddr_storage *addr,
                                   socklen_t alen, struct conn *c)
{
    struct request *r = calloc(1, sizeof *r);

    if (!r)
        return NULL;
    r->is_tcp = is_tcp;
    r->conn = c;
    r->query = malloc(qlen);
    r->rcap = 4096;
    r->resp = malloc(r->rcap);
    if (!r->query || !r->resp) {
        free(r->query);
        free(r->resp);
        free(r);
        return NULL;
    }
    memcpy(r->query, q, qlen);
    r->qlen = qlen;
    if (addr) {
        memcpy(&r->addr, addr, alen);
        r->addrlen = alen;
    }
    r->next = requests;
    requests = r;
    submit_request(r);
    return r;
}

static void cleanup_request(struct request *r)
{
    struct request **pp = &requests;

    while (*pp && *pp != r)
        pp = &(*pp)->next;
    if (*pp)
        *pp = r->next;
    if (r->easy) {
        curl_multi_remove_handle(multi, r->easy);
        curl_easy_cleanup(r->easy);
    }
    if (r->headers)
        curl_slist_free_all(r->headers);
    free(r->query);
    free(r->resp);
    free(r);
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

static void conn_parse(struct conn *c);

static void finish_request(struct request *r, int ok)
{
    if (!ok && r->server + 1 < nservers) {
        /* try the next upstream */
        r->server++;
        r->rlen = 0;
        curl_multi_remove_handle(multi, r->easy);
        curl_easy_cleanup(r->easy);
        r->easy = NULL;
        curl_slist_free_all(r->headers);
        r->headers = NULL;
        submit_request(r);
        return;
    }
    if (ok) {
        if (r->is_tcp)
            send_tcp(r->conn, r->resp, r->rlen);
        else
            sendto(udp_fd, r->resp, r->rlen, 0,
                   (struct sockaddr *)&r->addr, r->addrlen);
    } else {
        unsigned char sf[MAX_DNS];
        size_t sfl = make_servfail(sf, r->query, r->qlen);

        if (sfl) {
            if (r->is_tcp)
                send_tcp(r->conn, sf, sfl);
            else
                sendto(udp_fd, sf, sfl, 0,
                       (struct sockaddr *)&r->addr, r->addrlen);
        }
    }
    if (r->is_tcp) {
        struct conn *c = r->conn;

        c->busy = 0;
        c->req = NULL;
        if (c->used) {
            /* drop the consumed query, then parse any pipelined next one */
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
            conn_parse(c);
        } else {
            free(c->inbuf);
            free(c);
        }
    }
    cleanup_request(r);
}

static void read_completions(void)
{
    int left;
    CURLMsg *msg;

    while ((msg = curl_multi_info_read(multi, &left))) {
        struct request *r = NULL;
        long code = 0;
        int ok;

        if (msg->msg != CURLMSG_DONE)
            continue;
        curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &r);
        curl_easy_getinfo(msg->easy_handle, CURLINFO_RESPONSE_CODE, &code);
        ok = (msg->data.result == CURLE_OK && code == 200 && r->rlen > 0);
        if (!ok)
            fprintf(stderr, "upstream %s failed: %s (http %ld)\n",
                    servers[r->server], curl_easy_strerror(msg->data.result),
                    code);
        finish_request(r, ok);
    }
}

static void conn_parse(struct conn *c)
{
    size_t qlen;

    if (c->busy || c->fd < 0 || c->inlen < 2)
        return;
    qlen = ((size_t)c->inbuf[0] << 8) | c->inbuf[1];
    if (qlen < 12) {
        close_conn(c);
        return;
    }
    if (c->inlen < 2 + qlen)
        return; /* wait for the rest */
    if (!new_request(1, c->inbuf + 2, qlen, NULL, 0, c)) {
        close_conn(c);
        return;
    }
    c->busy = 1;
}

static void handle_udp(void)
{
    unsigned char buf[MAX_DNS];
    struct sockaddr_storage cli;
    socklen_t alen = sizeof cli;
    ssize_t n = recvfrom(udp_fd, buf, sizeof buf, 0,
                         (struct sockaddr *)&cli, &alen);

    if (n < 12)
        return;
    if (!new_request(0, buf, (size_t)n, &cli, alen, NULL))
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
    int port = argc > 1 ? atoi(argv[1]) : 53;
    const char *bind_addr = argc > 2 ? argv[2] : "0.0.0.0";
    int i;

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    load_servers();
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != 0) {
        fprintf(stderr, "curl_global_init failed\n");
        return 1;
    }
    multi = curl_multi_init();
    udp_fd = make_udp(port, bind_addr);
    listen_fd = make_tcp_listener(port, bind_addr);
    fprintf(stderr, "doh-resolver listening on %s:%d (%d upstreams)\n",
            bind_addr, port, nservers);

    while (!stop) {
        struct curl_waitfd extra[2 + MAX_CONN];
        struct conn *cmap[2 + MAX_CONN];
        int n = 0, numfds = 0, still = 0;

        memset(cmap, 0, sizeof cmap);
        extra[n].fd = udp_fd;
        extra[n].events = POLLIN;
        extra[n].revents = 0;
        n++;
        extra[n].fd = listen_fd;
        extra[n].events = POLLIN;
        extra[n].revents = 0;
        n++;
        for (i = 0; i < MAX_CONN; i++) {
            if (conns[i] && !conns[i]->busy && conns[i]->fd >= 0) {
                extra[n].fd = conns[i]->fd;
                extra[n].events = POLLIN;
                extra[n].revents = 0;
                cmap[n] = conns[i];
                n++;
            }
        }
        curl_multi_poll(multi, extra, (unsigned int)n, 1000, &numfds);
        if (extra[0].revents & POLLIN)
            handle_udp();
        if (extra[1].revents & POLLIN)
            handle_accept();
        for (i = 2; i < n; i++) {
            struct conn *c = cmap[i];

            if (!c || c->fd < 0)
                continue;
            if (extra[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                close_conn(c);
                continue;
            }
            if (extra[i].revents & POLLIN)
                handle_conn_read(c);
        }
        curl_multi_perform(multi, &still);
        read_completions();
    }
    while (requests)
        cleanup_request(requests);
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
    for (i = 0; i < nservers; i++)
        free(servers[i]);
    if (udp_fd >= 0)
        close(udp_fd);
    if (listen_fd >= 0)
        close(listen_fd);
    curl_multi_cleanup(multi);
    curl_global_cleanup();
    return 0;
}
