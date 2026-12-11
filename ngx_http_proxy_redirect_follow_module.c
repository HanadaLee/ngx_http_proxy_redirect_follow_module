
/*
 * Copyright (C) Hanada
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_proxy_filter_module.h>
#if (NGX_EXPR)
#include <ngx_http_expr_module.h>
#endif


#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
extern ngx_module_t  ngx_http_slice_filter_module;

typedef struct ngx_http_proxy_redirect_follow_slice_s
    ngx_http_proxy_redirect_follow_slice_t;
#endif


typedef struct {
    ngx_array_t                             *enabled;
    ngx_array_t                             *preserve_method;
    ngx_array_t                             *bypass;
    ngx_array_t                             *statuses;
    ngx_array_t                             *location;
    ngx_array_t                             *host;
#if (NGX_HTTP_SSL)
    ngx_array_t                             *ssl_name;
#endif
    ngx_array_t                             *max_redirects;
#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
    ngx_flag_t                               slice_reuse;
#endif
    unsigned                                 may_follow:1;
} ngx_http_proxy_redirect_follow_loc_conf_t;


typedef struct {
    ngx_uint_t                               hops;
    ngx_str_t                                redirects;
    ngx_str_t                                location;
    ngx_str_t                                ssl_server_name;
    ngx_str_t                                uri;
    ngx_str_t                                host;
    ngx_str_t                                method;
    ngx_uint_t                               cross_origin;
    ngx_uint_t                               discard_body;
#if (NGX_HTTP_CACHE)
    time_t                                   cache_deadline;
#endif
#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
    ngx_http_proxy_redirect_follow_slice_t  *slice;
    unsigned                                 inherited:1;
#if (NGX_HTTP_CACHE)
    unsigned                                 no_cache:1;
#endif
#endif
    ngx_http_handler_pt                      create_request;
#if (NGX_HTTP_SSL)
    ngx_http_upstream_conf_t                *base_conf;
#endif
} ngx_http_proxy_redirect_follow_ctx_t;


typedef struct {
    ngx_str_t                                uri;
    ngx_str_t                                authority;
    ngx_http_upstream_resolved_t            *resolved;
    ngx_uint_t                               ssl;
} ngx_http_proxy_redirect_follow_target_t;


#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)

struct ngx_http_proxy_redirect_follow_slice_s {
    void                                    *chain;
    ngx_http_proxy_redirect_follow_ctx_t    *source;
    ngx_http_upstream_conf_t                *conf;
    ngx_http_upstream_resolved_t             resolved;
    ngx_str_t                                schema;
    ngx_str_t                                authority;
    ngx_str_t                                port;
    ngx_uint_t                               ssl;
};

#endif


static ngx_int_t ngx_http_proxy_redirect_follow_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_http_proxy_redirect_follow_init(ngx_conf_t *cf);
static void *ngx_http_proxy_redirect_follow_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_proxy_redirect_follow_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child);
static char *ngx_http_proxy_redirect_follow_set(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static ngx_int_t ngx_http_proxy_redirect_follow_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);


static ngx_command_t  ngx_http_proxy_redirect_follow_commands[] = {

    { ngx_string("proxy_redirect_follow"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
      ngx_http_proxy_redirect_follow_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, enabled),
      NULL },

    { ngx_string("proxy_redirect_follow_preserve_method"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
      ngx_http_proxy_redirect_follow_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, preserve_method),
      NULL },

    { ngx_string("proxy_redirect_follow_bypass"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_set_predicate_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, bypass),
      NULL },

    { ngx_string("proxy_redirect_follow_statuses"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_1MORE,
      ngx_http_proxy_redirect_follow_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, statuses),
      NULL },

    { ngx_string("proxy_redirect_follow_location"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
      ngx_http_proxy_redirect_follow_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, location),
      NULL },

    { ngx_string("proxy_redirect_follow_host"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
      ngx_http_proxy_redirect_follow_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, host),
      NULL },

#if (NGX_HTTP_SSL)
    { ngx_string("proxy_redirect_follow_ssl_name"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
      ngx_http_proxy_redirect_follow_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, ssl_name),
      NULL },
#endif

    { ngx_string("proxy_redirect_follow_max_redirects"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
      ngx_http_proxy_redirect_follow_set,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, max_redirects),
      NULL },

#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
    { ngx_string("proxy_redirect_follow_slice_reuse"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_redirect_follow_loc_conf_t, slice_reuse),
      NULL },
#endif

      ngx_null_command
};


static ngx_http_module_t  ngx_http_proxy_redirect_follow_module_ctx = {
    ngx_http_proxy_redirect_follow_add_variables,    /* preconfiguration */
    ngx_http_proxy_redirect_follow_init,             /* postconfiguration */

    NULL,                                            /* create main conf */
    NULL,                                            /* init main conf */

    NULL,                                            /* create server conf */
    NULL,                                            /* merge server conf */

    ngx_http_proxy_redirect_follow_create_loc_conf,  /* create location conf */
    ngx_http_proxy_redirect_follow_merge_loc_conf    /* merge location conf */
};


ngx_module_t  ngx_http_proxy_redirect_follow_module = {
    NGX_MODULE_V1,
    &ngx_http_proxy_redirect_follow_module_ctx,      /* module context */
    ngx_http_proxy_redirect_follow_commands,         /* module directives */
    NGX_HTTP_MODULE,                                 /* module type */
    NULL,                                            /* init master */
    NULL,                                            /* init module */
    NULL,                                            /* init process */
    NULL,                                            /* init thread */
    NULL,                                            /* exit thread */
    NULL,                                            /* exit process */
    NULL,                                            /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_variable_t  ngx_http_proxy_redirect_follow_variables[] = {

    { ngx_string("proxy_redirect_follow_redirects"), NULL,
      ngx_http_proxy_redirect_follow_variable,
      offsetof(ngx_http_proxy_redirect_follow_ctx_t, redirects),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("proxy_redirect_follow_location"), NULL,
      ngx_http_proxy_redirect_follow_variable,
      offsetof(ngx_http_proxy_redirect_follow_ctx_t, location),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("proxy_redirect_follow_host"), NULL,
      ngx_http_proxy_redirect_follow_variable,
      offsetof(ngx_http_proxy_redirect_follow_ctx_t, host),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("proxy_redirect_follow_ssl_server_name"), NULL,
      ngx_http_proxy_redirect_follow_variable,
      offsetof(ngx_http_proxy_redirect_follow_ctx_t, ssl_server_name),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

      ngx_http_null_variable
};


static ngx_str_t  ngx_http_proxy_redirect_follow_credentials[] = {
    ngx_string("Authorization"),
    ngx_string("Cookie"),
    ngx_string("Proxy-Authorization"),
    ngx_null_string
};


static void *
ngx_http_proxy_redirect_follow_value(ngx_http_request_t *r,
    ngx_array_t *entries)
{
    if (entries == NULL) {
        return NULL;
    }

#if (NGX_EXPR)
    return ngx_http_get_expr_ptr_value(r, entries);
#else
    return entries->elts;
#endif
}


static ngx_int_t
ngx_http_proxy_redirect_follow_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char                                *p;
    ngx_str_t                             *value;
    ngx_http_proxy_redirect_follow_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_redirect_follow_module);
    v->no_cacheable = 1;

    if (data == offsetof(ngx_http_proxy_redirect_follow_ctx_t, redirects)) {
        if (ctx == NULL || ctx->hops == 0) {
            v->data = (u_char *) "0";
            v->len = 1;
            v->valid = 1;
            v->not_found = 0;

            return NGX_OK;
        }

        if (ctx->redirects.len == 0) {
            p = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
            if (p == NULL) {
                return NGX_ERROR;
            }

            ctx->redirects.data = p;
            ctx->redirects.len = ngx_sprintf(p, "%ui", ctx->hops) - p;
        }
    }

    if (ctx == NULL || !ctx->hops) {
        v->not_found = 1;
        return NGX_OK;
    }

    value = (ngx_str_t *) ((u_char *) ctx + data);
    if (value->len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

#if (NGX_HTTP_SSL)
    if (value == &ctx->ssl_server_name) {
        ngx_http_upstream_conf_t  *ucf;

        if (r->upstream == NULL) {
            v->not_found = 1;
            return NGX_OK;
        }

        ucf = r->upstream->conf;
#if (NGX_EXT && NGX_EXPR)
        if (ucf->ssl_server_name_conf != NULL
            && ucf->ssl_server_name_conf != NGX_CONF_UNSET_PTR)
        {
            if (!ngx_http_get_expr_flag_value(r, ucf->ssl_server_name_conf)) {
                v->not_found = 1;
                return NGX_OK;
            }

        } else
#endif
        if (!ucf->ssl_server_name) {
            v->not_found = 1;
            return NGX_OK;
        }
    }
#endif

    v->data = value->data;
    v->len = value->len;
    v->valid = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *v, *var;

    for (v = ngx_http_proxy_redirect_follow_variables; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


static ngx_uint_t
ngx_http_proxy_redirect_follow_str_case_eq(ngx_str_t *value, const char *s)
{
    return value->len == ngx_strlen(s)
           && ngx_strncasecmp(value->data, (u_char *) s, value->len) == 0;
}


static ngx_str_t *
ngx_http_proxy_redirect_follow_find_header(ngx_list_t *headers,
    const char *name)
{
    ngx_uint_t        i;
    ngx_str_t        *value;
    ngx_table_elt_t  *h;
    ngx_list_part_t  *part;

    value = NULL;

    for (part = &headers->part; part; part = part->next) {
        h = part->elts;

        for (i = 0; i < part->nelts; i++, h++) {
            if (h->hash
                && ngx_http_proxy_redirect_follow_str_case_eq(&h->key, name))
            {
                if (value) {
                    return NULL;
                }

                value = &h->value;
            }
        }
    }

    return value;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_create_request(ngx_http_request_t *r)
{
    off_t                                  length;
    ngx_int_t                              rc;
    ngx_uint_t                             chunked, discard;
    ngx_http_request_body_t               *body;
    ngx_http_proxy_redirect_follow_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_redirect_follow_module);
    if (!ctx->discard_body) {
        return ctx->create_request(r);
    }

    body = r->request_body;
    length = r->headers_in.content_length_n;
    chunked = r->headers_in.chunked;
    discard = r->discard_body;

    r->request_body = NULL;
    r->upstream->request_bufs = NULL;
    r->headers_in.content_length_n = -1;
    r->headers_in.chunked = 0;
    r->discard_body = 1;

    rc = ctx->create_request(r);

    r->discard_body = discard;
    r->headers_in.chunked = chunked;
    r->headers_in.content_length_n = length;
    r->request_body = body;

    return rc;
}


static ngx_uint_t
ngx_http_proxy_redirect_follow_match_header(ngx_table_elt_t *h,
    ngx_str_t *names)
{
    for ( /* void */; names->len; names++) {
        if (h->key.len == names->len
            && ngx_strncasecmp(h->key.data, names->data, names->len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_request_filter(ngx_http_request_t *r,
    ngx_http_proxy_filter_ctx_t *f)
{
    ngx_uint_t                             i;
    ngx_table_elt_t                       *h;
    ngx_str_t                             *credentials;
    ngx_list_part_t                       *part;
    ngx_http_proxy_ctx_t                  *pctx;
    ngx_http_proxy_redirect_follow_ctx_t  *ctx;

    static ngx_str_t  content[] = {
        ngx_string("Content-Length"),
        ngx_string("Content-Type"),
        ngx_string("Content-Encoding"),
        ngx_string("Content-Language"),
        ngx_string("Content-Location"),
        ngx_string("Transfer-Encoding"),
        ngx_null_string
    };

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_redirect_follow_module);
    if (ctx == NULL || !ctx->hops) {
        return NGX_DECLINED;
    }

    if (ngx_http_proxy_filter_set_uri(r, f, &ctx->uri) != NGX_OK
        || ngx_http_proxy_filter_set_method(r, f, &ctx->method) != NGX_OK)
    {
        return NGX_ERROR;
    }

    pctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
    pctx->filter_host = ctx->host;
    credentials = ngx_http_proxy_redirect_follow_credentials;

    for (part = &f->headers->part; part; part = part->next) {
        h = part->elts;

        for (i = 0; i < part->nelts; i++, h++) {
            if (!h->hash) {
                continue;
            }

            if ((ctx->cross_origin
                 && ngx_http_proxy_redirect_follow_match_header(h, credentials))
                || (ctx->discard_body
                    && ngx_http_proxy_redirect_follow_match_header(h, content)))
            {
                h->hash = 0;
            }
        }
    }

    return NGX_DECLINED;
}


#if (NGX_HTTP_CACHE)

static time_t
ngx_http_proxy_redirect_follow_cache_valid(ngx_http_upstream_t *u)
{
    u_char           *p, *q, *last, *end;
    ngx_uint_t        i, shared, seen_age, seen_date, seen_cc;
    ngx_int_t         n, ttl;
    time_t            age, date, now;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    static ngx_str_t  exclude[] = {
        ngx_string("Set-Cookie"),
        ngx_string("Vary"),
        ngx_string("Pragma"),
        ngx_string("CDN-Cache-Control"),
        ngx_string("X-Accel-Expires"),
        ngx_string("WWW-Authenticate"),
        ngx_null_string
    };

    ttl = -1;
    shared = 0;
    age = 0;
    date = 0;
    seen_age = 0;
    seen_date = 0;
    seen_cc = 0;
    now = ngx_time();

    for (part = &u->headers_in.headers.part; part; part = part->next) {
        h = part->elts;

        for (i = 0; i < part->nelts; i++, h++) {
            if (!h->hash) {
                continue;
            }

            if (ngx_http_proxy_redirect_follow_match_header(h, exclude)) {
                return 0;
            }

            if (ngx_http_proxy_redirect_follow_str_case_eq(&h->key, "Age")) {
                age = ngx_atoi(h->value.data, h->value.len);
                if (seen_age++ || age == NGX_ERROR) {
                    return 0;
                }

                continue;
            }

            if (ngx_http_proxy_redirect_follow_str_case_eq(&h->key, "Date")) {
                if (h->value.len) {
                    date = ngx_parse_http_time(h->value.data, h->value.len);
                    if (seen_date++ || date == NGX_ERROR) {
                        return 0;
                    }
                }

                continue;
            }

            if (!ngx_http_proxy_redirect_follow_str_case_eq(&h->key,
                                                            "Cache-Control"))
            {
                continue;
            }

            seen_cc = 1;
            p = h->value.data;
            last = p + h->value.len;

            while (p < last) {
                q = ngx_strlchr(p, last, ',');
                end = q ? q : last;

                while (p < end && (*p == ' ' || *p == '\t')) { p++; }
                while (p < end && (end[-1] == ' ' || end[-1] == '\t')) {
                    end--;
                }

                if (end - p == 6
                    && ngx_strncasecmp(p, (u_char *) "public", 6) == 0)
                {
                    shared = 1;

                } else {
                    if (end - p > 8
                        && ngx_strncasecmp(p, (u_char *) "max-age=", 8) == 0)
                    {
                        p += 8;

                    } else if (end - p > 9
                        && ngx_strncasecmp(p, (u_char *) "s-maxage=", 9) == 0)
                    {
                        p += 9;
                        shared = 1;

                    } else {
                        return 0;
                    }

                    n = ngx_atoi(p, end - p);
                    if (n <= 0) {
                        return 0;
                    }

                    ttl = ttl == -1 ? n : ngx_min(ttl, n);
                }

                p = q ? q + 1 : last;
            }
        }
    }

    if (!seen_cc) {
        return NGX_MAX_INT_T_VALUE;
    }

    if (seen_date && date < now) {
        age = ngx_max(age, now - date);
    }

    if (!shared || ttl <= age || ttl - age > NGX_MAX_INT_T_VALUE - now) {
        return 0;
    }

    return now + ttl - age;
}


/* Apply cache restrictions from each hop to the original cache entry. */
static void
ngx_http_proxy_redirect_follow_cache(ngx_http_request_t *r,
    ngx_http_upstream_t *u, ngx_http_proxy_redirect_follow_ctx_t *ctx)
{
    time_t                 deadline;
    ngx_uint_t             i;
    ngx_str_t             *credentials;
    ngx_list_part_t       *part;
    ngx_table_elt_t       *h;
    ngx_http_proxy_ctx_t  *pctx;

    if (!u->cacheable) {
        return;
    }

    if (r->headers_in.authorization || r->headers_in.cookie) {
        u->cacheable = 0;
        return;
    }

    pctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
    credentials = ngx_http_proxy_redirect_follow_credentials;

    for (part = &pctx->headers_in.part; part; part = part->next) {
        h = part->elts;

        for (i = 0; i < part->nelts; i++, h++) {
            if (h->hash
                && ngx_http_proxy_redirect_follow_match_header(h, credentials))
            {
                u->cacheable = 0;
                return;
            }
        }
    }

    deadline = ngx_http_proxy_redirect_follow_cache_valid(u);
    if (deadline == 0) {
        u->cacheable = 0;

    } else if (deadline != NGX_MAX_INT_T_VALUE
               && (!ctx->cache_deadline || deadline < ctx->cache_deadline))
    {
        ctx->cache_deadline = deadline;
    }
}

#endif


static ngx_int_t
ngx_http_proxy_redirect_follow_validate_reference(ngx_str_t *s)
{
    u_char  *p, *end, c;

    end = s->data + s->len;

    for (p = s->data; p < end; p++) {
        c = *p;
        if (c == '%') {
            if (end - p < 3 || ngx_hextoi(p + 1, 2) == NGX_ERROR) {
                return NGX_DECLINED;
            }

            p += 2;
            continue;
        }

        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9')
            || (c && ngx_strchr("-._~:/?#[]@!$&'()*+,;=", c)))
        {
            continue;
        }

        return NGX_DECLINED;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_validate_dns_name(ngx_str_t *host)
{
    u_char  *p, *end, *label;

    if (host->len > 254) {
        return NGX_DECLINED;
    }

    label = host->data;
    end = label + host->len;
    if (end[-1] == '.') {
        end--;
    }

    for (p = label; p <= end; p++) {
        if (p != end && *p != '.') {
            if (*p == '[' || *p == ']') {
                return NGX_DECLINED;
            }

            continue;
        }

        if (p == label || p - label > 63 || *label == '-' || p[-1] == '-') {
            return NGX_DECLINED;
        }

        if (p == end) {
            break;
        }

        label = p + 1;
    }

    return NGX_OK;
}


/* RFC 3986, section 5.2.4.  Escaped octets are never decoded. */
static size_t
ngx_http_proxy_redirect_follow_normalize_path(u_char *path, size_t len)
{
    u_char  *p, *q, *end, *segment;

    end = path + len;
    q = path;

    for (p = path; p < end; /* void */) {
        segment = ++p;

        while (p < end && *p != '/') { p++; }

        if (p - segment == 1 && segment[0] == '.') {
            if (p == end) {
                *q++ = '/';
            }

            continue;
        }

        if (p - segment == 2 && segment[0] == '.' && segment[1] == '.') {
            while (q > path && q[-1] != '/') { q--; }

            if (q > path) {
                q--;
            }

            if (p == end) {
                *q++ = '/';
            }

            continue;
        }

        *q++ = '/';
        ngx_memmove(q, segment, p - segment);
        q += p - segment;
    }

    return q - path;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_parse_uri(ngx_pool_t *pool, ngx_str_t *value,
    ngx_str_t *base, ngx_http_proxy_redirect_follow_target_t *t, ngx_uint_t ssl)
{
    size_t                         prefix, n;
    u_char                        *p, *end, *query, *path, *a, *q, c;
    ngx_url_t                      url;
    ngx_http_upstream_resolved_t  *ur;

    ngx_memzero(t, sizeof(ngx_http_proxy_redirect_follow_target_t));

    if (value->len == 0
        || ngx_http_proxy_redirect_follow_validate_reference(value) != NGX_OK)
    {
        return NGX_DECLINED;
    }

    p = value->data;
    end = p + value->len;
    q = ngx_strlchr(p, end, '#');
    if (q) {
        end = q;
    }

    a = NULL;
    if (end - p >= 7 && ngx_strncasecmp(p, (u_char *) "http://", 7) == 0) {
        a = p + 7;

    } else if (end - p >= 8
               && ngx_strncasecmp(p, (u_char *) "https://", 8) == 0)
    {
        a = p + 8;
        t->ssl = 1;
    }

    if (a == NULL && end - p >= 2 && p[0] == '/' && p[1] == '/') {
        a = p + 2;
        t->ssl = ssl;
    }

    if (a) {
        for (p = a; p < end && *p != '/' && *p != '?'; p++) {
            c = ngx_tolower(*p);
            if ((c < 'a' || c > 'z') && (c < '0' || c > '9')
                && !ngx_strchr(".-:[]", c))
            {
                return NGX_DECLINED;
            }
        }

        if (p == a || p[-1] == ':') {
            return NGX_DECLINED;
        }

        t->authority.data = a;
        t->authority.len = p - a;

        ngx_memzero(&url, sizeof(ngx_url_t));
        url.url = t->authority;
        url.default_port = t->ssl ? 443 : 80;
        url.no_resolve = 1;

        if (ngx_parse_url(pool, &url) != NGX_OK || !url.host.len
            || !url.port || url.family == AF_UNIX)
        {
            return NGX_DECLINED;
        }

        if (a[0] != '['
            && ngx_http_proxy_redirect_follow_validate_dns_name(&url.host)
               != NGX_OK)
        {
            return NGX_DECLINED;
        }

        /* A bracketed literal must end at ']' or have a numeric port. */
        if (a[0] == '[' && a[url.host.len - 1] != ']') {
            return NGX_DECLINED;
        }

        ur = ngx_pcalloc(pool, sizeof(ngx_http_upstream_resolved_t));
        if (ur == NULL) {
            return NGX_ERROR;
        }

        ur->host = url.host;
        ur->port = url.port;
        ur->no_port = url.no_port;
        if (url.addrs) {
            ur->sockaddr = url.addrs[0].sockaddr;
            ur->socklen = url.addrs[0].socklen;
            ur->name = url.addrs[0].name;
            ur->naddrs = 1;
        }

        t->resolved = ur;

    } else {
        if (p == end) {
            return NGX_DECLINED;
        }

        for (q = p; q < end && *q != '/' && *q != '?'; q++) {
            if (*q == ':') {
                return NGX_DECLINED;
            }
        }
    }

    query = ngx_strlchr(p, end, '?');
    if (query == NULL) {
        query = end;
    }

    prefix = 0;
    if (!a && *p != '/') {
        if (!base->len || base->data[0] != '/') {
            return NGX_DECLINED;
        }

        q = ngx_strlchr(base->data, base->data + base->len, '?');
        prefix = q ? (size_t) (q - base->data) : base->len;
        if (*p != '?') {
            while (prefix && base->data[prefix - 1] != '/') { prefix--; }
        }
    }

    path = ngx_pnalloc(pool, prefix + (end - p) + 1);
    if (path == NULL) {
        return NGX_ERROR;
    }

    q = path;
    if (prefix) {
        q = ngx_cpymem(q, base->data, prefix);
    }

    if (query == p && !prefix) {
        *q++ = '/';

    } else {
        q = ngx_cpymem(q, p, query - p);
    }

    n = ngx_http_proxy_redirect_follow_normalize_path(path, q - path);
    ngx_memcpy(path + n, query, end - query);
    t->uri.data = path;
    t->uri.len = n + (end - query);

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_validate_host(ngx_str_t *host)
{
    u_char  *p, *end, c;

    if (!host->len) {
        return NGX_DECLINED;
    }

    end = host->data + host->len;

    for (p = host->data; p < end; p++) {
        c = ngx_tolower(*p);
        if ((c < 'a' || c > 'z') && (c < '0' || c > '9')
            && (c == 0 || ngx_strchr("-._:[]", c) == NULL))
        {
            return NGX_DECLINED;
        }
    }

    return NGX_OK;
}


static ngx_str_t
ngx_http_proxy_redirect_follow_port(ngx_str_t authority, ngx_uint_t ssl)
{
    u_char    *p, *end;
    ngx_str_t  port;

    end = authority.data + authority.len;

    for (p = end; p > authority.data; /* void */) {
        p--;
        if (*p == ']') {
            break;
        }

        if (*p == ':') {
            port.data = p + 1;
            port.len = end - port.data;

            return port;
        }
    }

    if (ssl) {
        ngx_str_set(&port, "443");

    } else {
        ngx_str_set(&port, "80");
    }

    return port;
}


static ngx_uint_t
ngx_http_proxy_redirect_follow_same_origin(ngx_str_t *a, ngx_str_t *b,
    ngx_uint_t ssl)
{
    size_t     alen, blen;
    ngx_str_t  ap, bp;

    ap = ngx_http_proxy_redirect_follow_port(*a, ssl);
    bp = ngx_http_proxy_redirect_follow_port(*b, ssl);
    alen = a->len;
    blen = b->len;
    if (alen > ap.len && a->data + alen == ap.data + ap.len) {
        alen -= ap.len + 1;
    }

    if (blen > bp.len && b->data + blen == bp.data + bp.len) {
        blen -= bp.len + 1;
    }

    return alen == blen && ngx_strncasecmp(a->data, b->data, alen) == 0
           && ngx_atoi(ap.data, ap.len) == ngx_atoi(bp.data, bp.len);
}


#if (NGX_HTTP_SSL)

static ngx_int_t
ngx_http_proxy_redirect_follow_ssl_conf(ngx_http_request_t *r,
    ngx_http_proxy_redirect_follow_loc_conf_t *conf,
    ngx_http_upstream_conf_t **upstream, ngx_str_t host,
    ngx_str_t *server_name)
{
    ngx_int_t                  rc;
    in_port_t                  port;
    ngx_str_t                  name;
    ngx_http_complex_value_t  *cv;
    ngx_http_upstream_conf_t  *ucf;
#if (NGX_HAVE_INET6)
    u_char                    *p, addr6[16];
#endif

    name = host;

    cv = ngx_http_proxy_redirect_follow_value(r, conf->ssl_name);
    if (cv && ngx_http_complex_value(r, cv, &name) != NGX_OK) {
        return NGX_ERROR;
    }

#if (NGX_HAVE_INET6)
    /* The upstream TLS verifier expects bracketed IPv6 literals. */
    if (name.len && name.data[0] != '['
        && ngx_inet6_addr(name.data, name.len, addr6) == NGX_OK)
    {
        p = ngx_pnalloc(r->pool, name.len + 2);
        if (p == NULL) {
            return NGX_ERROR;
        }

        (void) ngx_sprintf(p, "[%V]", &name);
        name.data = p;
        name.len += 2;
    }
#endif

    if (name.len) {
        rc = ngx_http_validate_host(&name, &port, r->pool, 0);
        if (rc != NGX_OK) {
            return rc == NGX_ERROR ? NGX_ERROR : NGX_HTTP_BAD_GATEWAY;
        }
    }

    ucf = ngx_palloc(r->pool, sizeof(ngx_http_upstream_conf_t));
    cv = ngx_pcalloc(r->pool, sizeof(ngx_http_complex_value_t));
    if (ucf == NULL || cv == NULL) {
        return NGX_ERROR;
    }

    *ucf = **upstream;
    cv->value = name;
    ucf->ssl_name = cv;
#if (NGX_EXT && NGX_EXPR)
    ucf->ssl_name_conf = NULL;
#endif

    if (!name.len || name.data[0] == '['
        || ngx_inet_addr(name.data, name.len) != INADDR_NONE
        || ngx_http_proxy_redirect_follow_str_case_eq(&name, "255.255.255.255"))
    {
        ucf->ssl_server_name = 0;
#if (NGX_EXT && NGX_EXPR)
        ucf->ssl_server_name_conf = NULL;
#endif

    } else {
        *server_name = name;
    }

    *upstream = ucf;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_ssl_peer(ngx_http_request_t *r, ngx_str_t *name,
    ngx_http_upstream_resolved_t **resolved)
{
    const char                    *sni;
    ngx_peer_connection_t         *pc;
    ngx_http_upstream_resolved_t  *ur;

    pc = &r->upstream->peer;
    if (pc->connection == NULL || pc->connection->ssl == NULL
        || pc->sockaddr == NULL)
    {
        return NGX_ERROR;
    }

    sni = SSL_get_servername(pc->connection->ssl->connection,
                             TLSEXT_NAMETYPE_host_name);

    if (sni && ngx_strlen(sni) == name->len
        && ngx_strncasecmp((u_char *) sni, name->data, name->len) == 0)
    {
        return NGX_OK;
    }

    /* The balancer may release the selected address when this hop finishes. */
    ur = ngx_pcalloc(r->pool, sizeof(ngx_http_upstream_resolved_t));
    if (ur == NULL) {
        return NGX_ERROR;
    }

    ur->sockaddr = ngx_palloc(r->pool, pc->socklen + NGX_SOCKADDR_STRLEN);
    if (ur->sockaddr == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(ur->sockaddr, pc->sockaddr, pc->socklen);
    ur->socklen = pc->socklen;
    ur->host = *name;
    ur->port = ngx_inet_get_port(ur->sockaddr);
    ur->naddrs = 1;
    ur->name.data = (u_char *) ur->sockaddr + ur->socklen;
    ur->name.len = ngx_sock_ntop(ur->sockaddr, ur->socklen, ur->name.data,
                                 NGX_SOCKADDR_STRLEN, 1);
    *resolved = ur;

    return NGX_OK;
}

#endif


static ngx_int_t
ngx_http_proxy_redirect_follow_response(ngx_http_request_t *r)
{
    u_char                                     *mask;
    ngx_int_t                                   rc, limit;
    ngx_uint_t                                  status, ssl, discard;
    ngx_str_t                                   method, text, location, host;
    ngx_str_t                                  *header;
    ngx_http_upstream_t                        *u;
    ngx_http_proxy_redirect_follow_ctx_t       *ctx;
    ngx_http_proxy_redirect_follow_loc_conf_t  *conf;
    ngx_http_proxy_redirect_follow_target_t     target;
    ngx_http_complex_value_t                   *cv;
    ngx_http_proxy_ctx_t                       *pctx;
    ngx_http_proxy_loc_conf_t                  *plcf;
    ngx_http_upstream_resolved_t               *ur;
    ngx_http_upstream_conf_t                   *upstream;
    ngx_http_upstream_srv_conf_t               *group;
#if (NGX_HTTP_SSL)
    ngx_str_t                                   server_name;
    ngx_http_upstream_resolved_t               *peer;
#endif

    u = r->upstream;
    status = u->headers_in.status_n;
    conf = ngx_http_get_module_loc_conf(r,
                                        ngx_http_proxy_redirect_follow_module);

    cv = ngx_http_proxy_redirect_follow_value(r, conf->enabled);
    if (cv == NULL || cv->value.len != 2 || r->header_sent || u->upgrade
        || u->store || r->headers_in.upgrade)
    {
        return NGX_DECLINED;
    }

    rc = ngx_http_test_predicates(r, conf->bypass);
    if (rc != NGX_OK) {
        return rc;
    }

    mask = ngx_http_proxy_redirect_follow_value(r, conf->statuses);
    if (mask) {
        if (!(mask[(status - 300) / 8] & (1 << ((status - 300) % 8)))) {
            return NGX_DECLINED;
        }

    } else if (status != 301 && status != 302 && status != 307 && status != 308)
    {
        return NGX_DECLINED;
    }

    cv = ngx_http_proxy_redirect_follow_value(r, conf->location);
    if (cv) {
        if (ngx_http_complex_value(r, cv, &location) != NGX_OK) {
            return NGX_ERROR;
        }

    } else {
        header = ngx_http_proxy_redirect_follow_find_header(
                                         &u->headers_in.headers, "Location");
        if (header == NULL) {
            return NGX_DECLINED;
        }

        location = *header;
    }

    rc = ngx_http_proxy_redirect_follow_parse_uri(r->pool, &location, &u->uri,
                                                  &target, u->ssl);
    if (rc != NGX_OK) {
        return rc;
    }

#if !(NGX_HTTP_SSL)
    if (target.ssl) {
        return NGX_DECLINED;
    }
#endif

    plcf = ngx_http_get_module_loc_conf(r, ngx_http_proxy_module);
    method = u->method;
    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_redirect_follow_module);

    discard = ctx && ctx->discard_body;
    cv = ngx_http_proxy_redirect_follow_value(r, conf->preserve_method);

    if (cv == NULL || cv->value.len != 2) {
        switch (status) {

        case NGX_HTTP_MOVED_PERMANENTLY:
        case NGX_HTTP_MOVED_TEMPORARILY:
            if (ngx_http_proxy_redirect_follow_str_case_eq(&method, "POST")) {
                discard = 1;
            }
            break;

        case NGX_HTTP_SEE_OTHER:
            if (!ngx_http_proxy_redirect_follow_str_case_eq(&method, "HEAD")
                && !ngx_http_proxy_redirect_follow_str_case_eq(&method, "GET"))
            {
                discard = 1;
            }
            break;
        }
    }

    if (discard) {
        ngx_str_set(&method, "GET");
    }

    if (!discard && plcf->body_values == NULL && r->request_body_no_buffering
        && (r->reading_body || r->headers_in.content_length_n > 0))
    {
        return NGX_DECLINED;
    }

    cv = ngx_http_proxy_redirect_follow_value(r, conf->max_redirects);
    limit = 5;
    if (cv) {
        if (ngx_http_complex_value(r, cv, &text) != NGX_OK) {
            return NGX_ERROR;
        }

        limit = ngx_atoi(text.data, text.len);
        if (limit == NGX_ERROR) {
            return NGX_ERROR;
        }
    }

    if ((ctx ? ctx->hops : 0) >= (ngx_uint_t) limit) {
        return NGX_HTTP_BAD_GATEWAY;
    }

    if (ctx == NULL) {
        ctx = ngx_pcalloc(r->pool,
                          sizeof(ngx_http_proxy_redirect_follow_ctx_t));
        if (ctx == NULL) {
            return NGX_ERROR;
        }

        ngx_http_set_ctx(r, ctx, ngx_http_proxy_redirect_follow_module);
    }

    ur = target.resolved;
    ssl = ur ? target.ssl : u->ssl;
    group = ur ? NULL : u->upstream;

    pctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
    if (ur) {
        host = pctx->vars.host_header;

        if (ssl != u->ssl
            || !ngx_http_proxy_redirect_follow_same_origin(&host,
                                                           &target.authority,
                                                           ssl))
        {
            ctx->cross_origin = 1;
        }

        host = target.authority;

    } else {
        if (ctx->hops) {
            host = ctx->host;

        } else if (r->headers_in.host) {
            host = r->headers_in.host->value;

        } else {
            host = pctx->filter_host;
        }

        if (group == NULL && u->resolved) {
            ur = ngx_palloc(r->pool, sizeof(ngx_http_upstream_resolved_t));
            if (ur == NULL) {
                return NGX_ERROR;
            }

            *ur = *u->resolved;
            ur->ctx = NULL;
        }
    }

    cv = ngx_http_proxy_redirect_follow_value(r, conf->host);
    if (cv) {
        if (ngx_http_complex_value(r, cv, &host) != NGX_OK) {
            return NGX_ERROR;
        }

        if (ngx_http_proxy_redirect_follow_validate_host(&host) != NGX_OK) {
            return NGX_HTTP_BAD_GATEWAY;
        }
    }

    upstream = u->conf;

#if (NGX_HTTP_SSL)
    if (ctx->base_conf == NULL) {
        ctx->base_conf = u->conf;
    }

    upstream = ctx->base_conf;
    peer = NULL;
    ngx_str_null(&server_name);

    if (ssl) {
        rc = ngx_http_proxy_redirect_follow_ssl_conf(r, conf, &upstream, host,
                                                     &server_name);
        if (rc != NGX_OK) {
            return rc;
        }

        if (group && server_name.len) {
            rc = ngx_http_proxy_redirect_follow_ssl_peer(r, &server_name,
                                                         &peer);
            if (rc != NGX_OK) {
                return rc;
            }
        }
    }
#endif

    if (group && upstream->upstream != group) {
        ngx_http_upstream_conf_t  *ucf;

        ucf = ngx_palloc(r->pool, sizeof(ngx_http_upstream_conf_t));
        if (ucf == NULL) {
            return NGX_ERROR;
        }

        *ucf = *upstream;
        ucf->upstream = group;
        upstream = ucf;
    }

#if (NGX_HTTP_CACHE)
    ngx_http_proxy_redirect_follow_cache(r, u, ctx);
#endif

    rc = ngx_http_proxy_create_next(r);
    if (rc != NGX_OK) {
        if (u->cleanup != NULL) {
            return rc;
        }

        ngx_http_finalize_request(r, rc);
        return NGX_DONE;
    }

    u = r->upstream;
#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
    ctx->inherited = 0;
#if (NGX_HTTP_CACHE)
    ctx->no_cache = !u->cacheable;
#endif
#endif
    pctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
    u->resolved = ur;
    u->ssl = ssl;
    u->conf = upstream;

    if (ssl) {
        ngx_str_set(&u->schema, "https://");

    } else {
        ngx_str_set(&u->schema, "http://");
    }

    if (target.resolved) {
        pctx->vars.host_header = target.authority;
        pctx->vars.port = ngx_http_proxy_redirect_follow_port(target.authority,
                                                              ssl);
    }

    pctx->vars.schema = u->schema;
    ctx->uri = target.uri;
    ctx->method = method;
    ctx->discard_body = discard;
    ctx->host = host;
#if (NGX_HTTP_SSL)
    ctx->ssl_server_name = server_name;
#endif
    ctx->location = location;
    ctx->redirects.len = 0;
    ctx->hops++;

#if (NGX_HTTP_SSL)
    if (peer) {
#if (NGX_EXT && NGX_EXPR)
        if (upstream->ssl_server_name_conf != NULL
            && upstream->ssl_server_name_conf != NGX_CONF_UNSET_PTR)
        {
            upstream->ssl_server_name = ngx_http_get_expr_flag_value(r,
                                              upstream->ssl_server_name_conf);
            upstream->ssl_server_name_conf = NULL;
        }
#endif

        if (upstream->ssl_server_name) {
            u->resolved = peer;
        }
    }
#endif

    if (discard) {
        r->request_body_no_buffering = 0;
        ctx->create_request = u->create_request;
        u->create_request = ngx_http_proxy_redirect_follow_create_request;
    }

    ngx_http_upstream_init(r);

    return NGX_DONE;
}


#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)

/* Only clones in the same slice chain can consume this route. */
static ngx_int_t
ngx_http_proxy_redirect_follow_save_slice(ngx_http_request_t *r,
    ngx_http_upstream_t *u)
{
    void                                       *chain;
    ngx_http_proxy_redirect_follow_ctx_t       *ctx, *main;
    ngx_http_proxy_redirect_follow_slice_t     *slice;
    ngx_http_proxy_redirect_follow_loc_conf_t  *conf;
    ngx_http_proxy_ctx_t                       *pctx;

    conf = ngx_http_get_module_loc_conf(r,
                                        ngx_http_proxy_redirect_follow_module);
    if (!conf->slice_reuse || r->background || r->main->method != NGX_HTTP_GET
        || (r != r->main && r->parent != r->main)
        || r->loc_conf != r->main->loc_conf)
    {
        return NGX_OK;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_redirect_follow_module);
    if (ctx == NULL || !ctx->hops || ctx->inherited) {
        return NGX_OK;
    }

    chain = ngx_http_get_module_ctx(r->main, ngx_http_slice_filter_module);
    if (chain == NULL
        || chain != ngx_http_get_module_ctx(r, ngx_http_slice_filter_module))
    {
        return NGX_OK;
    }

    main = ngx_http_get_module_ctx(r->main,
                                   ngx_http_proxy_redirect_follow_module);
    if (main == NULL) {
        /* The main request may have served its slice from cache. */
        main = ngx_pcalloc(r->pool,
                           sizeof(ngx_http_proxy_redirect_follow_ctx_t));
        if (main == NULL) {
            return NGX_ERROR;
        }

        ngx_http_set_ctx(r->main, main, ngx_http_proxy_redirect_follow_module);
    }

    slice = main->slice;
    if (slice == NULL) {
        slice = ngx_palloc(r->pool,
                           sizeof(ngx_http_proxy_redirect_follow_slice_t));
        if (slice == NULL) {
            return NGX_ERROR;
        }

        main->slice = slice;
    }

    pctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
    slice->chain = chain;
    slice->source = ctx;
    slice->conf = u->conf;

    ngx_memzero(&slice->resolved, sizeof(ngx_http_upstream_resolved_t));
    if (u->resolved) {
        /* Keep the endpoint, but never a resolver context or its answers. */
        slice->resolved.host = u->resolved->host;
        slice->resolved.port = u->resolved->port;
        slice->resolved.no_port = u->resolved->no_port;
        slice->resolved.sockaddr = u->resolved->sockaddr;
        slice->resolved.socklen = u->resolved->socklen;
        slice->resolved.name = u->resolved->name;
        slice->resolved.naddrs = u->resolved->sockaddr ? 1 : 0;
    }

    slice->ssl = u->ssl;
    slice->schema = u->schema;
    slice->authority = pctx->vars.host_header;
    slice->port = pctx->vars.port;

    return NGX_OK;
}


/* The original cache key and lookup have already been processed here. */
static ngx_int_t
ngx_http_proxy_redirect_follow_create_slice(ngx_http_request_t *r)
{
    ngx_int_t                                   rc;
    ngx_http_upstream_t                        *u;
    ngx_http_complex_value_t                   *cv;
    ngx_http_upstream_resolved_t               *ur;
    ngx_http_proxy_ctx_t                       *pctx;
    ngx_http_proxy_redirect_follow_slice_t     *slice;
    ngx_http_proxy_redirect_follow_ctx_t       *ctx, *source;
    ngx_http_proxy_redirect_follow_loc_conf_t  *conf;

    u = r->upstream;
    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_redirect_follow_module);
    slice = ctx->slice;
    ctx->slice = NULL;
    u->create_request = ctx->create_request;

    conf = ngx_http_get_module_loc_conf(r,
                                        ngx_http_proxy_redirect_follow_module);
    cv = ngx_http_proxy_redirect_follow_value(r, conf->enabled);
    if (cv == NULL || cv->value.len != 2 || u->store
        || r->headers_in.upgrade)
    {
        return u->create_request(r);
    }

    rc = ngx_http_test_predicates(r, conf->bypass);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc == NGX_DECLINED) {
        return u->create_request(r);
    }

    source = slice->source;
    ctx->inherited = 1;
    ctx->hops = source->hops;
    ctx->method = source->method;
    ctx->uri = source->uri;
    ctx->location = source->location;
    ctx->host = source->host;
    ctx->ssl_server_name = source->ssl_server_name;
    ctx->cross_origin = source->cross_origin;
    ctx->discard_body = source->discard_body;
#if (NGX_HTTP_SSL)
    ctx->base_conf = u->conf;
#endif
#if (NGX_HTTP_CACHE)
    ctx->cache_deadline = source->cache_deadline;
    if (source->no_cache) {
        u->cacheable = 0;
    }
#endif

    u->continuation = 1;
    u->conf = slice->conf;
    u->schema = slice->schema;
    u->ssl = slice->ssl;
    u->resolved = NULL;

    if (slice->resolved.host.len) {
        ur = ngx_palloc(r->pool, sizeof(ngx_http_upstream_resolved_t));
        if (ur == NULL) {
            return NGX_ERROR;
        }

        *ur = slice->resolved;
        u->resolved = ur;
    }

    pctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
    pctx->vars.schema = slice->schema;
    pctx->vars.host_header = slice->authority;
    pctx->vars.port = slice->port;

    if (ctx->discard_body) {
        u->create_request = ngx_http_proxy_redirect_follow_create_request;
    }

    return u->create_request(r);
}


static ngx_int_t
ngx_http_proxy_redirect_follow_slice_access(ngx_http_request_t *r,
    ngx_http_proxy_filter_ctx_t *f)
{
    ngx_http_proxy_redirect_follow_ctx_t       *ctx, *main;
    ngx_http_proxy_redirect_follow_loc_conf_t  *conf;

    if (r->parent != r->main || r->background
        || r->upstream->output.tag != (ngx_buf_tag_t) &ngx_http_proxy_module)
    {
        return NGX_DECLINED;
    }

    main = ngx_http_get_module_ctx(r->main,
                                   ngx_http_proxy_redirect_follow_module);
    if (main == NULL || main->slice == NULL
        || ngx_http_get_module_ctx(r, ngx_http_slice_filter_module)
           != main->slice->chain)
    {
        return NGX_DECLINED;
    }

    conf = ngx_http_get_module_loc_conf(r,
                                        ngx_http_proxy_redirect_follow_module);
    if (!conf->slice_reuse || r->loc_conf != r->main->loc_conf) {
        return NGX_DECLINED;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_redirect_follow_ctx_t));
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_http_set_ctx(r, ctx, ngx_http_proxy_redirect_follow_module);
    ctx->slice = main->slice;
    ctx->create_request = r->upstream->create_request;
    r->upstream->create_request = ngx_http_proxy_redirect_follow_create_slice;

    return NGX_DECLINED;
}

#endif


static ngx_int_t
ngx_http_proxy_redirect_follow_header_filter(ngx_http_request_t *r,
    ngx_http_proxy_filter_ctx_t *f)
{
    ngx_uint_t                             status;
    ngx_http_upstream_t                   *u;
    ngx_http_proxy_ctx_t                  *pctx;
#if (NGX_HTTP_CACHE)
    ngx_http_proxy_redirect_follow_ctx_t  *ctx;

    if (r->cached) {
        return NGX_DECLINED;
    }
#endif

    u = r->upstream;
    if (u->output.tag != (ngx_buf_tag_t) &ngx_http_proxy_module) {
        return NGX_DECLINED;
    }

    status = f->headers_in->status_n;
    if (status >= 300 && status < 600) {
        pctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
        pctx->process_response = ngx_http_proxy_redirect_follow_response;
        return NGX_DECLINED;
    }

#if (NGX_HTTP_CACHE)
    if (u->continuation) {
        ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_redirect_follow_module);
        if (ctx) {
            ngx_http_proxy_redirect_follow_cache(r, u, ctx);
        }
    }
#endif

#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
    if (status == NGX_HTTP_PARTIAL_CONTENT && u->continuation
        && ngx_http_proxy_redirect_follow_save_slice(r, u) != NGX_OK)
    {
        return NGX_ERROR;
    }
#endif

    return NGX_DECLINED;
}


#if (NGX_HTTP_CACHE)

static ngx_http_output_header_filter_pt  ngx_http_proxy_redirect_follow_next;


static ngx_int_t
ngx_http_proxy_redirect_follow_cache_header(ngx_http_request_t *r)
{
    time_t                                 valid, now;
    ngx_http_upstream_t                   *u;
    ngx_http_proxy_redirect_follow_ctx_t  *ctx;

    u = r->upstream;
    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_redirect_follow_module);

    if (ctx && ctx->cache_deadline && r->cache && u && u->cacheable) {
        now = ngx_time();
        valid = r->cache->valid_sec;

        if (ctx->cache_deadline <= now) {
            u->cacheable = 0;

        } else if (valid) {
            r->cache->valid_sec = ngx_min(valid, ctx->cache_deadline);

        } else {
#if (NGX_EXT)
            valid = ngx_http_file_cache_valid(r, u->conf->cache_valid,
                                              u->headers_in.status_n);
#else
            valid = ngx_http_file_cache_valid(u->conf->cache_valid,
                                              u->headers_in.status_n);
#endif
            if (valid) {
                r->cache->valid_sec = ngx_min(now + valid, ctx->cache_deadline);
            }
        }
    }

    return ngx_http_proxy_redirect_follow_next(r);
}


static ngx_int_t
ngx_http_proxy_redirect_follow_finalize(ngx_http_request_t *r,
    ngx_http_proxy_filter_ctx_t *f)
{
    ngx_http_proxy_ctx_t  *ctx;

    if (f->rc != NGX_HTTP_BAD_GATEWAY && f->rc != NGX_HTTP_GATEWAY_TIME_OUT) {
        return NGX_DECLINED;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
    if (r->upstream->continuation || (ctx && ctx->process_response)) {
        r->upstream->cacheable = 0;
    }

    return NGX_DECLINED;
}

#endif


static char *
ngx_http_proxy_redirect_follow_set(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_proxy_redirect_follow_loc_conf_t  *flcf = conf;

    u_char                           *mask;
    size_t                            size;
    void                             *value;
    ngx_int_t                         status;
    ngx_uint_t                        i;
    ngx_str_t                        *v, text;
    ngx_array_t                     **slot;
    ngx_http_complex_value_t         *cv;
    ngx_http_compile_complex_value_t  ccv;
#if (NGX_EXPR)
    ngx_conf_expr_ptr_ctx_t          *entry;
    ngx_expr_when_id_t                id;
#endif

    slot = (ngx_array_t **) ((u_char *) conf + cmd->offset);
    v = cf->args->elts;
    text = v[1];
    size = (slot == &flcf->statuses) ? (600 - 300 + 7) / 8
                                     : sizeof(ngx_http_complex_value_t);

#if (NGX_EXPR)
    id = ngx_expr_get_associated_when_id(cf);
    if (*slot == NULL) {
        *slot = ngx_array_create(cf->pool, 1, sizeof(ngx_conf_expr_ptr_ctx_t));
        if (*slot == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    if (ngx_expr_find_ctx(*slot, id, sizeof(ngx_conf_expr_ptr_ctx_t),
                          offsetof(ngx_conf_expr_ptr_ctx_t, expr_id)) != NULL)
    {
        return "is duplicate";
    }

    entry = ngx_array_push(*slot);
    value = ngx_pcalloc(cf->pool, size);
    if (entry == NULL || value == NULL) {
        return NGX_CONF_ERROR;
    }

    entry->expr_id = id;
    entry->value = value;
#else
    if (*slot) {
        return "is duplicate";
    }

    *slot = ngx_array_create(cf->pool, 1, size);
    if (*slot == NULL) {
        return NGX_CONF_ERROR;
    }

    value = ngx_array_push(*slot);
    if (value == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(value, size);
#endif

    if (slot == &flcf->statuses) {
        mask = value;

        for (i = 1; i < cf->args->nelts; i++) {
            status = ngx_atoi(v[i].data, v[i].len);
            if (v[i].len != 3 || status < 300 || status > 599) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid status code \"%V\" in \"%V\"",
                                   &v[i], &cmd->name);

                return NGX_CONF_ERROR;
            }

            status -= 300;
            mask[status / 8] |= 1 << (status % 8);
        }

        return NGX_CONF_OK;
    }

    cv = value;
    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf = cf;
    ccv.value = &text;
    ccv.complex_value = cv;
    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    if (slot == &flcf->enabled || slot == &flcf->preserve_method) {
        if (text.len == 2 && ngx_strncmp(text.data, "on", 2) == 0) {
            if (slot == &flcf->enabled) {
                flcf->may_follow = 1;
            }

        } else if (text.len != 3 || ngx_strncmp(text.data, "off", 3)) {
            return "must be on or off";
        }

    } else if (slot == &flcf->max_redirects && cv->lengths == NULL
               && ngx_atoi(text.data, text.len) == NGX_ERROR)
    {
        return "requires a nonnegative integer";
    }

    return NGX_CONF_OK;
}


static void *
ngx_http_proxy_redirect_follow_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_proxy_redirect_follow_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool,
                       sizeof(ngx_http_proxy_redirect_follow_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->bypass = NGX_CONF_UNSET_PTR;
#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
    conf->slice_reuse = NGX_CONF_UNSET;
#endif

    return conf;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_merge_values(ngx_conf_t *cf, ngx_array_t **child,
    ngx_array_t *parent)
{
#if (NGX_EXPR)
    return ngx_conf_merge_expr_ptr_value(cf, child, parent, NULL);
#else
    if (*child == NULL) {
        *child = parent;
    }

    return NGX_OK;
#endif
}


static char *
ngx_http_proxy_redirect_follow_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child)
{
    ngx_http_proxy_redirect_follow_loc_conf_t  *prev = parent;
    ngx_http_proxy_redirect_follow_loc_conf_t  *conf = child;

    if (ngx_http_proxy_redirect_follow_merge_values(cf, &conf->enabled,
                                                    prev->enabled)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    ngx_conf_merge_ptr_value(conf->bypass, prev->bypass, NULL);
#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
    ngx_conf_merge_value(conf->slice_reuse, prev->slice_reuse, 0);
#endif

    if (ngx_http_proxy_redirect_follow_merge_values(cf, &conf->preserve_method,
                                                    prev->preserve_method)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_http_proxy_redirect_follow_merge_values(cf, &conf->statuses,
                                                    prev->statuses)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_http_proxy_redirect_follow_merge_values(cf, &conf->location,
                                                    prev->location)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_http_proxy_redirect_follow_merge_values(cf, &conf->host,
                                                    prev->host)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

#if (NGX_HTTP_SSL)
    if (ngx_http_proxy_redirect_follow_merge_values(cf, &conf->ssl_name,
                                                    prev->ssl_name)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }
#endif

    if (ngx_http_proxy_redirect_follow_merge_values(cf, &conf->max_redirects,
                                                    prev->max_redirects)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    conf->may_follow |= prev->may_follow;

#if (NGX_HTTP_SSL)
    if (conf->may_follow) {
        ngx_http_proxy_loc_conf_t  *plcf;

        plcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_proxy_module);
        if (ngx_http_proxy_set_ssl(cf, plcf) != NGX_OK) {
            return NGX_CONF_ERROR;
        }
    }
#endif

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_proxy_redirect_follow_init(ngx_conf_t *cf)
{
    ngx_http_proxy_filter_pt           *h;
    ngx_http_proxy_filter_main_conf_t  *pmcf;

    pmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_proxy_filter_module);

#if (NGX_HTTP_PROXY_REDIRECT_FOLLOW_SLICE)
    h = ngx_array_push(&pmcf->phases[NGX_HTTP_PROXY_ACCESS_FILTER]);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_proxy_redirect_follow_slice_access;
#endif

    h = ngx_array_push(&pmcf->phases[NGX_HTTP_PROXY_REQUEST_FILTER]);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_proxy_redirect_follow_request_filter;

    h = ngx_array_push(&pmcf->phases[NGX_HTTP_PROXY_HEADER_FILTER]);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_proxy_redirect_follow_header_filter;

#if (NGX_HTTP_CACHE)
    h = ngx_array_push(&pmcf->phases[NGX_HTTP_PROXY_FINALIZE_REQUEST_FILTER]);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_proxy_redirect_follow_finalize;

    ngx_http_proxy_redirect_follow_next = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_proxy_redirect_follow_cache_header;
#endif

    return NGX_OK;
}
