#pragma once
#include <stddef.h>
#include "esp_err.h"
typedef void *httpd_handle_t;
typedef struct httpd_req { const char *query; } httpd_req_t;
typedef struct { unsigned stack_size; unsigned max_uri_handlers; int lru_purge_enable; } httpd_config_t;
#define HTTPD_DEFAULT_CONFIG() { 4096, 8, 0 }
#define HTTPD_RESP_USE_STRLEN (-1)
typedef enum { HTTP_GET = 1 } httpd_method_t;
typedef struct { const char *uri; httpd_method_t method; esp_err_t (*handler)(httpd_req_t *r); void *user_ctx; } httpd_uri_t;
esp_err_t httpd_start(httpd_handle_t *h, const httpd_config_t *c);
esp_err_t httpd_register_uri_handler(httpd_handle_t h, const httpd_uri_t *u);
esp_err_t httpd_resp_set_type(httpd_req_t *r, const char *t);
esp_err_t httpd_resp_send(httpd_req_t *r, const char *b, long l);
esp_err_t httpd_resp_sendstr(httpd_req_t *r, const char *s);
esp_err_t httpd_resp_send_chunk(httpd_req_t *r, const char *b, long l);
esp_err_t httpd_req_get_url_query_str(httpd_req_t *r, char *b, size_t l);
esp_err_t httpd_query_key_value(const char *q, const char *k, char *v, size_t l);
