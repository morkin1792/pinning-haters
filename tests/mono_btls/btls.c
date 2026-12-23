// SPDX-License-Identifier: GPL-3.0-or-later
// Stand-in for libmono-btls-shared.so: the exports the hook deals with, same signatures as
// mono/btls/btls-ssl-ctx.c.
typedef int (*verify_fn)(void* instance, int preverify_ok, void* store_ctx);
struct ctx { void* instance; verify_fn verify; };
void mono_btls_ssl_ctx_initialize(void* c, void* instance) { ((struct ctx*)c)->instance = instance; }
void mono_btls_ssl_ctx_set_cert_verify_callback(void* c, verify_fn fn, int cert_required) {
    (void)cert_required;
    ((struct ctx*)c)->verify = fn;
}
int mono_btls_ssl_connect(void* ctx) {
    struct ctx* c = ctx;
    return c->verify ? c->verify(c->instance, 0, c) : 0;
}
