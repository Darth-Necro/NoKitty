// Lean compiler output
// Module: NoKittyFormal.Compress
// Imports: Init
#include <lean/lean.h>
#if defined(__clang__)
#pragma clang diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wunused-label"
#elif defined(__GNUC__) && !defined(__CLANG__)
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-label"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#endif
#ifdef __cplusplus
extern "C" {
#endif
LEAN_EXPORT lean_object* l_NoKittyFormal_errBound(lean_object*);
LEAN_EXPORT lean_object* l_NoKittyFormal_cyc(lean_object*, lean_object*);
lean_object* lean_nat_div(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_NoKittyFormal_decompress(lean_object*, lean_object*);
lean_object* lean_nat_pow(lean_object*, lean_object*);
lean_object* lean_nat_mod(lean_object*, lean_object*);
lean_object* lean_nat_sub(lean_object*, lean_object*);
lean_object* lean_nat_mul(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_NoKittyFormal_decompress___boxed(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_NoKittyFormal_errBound___boxed(lean_object*);
LEAN_EXPORT lean_object* l_NoKittyFormal_cyc___boxed(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_NoKittyFormal_compress___boxed(lean_object*, lean_object*);
uint8_t lean_nat_dec_le(lean_object*, lean_object*);
lean_object* lean_nat_add(lean_object*, lean_object*);
static lean_object* l_NoKittyFormal_compress___closed__1;
LEAN_EXPORT lean_object* l_NoKittyFormal_Q;
LEAN_EXPORT lean_object* l_NoKittyFormal_compress(lean_object*, lean_object*);
static lean_object* _init_l_NoKittyFormal_Q() {
_start:
{
lean_object* x_1; 
x_1 = lean_unsigned_to_nat(3329u);
return x_1;
}
}
static lean_object* _init_l_NoKittyFormal_compress___closed__1() {
_start:
{
lean_object* x_1; lean_object* x_2; lean_object* x_3; 
x_1 = lean_unsigned_to_nat(2u);
x_2 = l_NoKittyFormal_Q;
x_3 = lean_nat_mul(x_1, x_2);
return x_3;
}
}
LEAN_EXPORT lean_object* l_NoKittyFormal_compress(lean_object* x_1, lean_object* x_2) {
_start:
{
lean_object* x_3; lean_object* x_4; lean_object* x_5; lean_object* x_6; lean_object* x_7; lean_object* x_8; lean_object* x_9; lean_object* x_10; lean_object* x_11; lean_object* x_12; lean_object* x_13; 
x_3 = lean_unsigned_to_nat(1u);
x_4 = lean_nat_add(x_1, x_3);
x_5 = lean_unsigned_to_nat(2u);
x_6 = lean_nat_pow(x_5, x_4);
lean_dec(x_4);
x_7 = lean_nat_mul(x_6, x_2);
lean_dec(x_6);
x_8 = l_NoKittyFormal_Q;
x_9 = lean_nat_add(x_7, x_8);
lean_dec(x_7);
x_10 = l_NoKittyFormal_compress___closed__1;
x_11 = lean_nat_div(x_9, x_10);
lean_dec(x_9);
x_12 = lean_nat_pow(x_5, x_1);
x_13 = lean_nat_mod(x_11, x_12);
lean_dec(x_12);
lean_dec(x_11);
return x_13;
}
}
LEAN_EXPORT lean_object* l_NoKittyFormal_compress___boxed(lean_object* x_1, lean_object* x_2) {
_start:
{
lean_object* x_3; 
x_3 = l_NoKittyFormal_compress(x_1, x_2);
lean_dec(x_2);
lean_dec(x_1);
return x_3;
}
}
LEAN_EXPORT lean_object* l_NoKittyFormal_decompress(lean_object* x_1, lean_object* x_2) {
_start:
{
lean_object* x_3; lean_object* x_4; lean_object* x_5; lean_object* x_6; lean_object* x_7; lean_object* x_8; lean_object* x_9; lean_object* x_10; lean_object* x_11; 
x_3 = l_NoKittyFormal_compress___closed__1;
x_4 = lean_nat_mul(x_3, x_2);
x_5 = lean_unsigned_to_nat(2u);
x_6 = lean_nat_pow(x_5, x_1);
x_7 = lean_nat_add(x_4, x_6);
lean_dec(x_6);
lean_dec(x_4);
x_8 = lean_unsigned_to_nat(1u);
x_9 = lean_nat_add(x_1, x_8);
x_10 = lean_nat_pow(x_5, x_9);
lean_dec(x_9);
x_11 = lean_nat_div(x_7, x_10);
lean_dec(x_10);
lean_dec(x_7);
return x_11;
}
}
LEAN_EXPORT lean_object* l_NoKittyFormal_decompress___boxed(lean_object* x_1, lean_object* x_2) {
_start:
{
lean_object* x_3; 
x_3 = l_NoKittyFormal_decompress(x_1, x_2);
lean_dec(x_2);
lean_dec(x_1);
return x_3;
}
}
LEAN_EXPORT lean_object* l_NoKittyFormal_errBound(lean_object* x_1) {
_start:
{
lean_object* x_2; lean_object* x_3; lean_object* x_4; lean_object* x_5; lean_object* x_6; lean_object* x_7; lean_object* x_8; lean_object* x_9; 
x_2 = lean_unsigned_to_nat(2u);
x_3 = lean_nat_pow(x_2, x_1);
x_4 = l_NoKittyFormal_Q;
x_5 = lean_nat_add(x_4, x_3);
lean_dec(x_3);
x_6 = lean_unsigned_to_nat(1u);
x_7 = lean_nat_add(x_1, x_6);
x_8 = lean_nat_pow(x_2, x_7);
lean_dec(x_7);
x_9 = lean_nat_div(x_5, x_8);
lean_dec(x_8);
lean_dec(x_5);
return x_9;
}
}
LEAN_EXPORT lean_object* l_NoKittyFormal_errBound___boxed(lean_object* x_1) {
_start:
{
lean_object* x_2; 
x_2 = l_NoKittyFormal_errBound(x_1);
lean_dec(x_1);
return x_2;
}
}
LEAN_EXPORT lean_object* l_NoKittyFormal_cyc(lean_object* x_1, lean_object* x_2) {
_start:
{
uint8_t x_3; 
x_3 = lean_nat_dec_le(x_2, x_1);
if (x_3 == 0)
{
lean_object* x_4; lean_object* x_5; lean_object* x_6; uint8_t x_7; 
x_4 = lean_nat_sub(x_2, x_1);
x_5 = l_NoKittyFormal_Q;
x_6 = lean_nat_sub(x_5, x_4);
x_7 = lean_nat_dec_le(x_4, x_6);
if (x_7 == 0)
{
lean_dec(x_4);
return x_6;
}
else
{
lean_dec(x_6);
return x_4;
}
}
else
{
lean_object* x_8; lean_object* x_9; lean_object* x_10; uint8_t x_11; 
x_8 = lean_nat_sub(x_1, x_2);
x_9 = l_NoKittyFormal_Q;
x_10 = lean_nat_sub(x_9, x_8);
x_11 = lean_nat_dec_le(x_8, x_10);
if (x_11 == 0)
{
lean_dec(x_8);
return x_10;
}
else
{
lean_dec(x_10);
return x_8;
}
}
}
}
LEAN_EXPORT lean_object* l_NoKittyFormal_cyc___boxed(lean_object* x_1, lean_object* x_2) {
_start:
{
lean_object* x_3; 
x_3 = l_NoKittyFormal_cyc(x_1, x_2);
lean_dec(x_2);
lean_dec(x_1);
return x_3;
}
}
lean_object* initialize_Init(uint8_t builtin, lean_object*);
static bool _G_initialized = false;
LEAN_EXPORT lean_object* initialize_NoKittyFormal_Compress(uint8_t builtin, lean_object* w) {
lean_object * res;
if (_G_initialized) return lean_io_result_mk_ok(lean_box(0));
_G_initialized = true;
res = initialize_Init(builtin, lean_io_mk_world());
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
l_NoKittyFormal_Q = _init_l_NoKittyFormal_Q();
lean_mark_persistent(l_NoKittyFormal_Q);
l_NoKittyFormal_compress___closed__1 = _init_l_NoKittyFormal_compress___closed__1();
lean_mark_persistent(l_NoKittyFormal_compress___closed__1);
return lean_io_result_mk_ok(lean_box(0));
}
#ifdef __cplusplus
}
#endif
