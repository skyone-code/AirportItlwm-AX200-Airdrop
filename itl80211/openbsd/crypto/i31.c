/*	$OpenBSD$	*/

/*
 * Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include <sys/types.h>
#include <sys/systm.h>

#include <crypto/i31.h>

void
br_i31_decode(uint32_t *x, const void *src, size_t len)
{
	const unsigned char *buf;
	size_t nwords, i;
	unsigned b;
	uint32_t w;

	buf = static_cast<const unsigned char *>(src);
	nwords = (len * 8 + 30) / 31;
	for (i = 1; i <= nwords; i ++) {
		w = 0;
		for (b = 0; b < 31; b ++) {
			size_t bit = (i - 1) * 31 + b;
			if (bit < len * 8)
				w |= ((uint32_t)(buf[len - 1 - (bit >> 3)] >> (bit & 7)) & 1) << b;
		}
		x[i] = w;
	}
	x[0] = br_i31_bit_length(x + 1, nwords);
}

static inline void
br_enc32be(void *dst, uint32_t x)
{
	unsigned char *buf;

	buf = static_cast<unsigned char *>(dst);
	buf[0] = (unsigned char)(x >> 24);
	buf[1] = (unsigned char)(x >> 16);
	buf[2] = (unsigned char)(x >> 8);
	buf[3] = (unsigned char)x;
}

void
br_i31_encode(void *dst, size_t len, const uint32_t *x)
{
	unsigned char *buf;
	size_t bit, limit;

	buf = static_cast<unsigned char *>(dst);
	memset(buf, 0, len);
	limit = len * 8;
	if (limit > x[0])
		limit = x[0];
	for (bit = 0; bit < limit; bit ++) {
		if ((x[1 + (bit / 31)] >> (bit % 31)) & 1)
			buf[len - 1 - (bit >> 3)] |= (unsigned char)(1u << (bit & 7));
	}
}

uint32_t
br_i31_iszero(const uint32_t *x)
{
	uint32_t z;
	size_t u;

	z = 0;
	for (u = 1; u <= (x[0] + 31) / 32; u ++)
		z |= x[u];
	return (uint32_t)(z == 0);
}

uint32_t
br_i31_add(uint32_t *a, const uint32_t *b, uint32_t ctl)
{
	uint32_t cc;
	size_t u, m;

	cc = 0;
	m = (a[0] + 63) >> 5;
	for (u = 1; u < m; u ++) {
		uint32_t aw, bw, naw;

		aw = a[u];
		bw = b[u];
		naw = aw + bw + cc;
		cc = naw >> 31;
		a[u] = MUX(ctl, naw & (uint32_t)0x7FFFFFFF, aw);
	}
	return cc;
}

uint32_t
br_i31_sub(uint32_t *a, const uint32_t *b, uint32_t ctl)
{
	uint32_t cc;
	size_t u, m;

	cc = 0;
	m = (a[0] + 63) >> 5;
	for (u = 1; u < m; u ++) {
		uint32_t aw, bw, naw;

		aw = a[u];
		bw = b[u];
		naw = aw - bw - cc;
		cc = naw >> 31;
		a[u] = MUX(ctl, naw & 0x7FFFFFFF, aw);
	}
	return cc;
}

void
br_i31_reduce(uint32_t *x, const uint32_t *a, const uint32_t *m)
{
	size_t mlen, u;
	uint32_t m_bitlen, a_bitlen;

	m_bitlen = m[0];
	mlen = (m_bitlen + 31) >> 5;
	x[0] = m_bitlen;
	if (m_bitlen == 0)
		return;

	uint32_t r[mlen + 2], t[mlen + 2];
	a_bitlen = a[0];
	for (u = 0; u <= mlen + 1; u ++)
		r[u] = 0;
	for (u = a_bitlen; u -- > 0;) {
		uint32_t carry, borrow, mask;

		carry = 0;
		for (size_t i = 1; i <= mlen + 1; i ++) {
			uint32_t nv = (r[i] << 1) | carry;
			carry = nv >> 31;
			r[i] = nv & 0x7FFFFFFF;
		}
		r[1] |= (a[1 + (u / 31)] >> (u % 31)) & 1;

		borrow = 0;
		for (size_t i = 1; i <= mlen + 1; i ++) {
			uint32_t mw = (i <= mlen) ? m[i] : 0;
			uint32_t nv = r[i] - mw - borrow;
			borrow = nv >> 31;
			t[i] = nv & 0x7FFFFFFF;
		}
		mask = borrow;
		for (size_t i = 1; i <= mlen + 1; i ++)
			r[i] = MUX(mask, r[i], t[i]);
	}
	for (u = 1; u <= mlen; u ++)
		x[u] = r[u];
}

/*
 * Compute the bit length of a 32-bit integer. Returned value is between 0
 * and 32 (inclusive).
 */
static inline uint32_t
BIT_LENGTH(uint32_t x)
{
	if (x == 0)
		return 0;
	return 32 - (uint32_t)__builtin_clz(x);
}

uint32_t
br_i31_bit_length(uint32_t *x, size_t xlen)
{
	size_t i;

	for (i = xlen; i > 0; i --) {
		if (x[i - 1] != 0)
			return (uint32_t)(((i - 1) << 5) + BIT_LENGTH(x[i - 1]));
	}
	return 0;
}

/*
 * Constant-time division. The dividend hi:lo is divided by the
 * divisor d; the quotient is returned and the remainder is written
 * in *r. If hi == d, then the quotient does not fit on 32 bits;
 * returned value is thus truncated. If hi > d, returned values are
 * indeterminate.
 */
static uint32_t
br_divrem(uint32_t hi, uint32_t lo, uint32_t d, uint32_t *r)
{
	uint32_t q, rem;
	int k;

	q = 0;
	rem = hi;
	for (k = 31; k >= 0; k --) {
		uint64_t cur = ((uint64_t)rem << 1) | ((lo >> k) & 1);
		uint32_t ge = (cur >= (uint64_t)d);
		if (ge)
			cur -= d;
		rem = (uint32_t)cur;
		q |= ge << k;
	}
	*r = rem;
	return q;
}

/*
 * Wrapper for br_divrem(); the remainder is returned, and the quotient
 * is discarded.
 */
static inline uint32_t
br_rem(uint32_t hi, uint32_t lo, uint32_t d)
{
	uint32_t r;

	br_divrem(hi, lo, d, &r);
	return r;
}

/*
 * Wrapper for br_divrem(); the quotient is returned, and the remainder
 * is discarded.
 */
static inline uint32_t
br_div(uint32_t hi, uint32_t lo, uint32_t d)
{
	uint32_t r;

	return br_divrem(hi, lo, d, &r);
}

/*
 * Multiply two 31-bit integers, with a 62-bit result. This default
 * implementation assumes that the basic multiplication operator
 * yields constant-time code.
 */
#define MUL31(x, y)     ((uint64_t)(x) * (uint64_t)(y))

void
br_i31_muladd_small(uint32_t *x, uint32_t z, const uint32_t *m)
{
	size_t mlen, u;
	uint32_t m_bitlen;

	m_bitlen = m[0];
	if (m_bitlen == 0)
		return;
	mlen = (m_bitlen + 31) >> 5;
	uint32_t a[mlen + 2];
	a[0] = (uint32_t)(31 * (mlen + 1));
	a[1] = z;
	for (u = 1; u <= mlen; u ++)
		a[u + 1] = x[u];
	br_i31_reduce(x, a, m);
}

int
br_i31_decode_cmp(const void *src, size_t len, const uint32_t *m)
{
	const unsigned char *buf;
	size_t mlen, tlen, u, v;
	uint32_t r, acc;
	int acc_len;

	buf = static_cast<const unsigned char *>(src);
	mlen = (m[0] + 31) >> 5;
	tlen = (mlen << 2);
	if (tlen < len) {
		tlen = len;
	}
	tlen += 4;
	r = 0;

	v = 1;
	acc = 0;
	acc_len = 0;

	for (u = 0; u < tlen; u ++) {
		uint32_t b;

		if (u < len) {
			b = buf[len - 1 - u];
		} else {
			b = 0;
		}
		acc |= (b << acc_len);
		acc_len += 8;
		if (acc_len >= 31) {
			uint32_t xw;

			xw = acc & (uint32_t)0x7FFFFFFF;
			acc_len -= 31;
			acc = b >> (8 - acc_len);
			if (v <= mlen) {
				uint32_t cc;

				cc = (uint32_t)CMP(xw, m[v]);
				r = MUX(EQ(cc, 0), r, cc);
			} else {
				r = MUX(EQ(xw, 0), r, 1);
			}
			v ++;
		}
	}

	/*
	 * 'r' contains the comparison result:
	 *  0x00000000   value is equal to m
	 *  0x00000001   value is greater than m
	 *  0xFFFFFFFF   value is lower than m
	 */
	if (r == 0xFFFFFFFF)
		return -1;
	else
		return r;
}
