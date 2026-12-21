#import "PUCrypto.h"
#import <CommonCrypto/CommonCryptor.h>
#import <Security/Security.h>

const uint8_t kPharosAESKeyMask[16] = {
    0xe1, 0xf0, 0xa3, 0x50, 0x34, 0xeb, 0x58, 0x86,
    0xd6, 0x4f, 0x30, 0x68, 0x48, 0x76, 0x6c, 0xc4
};

const uint8_t kPharosRC4Key[16] = {
    0x42, 0x95, 0xf2, 0xa7, 0x68, 0x05, 0x11, 0xb4,
    0xc3, 0x74, 0x39, 0xe1, 0xd2, 0x66, 0x57, 0x94
};

NSData * _Nullable PURandomBytes(NSUInteger length) {
    NSMutableData *data = [NSMutableData dataWithLength:length];
    if (length == 0) return data;
    if (SecRandomCopyBytes(kSecRandomDefault, length, data.mutableBytes) != errSecSuccess) {
        return nil;
    }
    return data;
}

#pragma mark - Pure-C Arbitrary Precision Unsigned BigInt (up to 4096 bits)

// Little-endian base-2^32 limbs. Max 130 limbs (~4160 bits), products up to 260 limbs.
#define PU_BN_MAX_LIMBS 264

typedef struct {
    uint32_t d[PU_BN_MAX_LIMBS];
    int len; // index of highest non-zero limb + 1 (0 represents value 0)
} PUBigInt;

static void bn_zero(PUBigInt *a) {
    memset(a->d, 0, sizeof(a->d));
    a->len = 0;
}

static void bn_trim(PUBigInt *a) {
    while (a->len > 0 && a->d[a->len - 1] == 0) {
        a->len--;
    }
}

static BOOL bn_from_bytes(PUBigInt *a, const uint8_t *bytes, size_t nbytes) {
    bn_zero(a);
    while (nbytes > 0 && *bytes == 0) {
        bytes++;
        nbytes--;
    }
    if (nbytes == 0) return YES;
    size_t nlimbs = (nbytes + 3) / 4;
    if (nlimbs > 130) return NO;
    a->len = (int)nlimbs;
    for (size_t i = 0; i < nbytes; i++) {
        size_t rev = nbytes - 1 - i;
        uint32_t b = bytes[rev];
        a->d[i / 4] |= b << ((i % 4) * 8);
    }
    bn_trim(a);
    return YES;
}

static NSData *bn_to_bytes(const PUBigInt *a) {
    if (a->len == 0) {
        return [NSData data];
    }
    uint32_t top = a->d[a->len - 1];
    int topBytes = 4;
    while (topBytes > 1 && ((top >> ((topBytes - 1) * 8)) & 0xFF) == 0) {
        topBytes--;
    }
    size_t total = (size_t)(a->len - 1) * 4 + (size_t)topBytes;
    NSMutableData *out = [NSMutableData dataWithLength:total];
    uint8_t *p = out.mutableBytes;
    for (size_t i = 0; i < total; i++) {
        size_t rev = total - 1 - i;
        p[rev] = (uint8_t)((a->d[i / 4] >> ((i % 4) * 8)) & 0xFF);
    }
    return out;
}

static int bn_cmp(const PUBigInt *a, const PUBigInt *b) {
    if (a->len != b->len) return a->len < b->len ? -1 : 1;
    for (int i = a->len - 1; i >= 0; i--) {
        if (a->d[i] != b->d[i]) return a->d[i] < b->d[i] ? -1 : 1;
    }
    return 0;
}

static void bn_sub_inplace(PUBigInt *a, const PUBigInt *b) {
    // Assumes a >= b
    uint64_t borrow = 0;
    for (int i = 0; i < a->len; i++) {
        uint64_t bi = (i < b->len) ? b->d[i] : 0;
        uint64_t ai = a->d[i];
        uint64_t sub = bi + borrow;
        if (ai >= sub) {
            a->d[i] = (uint32_t)(ai - sub);
            borrow = 0;
        } else {
            a->d[i] = (uint32_t)((1ULL << 32) + ai - sub);
            borrow = 1;
        }
    }
    bn_trim(a);
}

static void bn_shl1(PUBigInt *a) {
    uint32_t carry = 0;
    for (int i = 0; i < a->len; i++) {
        uint32_t nextCarry = a->d[i] >> 31;
        a->d[i] = (a->d[i] << 1) | carry;
        carry = nextCarry;
    }
    if (carry && a->len < PU_BN_MAX_LIMBS) {
        a->d[a->len++] = carry;
    }
}

static int bn_bitlen(const PUBigInt *a) {
    if (a->len == 0) return 0;
    uint32_t top = a->d[a->len - 1];
    int bits = 32 - __builtin_clz(top);
    return (a->len - 1) * 32 + bits;
}

static int bn_get_bit(const PUBigInt *a, int bitIndex) {
    int limb = bitIndex / 32;
    int off = bitIndex % 32;
    if (limb >= a->len) return 0;
    return (int)((a->d[limb] >> off) & 1U);
}

static void bn_mod(PUBigInt *r, const PUBigInt *a, const PUBigInt *m) {
    // Bitwise restoring division remainder: clean, exact, fast for 1024-2048 bit RSA
    bn_zero(r);
    if (m->len == 0) return;
    if (bn_cmp(a, m) < 0) {
        *r = *a;
        return;
    }
    int bits = bn_bitlen(a);
    for (int i = bits - 1; i >= 0; i--) {
        bn_shl1(r);
        if (bn_get_bit(a, i)) {
            if (r->len == 0) {
                r->d[0] = 1;
                r->len = 1;
            } else {
                r->d[0] |= 1U;
            }
        }
        if (bn_cmp(r, m) >= 0) {
            bn_sub_inplace(r, m);
        }
    }
}

static void bn_mul(PUBigInt *out, const PUBigInt *a, const PUBigInt *b) {
    bn_zero(out);
    if (a->len == 0 || b->len == 0) return;
    for (int i = 0; i < a->len; i++) {
        uint64_t carry = 0;
        uint64_t ai = a->d[i];
        for (int j = 0; j < b->len; j++) {
            uint64_t prod = ai * (uint64_t)b->d[j] + (uint64_t)out->d[i + j] + carry;
            out->d[i + j] = (uint32_t)(prod & 0xFFFFFFFFULL);
            carry = prod >> 32;
        }
        int k = i + b->len;
        while (carry > 0 && k < PU_BN_MAX_LIMBS) {
            uint64_t sum = (uint64_t)out->d[k] + carry;
            out->d[k] = (uint32_t)(sum & 0xFFFFFFFFULL);
            carry = sum >> 32;
            k++;
        }
    }
    out->len = a->len + b->len;
    if (out->len > PU_BN_MAX_LIMBS) out->len = PU_BN_MAX_LIMBS;
    bn_trim(out);
}

static void bn_modexp(PUBigInt *res, const PUBigInt *base, const PUBigInt *exp, const PUBigInt *mod) {
    bn_zero(res);
    if (mod->len == 0) return;
    if (mod->len == 1 && mod->d[0] == 1) return; // anything mod 1 == 0

    res->d[0] = 1;
    res->len = 1;

    PUBigInt curBase, prod;
    bn_mod(&curBase, base, mod);

    int ebits = bn_bitlen(exp);
    for (int i = 0; i < ebits; i++) {
        if (bn_get_bit(exp, i)) {
            bn_mul(&prod, res, &curBase);
            bn_mod(res, &prod, mod);
        }
        if (i + 1 < ebits) {
            bn_mul(&prod, &curBase, &curBase);
            bn_mod(&curBase, &prod, mod);
        }
    }
}

#pragma mark - PUNotRsa

@implementation PUNotRsa

+ (NSData *)paddedData:(NSData *)data {
    if (data.length == 0) {
        return [NSData data];
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    if (bytes[0] == 0x00 || bytes[0] == 0x01) {
        NSMutableData *padded = [NSMutableData dataWithCapacity:data.length + 1];
        uint8_t prefix = 0x01;
        [padded appendBytes:&prefix length:1];
        [padded appendData:data];
        return padded;
    }
    return [data copy];
}

+ (nullable NSData *)dataFromHexString:(NSString *)hex {
    if (!hex) return nil;
    NSString *trimmed = [hex stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return nil;
    if (trimmed.length % 2 == 1) {
        trimmed = [@"0" stringByAppendingString:trimmed];
    }
    NSUInteger byteCount = trimmed.length / 2;
    NSMutableData *data = [NSMutableData dataWithLength:byteCount];
    uint8_t *out = data.mutableBytes;
    const char *cstr = trimmed.UTF8String;
    if (!cstr) return nil;
    for (NSUInteger i = 0; i < byteCount; i++) {
        int hi = -1, lo = -1;
        char c1 = cstr[2 * i], c2 = cstr[2 * i + 1];
        if (c1 >= '0' && c1 <= '9') hi = c1 - '0';
        else if (c1 >= 'a' && c1 <= 'f') hi = c1 - 'a' + 10;
        else if (c1 >= 'A' && c1 <= 'F') hi = c1 - 'A' + 10;
        if (c2 >= '0' && c2 <= '9') lo = c2 - '0';
        else if (c2 >= 'a' && c2 <= 'f') lo = c2 - 'a' + 10;
        else if (c2 >= 'A' && c2 <= 'F') lo = c2 - 'A' + 10;
        if (hi < 0 || lo < 0) return nil;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return data;
}

+ (NSString *)hexStringFromData:(NSData *)data {
    static const char kHex[] = "0123456789ABCDEF";
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger len = data.length;
    if (len == 0) return @"0";
    NSMutableString *str = [NSMutableString stringWithCapacity:len * 2];
    for (NSUInteger i = 0; i < len; i++) {
        char pair[3] = { kHex[(bytes[i] >> 4) & 0xF], kHex[bytes[i] & 0xF], '\0' };
        [str appendFormat:@"%s", pair];
    }
    return str;
}

+ (nullable NSData *)modExpBase:(NSData *)base
                       exponent:(NSData *)exponent
                        modulus:(NSData *)modulus {
    if (!base || !exponent || !modulus || modulus.length == 0) return nil;
    PUBigInt bnBase, bnExp, bnMod, bnRes;
    if (!bn_from_bytes(&bnBase, base.bytes, base.length)) return nil;
    if (!bn_from_bytes(&bnExp, exponent.bytes, exponent.length)) return nil;
    if (!bn_from_bytes(&bnMod, modulus.bytes, modulus.length)) return nil;
    if (bnMod.len == 0) return nil;
    bn_modexp(&bnRes, &bnBase, &bnExp, &bnMod);
    return bn_to_bytes(&bnRes);
}

+ (nullable NSString *)notRsaEncryptData:(NSData *)data
                             withModulus:(NSString *)modulusHex
                                exponent:(NSString *)exponentHex {
    if (!data || !modulusHex || !exponentHex) return nil;
    NSData *padded = [self paddedData:data];
    NSData *modData = [self dataFromHexString:modulusHex];
    NSData *expData = [self dataFromHexString:exponentHex];
    if (!modData || !expData) return nil;

    NSData *encrypted = [self modExpBase:padded exponent:expData modulus:modData];
    if (!encrypted) return nil;
    // Match OpenSSL BN_bn2hex: "0" if zero, else uppercase 2-hex-chars per byte
    if (encrypted.length == 0) return @"0";
    return [self hexStringFromData:encrypted];
}

@end

#pragma mark - PUAESCBC128

@implementation PUAESCBC128

+ (nullable NSData *)prepareKey:(NSData *)rawKey {
    if (!rawKey || rawKey.length != 16) return nil;
    uint8_t out[16];
    const uint8_t *in = (const uint8_t *)rawKey.bytes;
    for (int i = 0; i < 16; i++) {
        out[i] = in[i] ^ kPharosAESKeyMask[i];
    }
    return [NSData dataWithBytes:out length:16];
}

+ (NSData *)paddedData:(NSData *)data {
    NSUInteger padLen = 16 - (data.length % 16); // 1..16
    NSMutableData *out = [NSMutableData dataWithCapacity:data.length + padLen];
    if (data.length > 0) {
        [out appendData:data];
    }
    uint8_t pad[16];
    memset(pad, 0, sizeof(pad));
    pad[padLen - 1] = (uint8_t)padLen;
    [out appendBytes:pad length:padLen];
    return out;
}

+ (nullable NSData *)rawDataFromPaddedData:(NSData *)paddedData {
    if (!paddedData || paddedData.length == 0 || (paddedData.length % 16) != 0) {
        return nil;
    }
    const uint8_t *bytes = (const uint8_t *)paddedData.bytes;
    uint8_t padLen = bytes[paddedData.length - 1];
    if (padLen == 0 || padLen > 16 || padLen > paddedData.length) {
        return nil;
    }
    return [paddedData subdataWithRange:NSMakeRange(0, paddedData.length - padLen)];
}

+ (nullable NSData *)encryptData:(NSData *)plaintext withKey:(NSData *)key {
    if (!plaintext || !key) return nil;
    NSData *prepKey = [self prepareKey:key];
    if (!prepKey) return nil;
    NSData *padded = [self paddedData:plaintext];

    uint8_t iv[16] = {0};
    NSMutableData *out = [NSMutableData dataWithLength:padded.length];
    size_t outLen = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt,
                                 kCCAlgorithmAES,
                                 0,
                                 prepKey.bytes, kCCKeySizeAES128,
                                 iv,
                                 padded.bytes, padded.length,
                                 out.mutableBytes, out.length,
                                 &outLen);
    if (st != kCCSuccess) return nil;
    out.length = outLen;
    return out;
}

+ (nullable NSData *)decryptData:(NSData *)ciphertext withKey:(NSData *)key {
    if (!ciphertext || !key || ciphertext.length == 0 || (ciphertext.length % 16) != 0) {
        return nil;
    }
    NSData *prepKey = [self prepareKey:key];
    if (!prepKey) return nil;

    uint8_t iv[16] = {0};
    NSMutableData *out = [NSMutableData dataWithLength:ciphertext.length];
    size_t outLen = 0;
    CCCryptorStatus st = CCCrypt(kCCDecrypt,
                                 kCCAlgorithmAES,
                                 0,
                                 prepKey.bytes, kCCKeySizeAES128,
                                 iv,
                                 ciphertext.bytes, ciphertext.length,
                                 out.mutableBytes, out.length,
                                 &outLen);
    if (st != kCCSuccess) return nil;
    out.length = outLen;
    return [self rawDataFromPaddedData:out];
}

@end

#pragma mark - PUAESCBC128Queue

@implementation PUAESCBC128Queue {
    NSData *_preparedKey;
    uint8_t _ivec[16];
    NSMutableData *_plaintextBuffer;
    NSMutableData *_cipherBuffer;
    BOOL _closed;
}

- (nullable instancetype)initWithKey:(NSData *)key {
    self = [super init];
    if (self) {
        _preparedKey = [PUAESCBC128 prepareKey:key];
        if (!_preparedKey) return nil;
        memset(_ivec, 0, sizeof(_ivec));
        _plaintextBuffer = [NSMutableData data];
        _cipherBuffer = [NSMutableData data];
        _closed = NO;
    }
    return self;
}

- (void)encryptFullBlocks:(const uint8_t *)bytes length:(NSUInteger)length {
    if (length == 0 || (length % 16) != 0) return;
    NSMutableData *chunk = [NSMutableData dataWithLength:length];
    size_t outLen = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt,
                                 kCCAlgorithmAES,
                                 0,
                                 _preparedKey.bytes, kCCKeySizeAES128,
                                 _ivec,
                                 bytes, length,
                                 chunk.mutableBytes, chunk.length,
                                 &outLen);
    if (st == kCCSuccess && outLen == length) {
        memcpy(_ivec, (const uint8_t *)chunk.bytes + (outLen - 16), 16);
        [_cipherBuffer appendData:chunk];
    }
}

- (void)writePlaintext:(NSData *)data {
    if (_closed || data.length == 0) return;
    [_plaintextBuffer appendData:data];
    NSUInteger fullLen = (_plaintextBuffer.length / 16) * 16;
    if (fullLen > 0) {
        [self encryptFullBlocks:_plaintextBuffer.bytes length:fullLen];
        [_plaintextBuffer replaceBytesInRange:NSMakeRange(0, fullLen) withBytes:NULL length:0];
    }
}

- (void)closePlaintext {
    if (_closed) return;
    _closed = YES;
    NSData *padded = [PUAESCBC128 paddedData:_plaintextBuffer];
    [self encryptFullBlocks:padded.bytes length:padded.length];
    _plaintextBuffer.length = 0;
}

- (NSData *)readCiphertext {
    NSData *result = [_cipherBuffer copy];
    _cipherBuffer.length = 0;
    return result;
}

@end

#pragma mark - PURC4

void pu_rc4_init(PURC4State *state, const uint8_t *key, size_t keyLen) {
    for (int i = 0; i < 256; i++) {
        state->s[i] = (uint8_t)i;
    }
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) {
        j = (uint8_t)(j + state->s[i] + key[i % keyLen]);
        uint8_t tmp = state->s[i];
        state->s[i] = state->s[j];
        state->s[j] = tmp;
    }
    state->x = 0;
    state->y = 0;
}

void pu_rc4_crypt(PURC4State *state, uint8_t *buf, size_t len) {
    uint8_t x = state->x;
    uint8_t y = state->y;
    uint8_t *s = state->s;
    for (size_t i = 0; i < len; i++) {
        x = (uint8_t)(x + 1);
        y = (uint8_t)(y + s[x]);
        uint8_t tmp = s[x];
        s[x] = s[y];
        s[y] = tmp;
        uint8_t k = s[(uint8_t)(s[x] + s[y])];
        buf[i] ^= k;
    }
    state->x = x;
    state->y = y;
}

@implementation PURC4

+ (NSData *)transformData:(NSData *)data withKey:(NSData *)key {
    if (!data || !key || key.length == 0) return [NSData data];
    NSMutableData *out = [data mutableCopy];
    PURC4State st;
    pu_rc4_init(&st, (const uint8_t *)key.bytes, key.length);
    pu_rc4_crypt(&st, (uint8_t *)out.mutableBytes, out.length);
    return out;
}

+ (NSData *)pharosTransformData:(NSData *)data {
    NSData *key = [NSData dataWithBytes:kPharosRC4Key length:sizeof(kPharosRC4Key)];
    return [self transformData:data withKey:key];
}

@end

#pragma mark - PUPSComAES

@implementation PUPSComAES

+ (void)deriveKey:(uint8_t[16])outKey
   fromSessionKey:(const uint8_t *)sessionKey
      header5to12:(const uint8_t *)header8 {
    memcpy(outKey, sessionKey, 16);
    for (int i = 0; i < 8; i++) {
        outKey[i] ^= header8[i];
    }
    for (int i = 0; i < 16; i++) {
        outKey[i] ^= kPharosAESKeyMask[i];
    }
}

+ (nullable NSData *)encryptPayload:(NSData *)plaintext
                         sessionKey:(NSData *)sessionKey
                        header5to12:(const uint8_t *)header8 {
    if (!plaintext || !sessionKey || sessionKey.length != 16 || !header8) return nil;
    uint8_t derived[16];
    [self deriveKey:derived fromSessionKey:sessionKey.bytes header5to12:header8];

    uint8_t iv[16] = {0};
    size_t bufSize = plaintext.length + kCCBlockSizeAES128;
    NSMutableData *out = [NSMutableData dataWithLength:bufSize];
    size_t outLen = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt,
                                 kCCAlgorithmAES,
                                 kCCOptionPKCS7Padding,
                                 derived, kCCKeySizeAES128,
                                 iv,
                                 plaintext.bytes, plaintext.length,
                                 out.mutableBytes, out.length,
                                 &outLen);
    if (st != kCCSuccess) return nil;
    out.length = outLen;
    return out;
}

+ (nullable NSData *)decryptPayload:(NSData *)ciphertext
                         sessionKey:(NSData *)sessionKey
                        header5to12:(const uint8_t *)header8 {
    if (!ciphertext || !sessionKey || sessionKey.length != 16 || !header8) return nil;
    if (ciphertext.length == 0 || (ciphertext.length % 16) != 0) return nil;
    uint8_t derived[16];
    [self deriveKey:derived fromSessionKey:sessionKey.bytes header5to12:header8];

    uint8_t iv[16] = {0};
    NSMutableData *out = [NSMutableData dataWithLength:ciphertext.length];
    size_t outLen = 0;
    CCCryptorStatus st = CCCrypt(kCCDecrypt,
                                 kCCAlgorithmAES,
                                 kCCOptionPKCS7Padding,
                                 derived, kCCKeySizeAES128,
                                 iv,
                                 ciphertext.bytes, ciphertext.length,
                                 out.mutableBytes, out.length,
                                 &outLen);
    if (st != kCCSuccess) return nil;
    out.length = outLen;
    return out;
}

@end
