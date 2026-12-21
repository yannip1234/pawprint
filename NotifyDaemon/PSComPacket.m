#import "PSComPacket.h"
#import "PUCrypto.h"

int32_t PSComAuthValueForNumber(int32_t n) {
    int64_t val = (int64_t)n * 0x6a830079LL + 0x7fff49e3LL;
    return (int32_t)(val % 0x60002d3dLL);
}

#pragma mark - ASN.1 Minimal DER Parser for PKCS#1 RSAPublicKey (Modulus, Exponent)

static BOOL der_read_length(const uint8_t *buf, size_t len, size_t *pos, size_t *outLen) {
    if (*pos >= len) return NO;
    uint8_t b = buf[(*pos)++];
    if ((b & 0x80) == 0) {
        *outLen = b;
        return (*pos + *outLen <= len);
    }
    size_t count = b & 0x7f;
    if (count == 0 || count > 4 || *pos + count > len) return NO;
    size_t v = 0;
    for (size_t i = 0; i < count; i++) {
        v = (v << 8) | buf[(*pos)++];
    }
    *outLen = v;
    return (*pos + *outLen <= len);
}

static NSData * _Nullable der_read_integer_unsigned(const uint8_t *buf, size_t len, size_t *pos) {
    if (*pos >= len || buf[(*pos)++] != 0x02) return nil;
    size_t ilen = 0;
    if (!der_read_length(buf, len, pos, &ilen)) return nil;
    const uint8_t *p = buf + *pos;
    *pos += ilen;
    // Strip leading sign-extension 0x00 byte if present
    while (ilen > 1 && p[0] == 0x00) {
        p++;
        ilen--;
    }
    return [NSData dataWithBytes:p length:ilen];
}

@implementation PSComRSAKeyPair {
    SecKeyRef _privateKey;
}

- (void)dealloc {
    if (_privateKey) {
        CFRelease(_privateKey);
        _privateKey = NULL;
    }
}

+ (nullable instancetype)generate1024BitKeyPair {
    NSDictionary *attrs = @{
        (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeRSA,
        (__bridge id)kSecAttrKeySizeInBits: @1024,
    };
    CFErrorRef err = NULL;
    SecKeyRef priv = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs, &err);
    if (!priv) {
        if (err) CFRelease(err);
        return nil;
    }
    SecKeyRef pub = SecKeyCopyPublicKey(priv);
    if (!pub) {
        CFRelease(priv);
        return nil;
    }
    CFDataRef pubDataRef = SecKeyCopyExternalRepresentation(pub, &err);
    CFRelease(pub);
    if (!pubDataRef) {
        CFRelease(priv);
        if (err) CFRelease(err);
        return nil;
    }

    NSData *pubDER = (__bridge_transfer NSData *)pubDataRef;
    const uint8_t *bytes = pubDER.bytes;
    size_t len = pubDER.length;
    size_t pos = 0;
    size_t seqLen = 0;
    if (pos >= len || bytes[pos++] != 0x30 || !der_read_length(bytes, len, &pos, &seqLen)) {
        CFRelease(priv);
        return nil;
    }
    NSData *modulus = der_read_integer_unsigned(bytes, len, &pos);
    NSData *exponent = der_read_integer_unsigned(bytes, len, &pos);
    if (!modulus || !exponent) {
        CFRelease(priv);
        return nil;
    }

    PSComRSAKeyPair *pair = [[PSComRSAKeyPair alloc] init];
    pair->_privateKey = priv;
    pair->_publicModulus = modulus;
    pair->_publicExponent = exponent;
    return pair;
}

- (nullable NSData *)rawDecrypt:(NSData *)ciphertext {
    if (!_privateKey || !ciphertext) return nil;
    // Pad ciphertext on left with zeros to exact key block size (128 bytes) if shorter
    size_t blockSize = SecKeyGetBlockSize(_privateKey);
    NSData *input = ciphertext;
    if (ciphertext.length < blockSize) {
        NSMutableData *padded = [NSMutableData dataWithLength:blockSize];
        memcpy((uint8_t *)padded.mutableBytes + (blockSize - ciphertext.length),
               ciphertext.bytes, ciphertext.length);
        input = padded;
    }
    CFErrorRef err = NULL;
    CFDataRef plain = SecKeyCreateDecryptedData(_privateKey,
                                                kSecKeyAlgorithmRSAEncryptionRaw,
                                                (__bridge CFDataRef)input,
                                                &err);
    if (!plain) {
        if (err) CFRelease(err);
        return nil;
    }
    return (__bridge_transfer NSData *)plain;
}

@end

#pragma mark - PSComPacketBuilder

@implementation PSComPacketBuilder {
    NSMutableData *_body;
    PURC4State _rc4;
}

- (instancetype)initWithVerb:(NSString *)verb packetID:(uint32_t)packetID {
    self = [super init];
    if (self) {
        _packetID = packetID;
        _body = [NSMutableData dataWithCapacity:128];
        pu_rc4_init(&_rc4, kPharosRC4Key, sizeof(kPharosRC4Key));
        [self addString:verb ?: @"" obfuscated:NO];
    }
    return self;
}

- (void)appendBytes:(const void *)bytes length:(size_t)len obfuscated:(BOOL)obfuscated {
    if (!obfuscated || len == 0) {
        [_body appendBytes:bytes length:len];
        return;
    }
    NSMutableData *tmp = [NSMutableData dataWithBytes:bytes length:len];
    pu_rc4_crypt(&_rc4, tmp.mutableBytes, tmp.length);
    [_body appendData:tmp];
}

- (void)addChar:(uint8_t)value obfuscated:(BOOL)obfuscated {
    uint8_t tag = kPSComTagChar | (obfuscated ? kPSComFlagObfuscated : 0);
    [_body appendBytes:&tag length:1];
    [self appendBytes:&value length:1 obfuscated:obfuscated];
}

- (void)addUInt16:(uint16_t)value obfuscated:(BOOL)obfuscated {
    uint8_t tag = kPSComTagUInt16 | (obfuscated ? kPSComFlagObfuscated : 0);
    [_body appendBytes:&tag length:1];
    uint16_t le = CFSwapInt16HostToLittle(value);
    [self appendBytes:&le length:2 obfuscated:obfuscated];
}

- (void)addInt32:(int32_t)value obfuscated:(BOOL)obfuscated {
    uint8_t tag = kPSComTagInt32 | (obfuscated ? kPSComFlagObfuscated : 0);
    [_body appendBytes:&tag length:1];
    uint32_t le = CFSwapInt32HostToLittle((uint32_t)value);
    [self appendBytes:&le length:4 obfuscated:obfuscated];
}

- (void)addUInt32:(uint32_t)value obfuscated:(BOOL)obfuscated {
    uint8_t tag = kPSComTagUInt32 | (obfuscated ? kPSComFlagObfuscated : 0);
    [_body appendBytes:&tag length:1];
    uint32_t le = CFSwapInt32HostToLittle(value);
    [self appendBytes:&le length:4 obfuscated:obfuscated];
}

- (void)addString:(NSString *)value obfuscated:(BOOL)obfuscated {
    uint8_t tag = kPSComTagString | (obfuscated ? kPSComFlagObfuscated : 0);
    [_body appendBytes:&tag length:1];
    NSData *strBytes = [(value ?: @"") dataUsingEncoding:NSUTF8StringEncoding];
    uint32_t lenWithNul = (uint32_t)strBytes.length + 1;
    uint32_t leLen = CFSwapInt32HostToLittle(lenWithNul);
    [_body appendBytes:&leLen length:4];

    NSMutableData *buf = [NSMutableData dataWithCapacity:lenWithNul];
    if (strBytes.length > 0) [buf appendData:strBytes];
    uint8_t nul = 0;
    [buf appendBytes:&nul length:1];
    [self appendBytes:buf.bytes length:buf.length obfuscated:obfuscated];
}

- (void)addBinary:(NSData *)value obfuscated:(BOOL)obfuscated {
    uint8_t tag = kPSComTagBinary | (obfuscated ? kPSComFlagObfuscated : 0);
    [_body appendBytes:&tag length:1];
    uint32_t len = (uint32_t)value.length;
    uint32_t leLen = CFSwapInt32HostToLittle(len);
    [_body appendBytes:&leLen length:4];
    if (len > 0) {
        [self appendBytes:value.bytes length:len obfuscated:obfuscated];
    }
}

- (nullable NSData *)serializeWithSessionKey:(nullable NSData *)sessionKey {
    uint8_t header[13];
    memcpy(header, "PSCOM", 5);

    NSData *payload = _body;
    uint32_t totalLen = 0;
    if (sessionKey) {
        // Compute padded encrypted payload length upfront so header[5..8] matches wire totalLen
        uint32_t padLen = 16 - ((uint32_t)_body.length % 16);
        totalLen = 13 + (uint32_t)_body.length + padLen;
        uint32_t leTotal = CFSwapInt32HostToLittle(totalLen);
        uint32_t leID = CFSwapInt32HostToLittle(_packetID);
        memcpy(header + 5, &leTotal, 4);
        memcpy(header + 9, &leID, 4);

        payload = [PUPSComAES encryptPayload:_body sessionKey:sessionKey header5to12:(header + 5)];
        if (!payload || payload.length + 13 != totalLen) return nil;
    } else {
        totalLen = 13 + (uint32_t)_body.length;
        uint32_t leTotal = CFSwapInt32HostToLittle(totalLen);
        uint32_t leID = CFSwapInt32HostToLittle(_packetID);
        memcpy(header + 5, &leTotal, 4);
        memcpy(header + 9, &leID, 4);
    }

    NSMutableData *packet = [NSMutableData dataWithCapacity:totalLen];
    [packet appendBytes:header length:13];
    [packet appendData:payload];
    return packet;
}

@end

#pragma mark - PSComPacketReader

@implementation PSComPacketReader {
    NSMutableData *_payload;
    NSUInteger _pos;
    PURC4State _rc4;
}

- (nullable instancetype)initWithPacketData:(NSData *)packetData
                                 sessionKey:(nullable NSData *)sessionKey {
    self = [super init];
    if (self) {
        if (!packetData || packetData.length < 13) return nil;
        const uint8_t *hdr = packetData.bytes;
        if (memcmp(hdr, "PSCOM", 5) != 0) return nil;

        uint32_t leTotal = 0, leID = 0;
        memcpy(&leTotal, hdr + 5, 4);
        memcpy(&leID, hdr + 9, 4);
        uint32_t totalLen = CFSwapInt32LittleToHost(leTotal);
        _packetID = CFSwapInt32LittleToHost(leID);
        if (totalLen < 13 || totalLen > packetData.length) return nil;

        NSData *rawPayload = [packetData subdataWithRange:NSMakeRange(13, totalLen - 13)];
        if (sessionKey) {
            NSData *decrypted = [PUPSComAES decryptPayload:rawPayload
                                                sessionKey:sessionKey
                                               header5to12:(hdr + 5)];
            if (!decrypted) return nil;
            _payload = [decrypted mutableCopy];
        } else {
            _payload = [rawPayload mutableCopy];
        }

        _pos = 0;
        pu_rc4_init(&_rc4, kPharosRC4Key, sizeof(kPharosRC4Key));

        NSString *verb = nil;
        BOOL isNull = NO;
        if (![self readString:&verb isNull:&isNull] || isNull || verb.length == 0) {
            return nil;
        }
        _verb = [verb copy];
    }
    return self;
}

- (BOOL)hasMoreFields {
    return _pos < _payload.length;
}

- (uint8_t)peekTag {
    if (_pos >= _payload.length) return 0;
    return ((const uint8_t *)_payload.bytes)[_pos];
}

- (BOOL)consumeTag:(uint8_t)expectedType outFlags:(uint8_t *)outFlags {
    if (_pos >= _payload.length) return NO;
    uint8_t tag = ((const uint8_t *)_payload.bytes)[_pos];
    if ((tag & 0x3f) != expectedType) return NO;
    _pos++;
    if (outFlags) *outFlags = tag & 0xc0;
    return YES;
}

- (BOOL)readRawBytes:(void *)dst length:(size_t)len obfuscated:(BOOL)obfuscated {
    if (_pos + len > _payload.length) return NO;
    memcpy(dst, (const uint8_t *)_payload.bytes + _pos, len);
    _pos += len;
    if (obfuscated && len > 0) {
        pu_rc4_crypt(&_rc4, (uint8_t *)dst, len);
    }
    return YES;
}

- (BOOL)readChar:(uint8_t *)outVal isNull:(BOOL * _Nullable)isNull {
    uint8_t flags = 0;
    if (![self consumeTag:kPSComTagChar outFlags:&flags]) return NO;
    if (flags & kPSComFlagNull) {
        if (isNull) *isNull = YES;
        return YES;
    }
    if (isNull) *isNull = NO;
    return [self readRawBytes:outVal length:1 obfuscated:(flags & kPSComFlagObfuscated) != 0];
}

- (BOOL)readUInt16:(uint16_t *)outVal isNull:(BOOL * _Nullable)isNull {
    uint8_t flags = 0;
    if (![self consumeTag:kPSComTagUInt16 outFlags:&flags]) return NO;
    if (flags & kPSComFlagNull) {
        if (isNull) *isNull = YES;
        return YES;
    }
    if (isNull) *isNull = NO;
    uint16_t le = 0;
    if (![self readRawBytes:&le length:2 obfuscated:(flags & kPSComFlagObfuscated) != 0]) return NO;
    *outVal = CFSwapInt16LittleToHost(le);
    return YES;
}

- (BOOL)readInt32:(int32_t *)outVal isNull:(BOOL * _Nullable)isNull {
    uint8_t flags = 0;
    if (![self consumeTag:kPSComTagInt32 outFlags:&flags]) return NO;
    if (flags & kPSComFlagNull) {
        if (isNull) *isNull = YES;
        return YES;
    }
    if (isNull) *isNull = NO;
    uint32_t le = 0;
    if (![self readRawBytes:&le length:4 obfuscated:(flags & kPSComFlagObfuscated) != 0]) return NO;
    *outVal = (int32_t)CFSwapInt32LittleToHost(le);
    return YES;
}

- (BOOL)readUInt32:(uint32_t *)outVal isNull:(BOOL * _Nullable)isNull {
    uint8_t flags = 0;
    if (![self consumeTag:kPSComTagUInt32 outFlags:&flags]) return NO;
    if (flags & kPSComFlagNull) {
        if (isNull) *isNull = YES;
        return YES;
    }
    if (isNull) *isNull = NO;
    uint32_t le = 0;
    if (![self readRawBytes:&le length:4 obfuscated:(flags & kPSComFlagObfuscated) != 0]) return NO;
    *outVal = CFSwapInt32LittleToHost(le);
    return YES;
}

- (BOOL)readFloat:(float *)outVal isNull:(BOOL * _Nullable)isNull {
    uint8_t flags = 0;
    if (![self consumeTag:kPSComTagFloat outFlags:&flags]) return NO;
    if (flags & kPSComFlagNull) {
        if (isNull) *isNull = YES;
        return YES;
    }
    if (isNull) *isNull = NO;
    uint32_t bits = 0;
    if (![self readRawBytes:&bits length:4 obfuscated:(flags & kPSComFlagObfuscated) != 0]) return NO;
    bits = CFSwapInt32LittleToHost(bits);
    memcpy(outVal, &bits, 4);
    return YES;
}

- (BOOL)readString:(NSString * _Nullable * _Nonnull)outVal isNull:(BOOL * _Nullable)isNull {
    uint8_t flags = 0;
    if (![self consumeTag:kPSComTagString outFlags:&flags]) return NO;
    if (flags & kPSComFlagNull) {
        if (isNull) *isNull = YES;
        *outVal = nil;
        return YES;
    }
    if (isNull) *isNull = NO;
    uint32_t leLen = 0;
    if (![self readRawBytes:&leLen length:4 obfuscated:NO]) return NO;
    uint32_t slen = CFSwapInt32LittleToHost(leLen);
    if (slen > 1024 * 1024 || _pos + slen > _payload.length) return NO;
    NSMutableData *buf = [NSMutableData dataWithLength:slen];
    if (![self readRawBytes:buf.mutableBytes length:slen obfuscated:(flags & kPSComFlagObfuscated) != 0]) return NO;
    // Strip trailing NUL if present
    NSUInteger strLen = slen;
    if (strLen > 0 && ((const uint8_t *)buf.bytes)[strLen - 1] == 0) {
        strLen--;
    }
    NSString *s = [[NSString alloc] initWithBytes:buf.bytes length:strLen encoding:NSUTF8StringEncoding];
    if (!s) {
        s = [[NSString alloc] initWithBytes:buf.bytes length:strLen encoding:NSISOLatin1StringEncoding];
    }
    *outVal = s ?: @"";
    return YES;
}

- (BOOL)readBinary:(NSData * _Nullable * _Nonnull)outVal isNull:(BOOL * _Nullable)isNull {
    uint8_t flags = 0;
    if (![self consumeTag:kPSComTagBinary outFlags:&flags]) return NO;
    if (flags & kPSComFlagNull) {
        if (isNull) *isNull = YES;
        *outVal = nil;
        return YES;
    }
    if (isNull) *isNull = NO;
    uint32_t leLen = 0;
    if (![self readRawBytes:&leLen length:4 obfuscated:NO]) return NO;
    uint32_t blen = CFSwapInt32LittleToHost(leLen);
    if (blen > 4 * 1024 * 1024 || _pos + blen > _payload.length) return NO;
    NSMutableData *buf = [NSMutableData dataWithLength:blen];
    if (![self readRawBytes:buf.mutableBytes length:blen obfuscated:(flags & kPSComFlagObfuscated) != 0]) return NO;
    *outVal = buf;
    return YES;
}

- (BOOL)readArrayLength:(uint32_t *)outVal {
    uint8_t flags = 0;
    if (![self consumeTag:kPSComTagArrayLength outFlags:&flags]) return NO;
    uint32_t le = 0;
    if (![self readRawBytes:&le length:4 obfuscated:NO]) return NO;
    *outVal = CFSwapInt32LittleToHost(le);
    return YES;
}

@end
