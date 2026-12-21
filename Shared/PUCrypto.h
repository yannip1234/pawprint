#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Pharos Popup & Notify Cryptography (clean-room native arm64 implementation)
// Compatible with Pharos Uniprint 9.x Popup Server (28203), LPD (515), and Notify (28201).

extern const uint8_t kPharosAESKeyMask[16];
extern const uint8_t kPharosRC4Key[16];

@interface PUNotRsa : NSObject

/// Prepends 0x01 if data is non-empty and its first byte is 0x00 or 0x01.
+ (NSData *)paddedData:(NSData *)data;

/// Computes (padded(data)^exponent mod modulus) and returns an uppercase hex string
/// matching OpenSSL BN_bn2hex formatting (even digit count, no 0x prefix).
+ (nullable NSString *)notRsaEncryptData:(NSData *)data
                             withModulus:(NSString *)modulusHex
                                exponent:(NSString *)exponentHex;

/// Arbitrary-precision unsigned big-endian modular exponentiation: (base^exp) mod mod.
+ (nullable NSData *)modExpBase:(NSData *)base
                       exponent:(NSData *)exponent
                        modulus:(NSData *)modulus;

/// Hex helpers (case-insensitive decode; uppercase even-length encode).
+ (nullable NSData *)dataFromHexString:(NSString *)hex;
+ (NSString *)hexStringFromData:(NSData *)data;

@end

@interface PUAESCBC128 : NSObject

/// XORs 16-byte raw key with kPharosAESKeyMask.
+ (nullable NSData *)prepareKey:(NSData *)rawKey;

/// Applies ANSI X9.23 padding (1..16 bytes: N-1 zero bytes followed by byte N).
+ (NSData *)paddedData:(NSData *)data;

/// Removes ANSI X9.23 padding. Returns nil if invalid.
+ (nullable NSData *)rawDataFromPaddedData:(NSData *)paddedData;

/// Encrypts plaintext using AES-128-CBC with prepareKey(key), zero IV, and ANSI X9.23 padding.
+ (nullable NSData *)encryptData:(NSData *)plaintext withKey:(NSData *)key;

/// Decrypts ciphertext using AES-128-CBC with prepareKey(key), zero IV, and strips ANSI X9.23 padding.
+ (nullable NSData *)decryptData:(NSData *)ciphertext withKey:(NSData *)key;

@end

@interface PUAESCBC128Queue : NSObject

- (nullable instancetype)initWithKey:(NSData *)key NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

- (void)writePlaintext:(NSData *)data;
- (void)closePlaintext;
- (NSData *)readCiphertext;

@end

typedef struct {
    uint8_t s[256];
    uint8_t x;
    uint8_t y;
} PURC4State;

void pu_rc4_init(PURC4State *state, const uint8_t *key, size_t keyLen);
void pu_rc4_crypt(PURC4State *state, uint8_t *buf, size_t len);

@interface PURC4 : NSObject

+ (NSData *)transformData:(NSData *)data withKey:(NSData *)key;
+ (NSData *)pharosTransformData:(NSData *)data;

@end

@interface PUPSComAES : NSObject

/// Encrypts or decrypts a PSCom payload using 16-byte sessionKey tweaked by header[5..12]
/// (8 bytes: uint32 totalLen + uint32 packetID) and kPharosAESKeyMask, AES-128-CBC zero IV, PKCS#7.
+ (nullable NSData *)encryptPayload:(NSData *)plaintext
                         sessionKey:(NSData *)sessionKey
                         header5to12:(const uint8_t *)header8;

+ (nullable NSData *)decryptPayload:(NSData *)ciphertext
                         sessionKey:(NSData *)sessionKey
                         header5to12:(const uint8_t *)header8;

@end

/// Generates `length` cryptographically secure random bytes via SecRandomCopyBytes.
NSData * _Nullable PURandomBytes(NSUInteger length);

NS_ASSUME_NONNULL_END
