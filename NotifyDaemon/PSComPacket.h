#import <Foundation/Foundation.h>
#import <Security/Security.h>

NS_ASSUME_NONNULL_BEGIN

// Exact Pharos PSCom binary packet protocol (used by psnotifyd on TCP port 28201)

static const uint8_t kPSComTagChar        = 0x01;
static const uint8_t kPSComTagUInt16      = 0x04;
static const uint8_t kPSComTagInt32       = 0x05;
static const uint8_t kPSComTagUInt32      = 0x06;
static const uint8_t kPSComTagFloat       = 0x07;
static const uint8_t kPSComTagString      = 0x0a;
static const uint8_t kPSComTagBinary      = 0x0b;
static const uint8_t kPSComTagArrayLength = 0x0c;

static const uint8_t kPSComFlagObfuscated = 0x40;
static const uint8_t kPSComFlagNull       = 0x80;

/// Exact Pharos Notify challenge-response authentication hash:
/// ((int64_t)n * 0x6a830079LL + 0x7fff49e3LL) % 0x60002d3dLL
int32_t PSComAuthValueForNumber(int32_t n);

@interface PSComRSAKeyPair : NSObject

@property (nonatomic, copy, readonly) NSData *publicModulus;
@property (nonatomic, copy, readonly) NSData *publicExponent;

+ (nullable instancetype)generate1024BitKeyPair;
- (nullable NSData *)rawDecrypt:(NSData *)ciphertext;

@end

@interface PSComPacketBuilder : NSObject

@property (nonatomic, assign) uint32_t packetID;

- (instancetype)initWithVerb:(NSString *)verb packetID:(uint32_t)packetID;

- (void)addChar:(uint8_t)value obfuscated:(BOOL)obfuscated;
- (void)addUInt16:(uint16_t)value obfuscated:(BOOL)obfuscated;
- (void)addInt32:(int32_t)value obfuscated:(BOOL)obfuscated;
- (void)addUInt32:(uint32_t)value obfuscated:(BOOL)obfuscated;
- (void)addString:(NSString *)value obfuscated:(BOOL)obfuscated;
- (void)addBinary:(NSData *)value obfuscated:(BOOL)obfuscated;

/// Serializes the packet with 13-byte "PSCOM" + totalLen + packetID header.
/// If sessionKey (16 bytes) is non-nil, encrypts payload with PUPSComAES.
- (nullable NSData *)serializeWithSessionKey:(nullable NSData *)sessionKey;

@end

@interface PSComPacketReader : NSObject

@property (nonatomic, copy, readonly) NSString *verb;
@property (nonatomic, assign, readonly) uint32_t packetID;

/// Parses a complete raw packet (13-byte header + payload). If sessionKey is non-nil,
/// decrypts payload using PUPSComAES before reading fields.
- (nullable instancetype)initWithPacketData:(NSData *)packetData
                                 sessionKey:(nullable NSData *)sessionKey;

- (BOOL)hasMoreFields;
- (uint8_t)peekTag;

- (BOOL)readChar:(uint8_t *)outVal isNull:(BOOL * _Nullable)isNull;
- (BOOL)readUInt16:(uint16_t *)outVal isNull:(BOOL * _Nullable)isNull;
- (BOOL)readInt32:(int32_t *)outVal isNull:(BOOL * _Nullable)isNull;
- (BOOL)readUInt32:(uint32_t *)outVal isNull:(BOOL * _Nullable)isNull;
- (BOOL)readFloat:(float *)outVal isNull:(BOOL * _Nullable)isNull;
- (BOOL)readString:(NSString * _Nullable * _Nonnull)outVal isNull:(BOOL * _Nullable)isNull;
- (BOOL)readBinary:(NSData * _Nullable * _Nonnull)outVal isNull:(BOOL * _Nullable)isNull;
- (BOOL)readArrayLength:(uint32_t *)outVal;

@end

NS_ASSUME_NONNULL_END
