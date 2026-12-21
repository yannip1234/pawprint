#import "PUProtocol.h"
#import "PUCrypto.h"
#import "PUPreferences.h"
#import <sys/socket.h>
#import <netdb.h>
#import <arpa/inet.h>
#import <unistd.h>
#import <errno.h>

NSString * const PUDescName           = @"Name";
NSString * const PUDescPrompt         = @"Prompt";
NSString * const PUDescDescription    = @"Description";
NSString * const PUDescType           = @"Type";
NSString * const PUDescLength         = @"Length";
NSString * const PUDescMax            = @"Max";
NSString * const PUDescMin            = @"Min";
NSString * const PUDescMandatory      = @"Mandatory";
NSString * const PUDescDefault        = @"Default";
NSString * const PUDescListEntries    = @"List Entries";
NSString * const PUDescSQLListEntries = @"SQL List Entries";
NSString * const PUDescFlags          = @"Flags";
NSString * const PUDescHierarchyLevel = @"Hierarchy Level";
NSString * const PUDescAnswer         = @"Answer";
NSString * const PUDescCCList         = @"Cost Center List";
NSString * const PUDescCCDesc         = @"Cost Center Descriptions";
NSString * const PUDescSkipped        = @"Skipped";
NSString * const PUDescSkipValidation = @"Skip Validation";
NSString * const PUDescExpiryDate     = @"Answer Expire Date";

NSString * const PUTypeString     = @"String";
NSString * const PUTypePhone      = @"PhoneNumber";
NSString * const PUTypeInt        = @"Integer";
NSString * const PUTypeFloat      = @"Float";
NSString * const PUTypeMoney      = @"Money";
NSString * const PUTypeList       = @"List";
NSString * const PUTypeSQLList    = @"SQLList";
NSString * const PUTypeCostCenter = @"CostCenter";
NSString * const PUTypeGuest      = @"GuestAccounts";

#define PU_PACKET_HEADER_LENGTH 19 // "PSPOPUP" (7) + version (4) + \x0c (1) + len (6) + \x0c (1)
static const NSUInteger kPUPacketHeaderLength = PU_PACKET_HEADER_LENGTH;

#pragma mark - Socket Helpers

static BOOL tcp_write_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        sent += (size_t)n;
    }
    return YES;
}

static BOOL tcp_read_exact(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        got += (size_t)n;
    }
    return YES;
}

#pragma mark - PUClient

@implementation PUClient {
    int _fd;
    NSString *_localIPAddress;
}

- (instancetype)initWithHost:(NSString *)host port:(NSInteger)port timeout:(NSTimeInterval)timeout {
    self = [super init];
    if (self) {
        _host = [host copy];
        _port = port > 0 ? port : 28203;
        _timeout = timeout > 0 ? timeout : 30.0;
        _fd = -1;
    }
    return self;
}

- (void)dealloc {
    [self disconnect];
}

- (BOOL)connectWithError:(NSError * _Nullable * _Nullable)error {
    if (_fd >= 0) return YES;
    if (_host.length == 0) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EINVAL userInfo:@{NSLocalizedDescriptionKey: @"Empty Popup server hostname"}];
        return NO;
    }

    char portBuf[16];
    snprintf(portBuf, sizeof(portBuf), "%ld", (long)_port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(_host.UTF8String, portBuf, &hints, &res);
    if (gai != 0 || !res) {
        if (error) {
            *error = [NSError errorWithDomain:@"PUClient"
                                         code:gai
                                     userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Cannot resolve %@: %s", _host, gai_strerror(gai)]}];
        }
        return NO;
    }

    int lastErr = ECONNREFUSED;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        int s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s < 0) {
            lastErr = errno;
            continue;
        }
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        struct timeval tv;
        tv.tv_sec = (time_t)_timeout;
        tv.tv_usec = (suseconds_t)((_timeout - (double)tv.tv_sec) * 1e6);
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(s, p->ai_addr, p->ai_addrlen) == 0) {
            _fd = s;
            // Capture local IPv4 address for StaticNotifyIP
            struct sockaddr_storage localAddr;
            socklen_t localLen = sizeof(localAddr);
            if (getsockname(s, (struct sockaddr *)&localAddr, &localLen) == 0 && localAddr.ss_family == AF_INET) {
                char ipBuf[INET_ADDRSTRLEN] = {0};
                struct sockaddr_in *sin = (struct sockaddr_in *)&localAddr;
                if (inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
                    _localIPAddress = [NSString stringWithUTF8String:ipBuf];
                }
            }
            break;
        }
        lastErr = errno;
        close(s);
    }
    freeaddrinfo(res);

    if (_fd < 0) {
        if (error) {
            *error = [NSError errorWithDomain:NSPOSIXErrorDomain
                                         code:lastErr
                                     userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Cannot connect to %@:%ld (%s)", _host, (long)_port, strerror(lastErr)]}];
        }
        return NO;
    }
    return YES;
}

- (void)disconnect {
    if (_fd >= 0) {
        close(_fd);
        _fd = -1;
    }
}

- (nullable NSData *)packetDataFromArray:(NSArray<NSString *> *)fields {
    NSMutableString *bodyStr = [NSMutableString string];
    for (NSString *field in fields) {
        [bodyStr appendString:field ?: @""];
        [bodyStr appendString:@"\x0c"];
    }
    NSData *body = [bodyStr dataUsingEncoding:NSISOLatin1StringEncoding allowLossyConversion:YES];
    if (!body) body = [NSData data];

    if (self.sessionKey) {
        body = [PUAESCBC128 encryptData:body withKey:self.sessionKey];
        if (!body) return nil;
    }

    NSString *ver = (self.serverVersion.length == 4) ? self.serverVersion : @"1003";
    NSUInteger totalLen = kPUPacketHeaderLength + body.length;
    NSString *headerStr = [NSString stringWithFormat:@"PSPOPUP%@\x0c%06lu\x0c", ver, (unsigned long)totalLen];
    NSData *headerData = [headerStr dataUsingEncoding:NSISOLatin1StringEncoding];
    if (headerData.length != kPUPacketHeaderLength) return nil;

    NSMutableData *packet = [NSMutableData dataWithCapacity:totalLen];
    [packet appendData:headerData];
    [packet appendData:body];
    return packet;
}

- (nullable NSArray<NSString *> *)fieldArrayFromPacketPayload:(NSData *)payload {
    NSData *plain = payload;
    if (self.sessionKey) {
        plain = [PUAESCBC128 decryptData:payload withKey:self.sessionKey];
        if (!plain) return nil;
    }
    NSString *str = [[NSString alloc] initWithData:plain encoding:NSISOLatin1StringEncoding];
    if (!str) return nil;
    if ([str hasSuffix:@"\x0c"]) {
        str = [str substringToIndex:str.length - 1];
    }
    if (str.length == 0) return @[];
    return [str componentsSeparatedByString:@"\x0c"];
}

- (nullable NSArray<NSString *> *)responseArrayForPacketArray:(NSArray<NSString *> *)fields
                                               expectedFields:(NSUInteger)minFields
                                                        error:(NSError * _Nullable * _Nullable)error {
    if (_fd < 0 && ![self connectWithError:error]) {
        return nil;
    }

    NSData *reqPkt = [self packetDataFromArray:fields];
    if (!reqPkt || !tcp_write_all(_fd, reqPkt.bytes, reqPkt.length)) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EIO userInfo:@{NSLocalizedDescriptionKey: @"Failed to send Popup packet"}];
        return nil;
    }

    uint8_t headerBuf[PU_PACKET_HEADER_LENGTH];
    if (!tcp_read_exact(_fd, headerBuf, sizeof(headerBuf))) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EIO userInfo:@{NSLocalizedDescriptionKey: @"Failed to read Popup response header"}];
        return nil;
    }

    NSString *hdrStr = [[NSString alloc] initWithBytes:headerBuf
                                                length:sizeof(headerBuf)
                                              encoding:NSISOLatin1StringEncoding];
    if (![hdrStr hasPrefix:@"PSPOPUP"]) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EPROTO userInfo:@{NSLocalizedDescriptionKey: @"Invalid Popup response header signature"}];
        return nil;
    }

    NSArray<NSString *> *hdrParts = [hdrStr componentsSeparatedByString:@"\x0c"];
    if (hdrParts.count < 2 || hdrParts[0].length < 11) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EPROTO userInfo:@{NSLocalizedDescriptionKey: @"Malformed Popup response header"}];
        return nil;
    }

    NSInteger srvVer = [[hdrParts[0] substringFromIndex:7] integerValue];
    if (srvVer < 1003) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EPROTO userInfo:@{NSLocalizedDescriptionKey: @"Unsupported Popup server protocol version"}];
        return nil;
    }
    NSInteger clampedVer = MIN(srvVer, 1005);
    self.serverVersion = [NSString stringWithFormat:@"%04ld", (long)clampedVer];

    NSInteger totalLen = [hdrParts[1] integerValue];
    if (totalLen < (NSInteger)kPUPacketHeaderLength || totalLen > 4 * 1024 * 1024) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EPROTO userInfo:@{NSLocalizedDescriptionKey: @"Invalid Popup response length"}];
        return nil;
    }

    NSUInteger bodyLen = (NSUInteger)(totalLen - (NSInteger)kPUPacketHeaderLength);
    NSMutableData *body = [NSMutableData dataWithLength:bodyLen];
    if (bodyLen > 0 && !tcp_read_exact(_fd, body.mutableBytes, bodyLen)) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EIO userInfo:@{NSLocalizedDescriptionKey: @"Truncated Popup response payload"}];
        return nil;
    }

    NSArray<NSString *> *respFields = [self fieldArrayFromPacketPayload:body];
    if (!respFields || respFields.count < minFields) {
        if (error) *error = [NSError errorWithDomain:@"PUClient" code:EPROTO userInfo:@{NSLocalizedDescriptionKey: @"Popup server returned too few fields"}];
        return nil;
    }

    if (fields.count > 0 && respFields.count > 0 && ![respFields[0] isEqualToString:fields[0]]) {
        if (error) {
            *error = [NSError errorWithDomain:@"PUClient"
                                         code:EPROTO
                                     userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Unexpected response verb '%@' for '%@'", respFields[0], fields[0]]}];
        }
        return nil;
    }

    return respFields;
}

@end

#pragma mark - PUJob

@implementation PUJob

- (instancetype)initWithClient:(PUClient *)client {
    self = [super init];
    if (self) {
        _client = client;
        _descriptors = [NSMutableArray array];
    }
    return self;
}

- (BOOL)negotiateSessionKeyWithError:(NSError * _Nullable * _Nullable)error {
    // 1. GETPUBLICKEY -> ["GETPUBLICKEY", modulusHex, exponentHex]
    NSArray<NSString *> *pkResp = [_client responseArrayForPacketArray:@[@"GETPUBLICKEY"]
                                                        expectedFields:3
                                                                 error:error];
    if (!pkResp) return NO;

    NSString *modulusHex = pkResp[1];
    NSString *exponentHex = pkResp[2];
    if (modulusHex.length == 0 || exponentHex.length == 0) {
        if (error) *error = [NSError errorWithDomain:@"PUJob" code:EPROTO userInfo:@{NSLocalizedDescriptionKey: @"Empty public key from Popup server"}];
        return NO;
    }

    // 2. Generate 16 random bytes (Note: Popup TCP encrypts raw 16 bytes directly with PUNotRsa)
    NSData *sessionKey = PURandomBytes(16);
    if (!sessionKey) {
        if (error) *error = [NSError errorWithDomain:@"PUJob" code:EIO userInfo:@{NSLocalizedDescriptionKey: @"Failed to generate session key"}];
        return NO;
    }

    NSString *encryptedKeyHex = [PUNotRsa notRsaEncryptData:sessionKey
                                                withModulus:modulusHex
                                                   exponent:exponentHex];
    if (!encryptedKeyHex) {
        if (error) *error = [NSError errorWithDomain:@"PUJob" code:EINVAL userInfo:@{NSLocalizedDescriptionKey: @"Failed to encrypt Popup session key"}];
        return NO;
    }

    // 3. SETSESSIONKEY -> ["SETSESSIONKEY", ...]
    NSArray<NSString *> *skResp = [_client responseArrayForPacketArray:@[@"SETSESSIONKEY", encryptedKeyHex]
                                                        expectedFields:1
                                                                 error:error];
    if (!skResp) return NO;

    _client.sessionKey = sessionKey;
    return YES;
}

- (BOOL)initializeJobWithHostName:(NSString *)hostName
                       deviceName:(NSString *)deviceName
                      deviceQueue:(NSString *)deviceQueue
                         userName:(NSString *)userName
                          jobName:(NSString *)jobName
                            error:(NSError * _Nullable * _Nullable)error {
    NSArray<NSString *> *initReq = @[
        @"INITNEWJOB",
        hostName ?: @"",
        deviceName ?: @"",
        deviceQueue ?: @"",
        userName ?: @"",
        jobName ?: @""
    ];
    NSArray<NSString *> *resp = [_client responseArrayForPacketArray:initReq
                                                      expectedFields:2
                                                               error:error];
    if (!resp) return NO;

    NSString *tx = resp[1];
    _transactionNumber = [tx copy];
    if ([tx isEqualToString:@"NOQUEUE"] || tx.length == 0) {
        _queueHasNoQuestions = YES;
        return YES;
    }

    if (resp.count >= 3) {
        NSInteger srvVer = [_client.serverVersion integerValue];
        _allowsLastAnswers = ([resp[2] isEqualToString:@"1"] && srvVer >= 1005);
    }
    if (resp.count >= 4) _printServerNetBIOSName = [resp[3] copy];
    if (resp.count >= 6) _configurationFlags = [resp[5] copy];
    if (resp.count >= 7) _questionGroupName = [resp[6] copy];

    // Fetch all question descriptors until server returns fewer than 13 fields (or empty)
    [_descriptors removeAllObjects];
    while (YES) {
        NSError *descErr = nil;
        NSArray<NSString *> *d = [_client responseArrayForPacketArray:@[@"GETNEXTDESCRIPTOR", tx]
                                                       expectedFields:1
                                                                error:&descErr];
        if (!d || d.count < 13 || d[1].length == 0) {
            break;
        }

        NSMutableDictionary *desc = [NSMutableDictionary dictionary];
        desc[PUDescName]           = d[1];
        desc[PUDescPrompt]         = d[2];
        desc[PUDescDescription]    = d[3];
        desc[PUDescType]           = d[4];
        desc[PUDescLength]         = @([d[5] integerValue]);
        desc[PUDescMax]            = @([d[6] doubleValue]);
        desc[PUDescMin]            = @([d[7] doubleValue]);
        desc[PUDescMandatory]      = @([d[8] boolValue]);
        desc[PUDescDefault]        = d[9];
        if (d[10].length > 0) {
            desc[PUDescListEntries] = [d[10] componentsSeparatedByString:@"\r"];
        } else {
            desc[PUDescListEntries] = @[];
        }
        desc[PUDescFlags]          = @([d[11] integerValue]);
        desc[PUDescHierarchyLevel] = d[12];
        desc[PUDescAnswer]         = d[9]; // pre-populate with default
        [_descriptors addObject:desc];
    }

    return YES;
}

- (nullable NSArray<NSString *> *)fetchSQLListForQuestion:(NSString *)questionName {
    if (!_transactionNumber || questionName.length == 0) return nil;
    NSArray<NSString *> *resp = [_client responseArrayForPacketArray:@[@"GETSQLLIST", _transactionNumber, questionName]
                                                      expectedFields:2
                                                               error:nil];
    if (!resp || resp.count < 2) return nil;
    NSMutableArray<NSString *> *items = [NSMutableArray array];
    for (NSUInteger i = 1; i < resp.count; i++) {
        if (resp[i].length > 0) [items addObject:resp[i]];
    }
    return items;
}

- (nullable NSArray<NSString *> *)findCostCentersMatching:(NSString *)searchString
                                                 forLevel:(NSString *)hierarchyLevel
                                                 userName:(NSString *)userName {
    if (!_transactionNumber) return nil;
    NSArray<NSString *> *resp = [_client responseArrayForPacketArray:@[
        @"FINDUSERCODES",
        _transactionNumber,
        userName ?: @"",
        hierarchyLevel ?: @"",
        searchString ?: @""
    ] expectedFields:1 error:nil];
    if (!resp || resp.count < 2) return @[];
    return [resp subarrayWithRange:NSMakeRange(1, resp.count - 1)];
}

- (BOOL)checkCostCenter:(NSString *)code
               forLevel:(NSString *)hierarchyLevel
               userName:(NSString *)userName {
    if (!_transactionNumber) return YES;
    NSArray<NSString *> *resp = [_client responseArrayForPacketArray:@[
        @"CHECKCOSTCENTER",
        _transactionNumber,
        userName ?: @"",
        hierarchyLevel ?: @"",
        code ?: @""
    ] expectedFields:2 error:nil];
    if (!resp) return YES;
    return [resp[1] isEqualToString:@"1"] || [resp[1].uppercaseString isEqualToString:@"OK"];
}

@end

#pragma mark - PUBlockBuilder

@implementation PUBlockBuilder

+ (void)appendCString:(NSString *)str toData:(NSMutableData *)data {
    NSData *encoded = [(str ?: @"") dataUsingEncoding:NSISOLatin1StringEncoding allowLossyConversion:YES];
    if (encoded.length > 0) {
        [data appendData:encoded];
    }
    uint8_t nul = 0;
    [data appendBytes:&nul length:1];
}

+ (NSData *)signatureBlockWithPayloadLength:(NSUInteger)payloadLen
                            section23Length:(NSUInteger)sec23Len
                             section4Length:(NSUInteger)sec4Len {
    NSMutableData *sig = [NSMutableData dataWithCapacity:32];
    // 8-byte magic prefix: \xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7
    static const uint8_t kMagic[8] = { 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
    [sig appendBytes:kMagic length:8];

    char buf[32];
    // 7-digit payloadLen + NUL (8 bytes)
    snprintf(buf, sizeof(buf), "%07lu", (unsigned long)payloadLen);
    [sig appendBytes:buf length:8];

    // Protocol/version marker "154\0" (4 bytes)
    [sig appendBytes:"154" length:4];

    // 5-digit section23Len + NUL (6 bytes)
    snprintf(buf, sizeof(buf), "%05lu", (unsigned long)sec23Len);
    [sig appendBytes:buf length:6];

    // 5-digit section4Len + NUL (6 bytes)
    snprintf(buf, sizeof(buf), "%05lu", (unsigned long)sec4Len);
    [sig appendBytes:buf length:6];

    return sig; // Exactly 32 bytes
}

+ (NSData *)popupBlockForDescriptors:(NSArray<NSDictionary *> *)descriptors
                            hostName:(NSString *)hostName
                            userName:(NSString *)userName
                             jobName:(NSString *)jobName
                         sidesImaged:(NSInteger)sidesImaged
                              copies:(NSInteger)copies
                     applicationName:(NSString *)applicationName
                      staticNotifyIP:(nullable NSString *)staticNotifyIP {
    // Section 2: jobDataBlock
    NSMutableData *payload = [NSMutableData dataWithCapacity:512];
    [self appendCString:hostName toData:payload];
    [self appendCString:userName toData:payload];
    [self appendCString:jobName toData:payload];
    [self appendCString:[NSString stringWithFormat:@"%ld", (long)sidesImaged] toData:payload];

    // Section 3a: answerBlock
    NSArray<NSDictionary *> *effectiveDescriptors = descriptors ?: @[];
    if (effectiveDescriptors.count > 0) {
        NSDictionary *first = effectiveDescriptors[0];
        if ([first[PUDescType] isEqualToString:PUTypeGuest] &&
            [first[PUDescAnswer] isKindOfClass:[NSString class]] &&
            ((NSString *)first[PUDescAnswer]).length > 0) {
            // When GuestAccounts is answered non-empty, guest username overrides job user
            // and remaining questions are bypassed (matching original answerBlockForDescriptors:)
            effectiveDescriptors = @[];
        }
    }

    for (NSDictionary *desc in effectiveDescriptors) {
        if ([desc[PUDescSkipped] boolValue]) continue;
        NSString *name = desc[PUDescName] ?: @"";
        NSString *answer = desc[PUDescAnswer] ?: @"";
        NSString *level = desc[PUDescHierarchyLevel] ?: @"";
        if (level.length > 0) {
            [self appendCString:@"CC_Static" toData:payload];
            [self appendCString:[NSString stringWithFormat:@"%@\r%@", level, answer] toData:payload];
        } else {
            [self appendCString:name toData:payload];
            [self appendCString:answer toData:payload];
        }
    }

    // Section 3b: staticNotifyIPBlock
    if (staticNotifyIP.length > 0) {
        [self appendCString:@"StaticNotifyIP" toData:payload];
        [self appendCString:staticNotifyIP toData:payload];
    }

    NSUInteger section23Len = payload.length;

    // Section 4: XMLPropertiesBlock
    NSString *xml = [NSString stringWithFormat:
                     @"<AppTrackerJob>\n"
                     @"<ProcessExecutable>%@</ProcessExecutable>\n"
                     @"<AppTrackerPages>%ld</AppTrackerPages>\n"
                     @"<AppTrackerCopies>%ld</AppTrackerCopies>\n"
                     @"</AppTrackerJob>",
                     applicationName ?: @"Unknown",
                     (long)sidesImaged,
                     (long)(copies > 0 ? copies : 1)];
    NSData *xmlData = [xml dataUsingEncoding:NSISOLatin1StringEncoding allowLossyConversion:YES];
    NSUInteger section4Len = xmlData.length;
    [payload appendData:xmlData];

    // Encrypt entire payload with Pharos RC4 key
    NSData *encrypted = [PURC4 pharosTransformData:payload];

    // Prepend 32-byte plaintext signature block
    NSData *sig = [self signatureBlockWithPayloadLength:encrypted.length
                                        section23Length:section23Len
                                         section4Length:section4Len];
    NSMutableData *block = [NSMutableData dataWithCapacity:sig.length + encrypted.length];
    [block appendData:sig];
    [block appendData:encrypted];
    return block;
}

@end

#pragma mark - PUValidator

@implementation PUValidator

+ (BOOL)validateValue:(NSString *)value
        forDescriptor:(NSDictionary *)descriptor
         errorMessage:(NSString * _Nullable * _Nullable)errorMessage {
    if ([descriptor[PUDescSkipValidation] boolValue]) return YES;

    NSString *val = value ?: @"";
    NSString *prompt = descriptor[PUDescPrompt] ?: descriptor[PUDescName] ?: @"This field";
    NSString *type = descriptor[PUDescType] ?: PUTypeString;
    BOOL mandatory = [descriptor[PUDescMandatory] boolValue];
    NSInteger maxLen = [descriptor[PUDescLength] integerValue];
    double minVal = [descriptor[PUDescMin] doubleValue];
    double maxVal = [descriptor[PUDescMax] doubleValue];

    if (val.length == 0) {
        if (mandatory) {
            if (errorMessage) *errorMessage = [NSString stringWithFormat:@"%@ is required.", prompt];
            return NO;
        }
        return YES;
    }

    if (maxLen > 0 && (NSInteger)val.length > maxLen) {
        if (errorMessage) *errorMessage = [NSString stringWithFormat:@"%@ must be at most %ld characters.", prompt, (long)maxLen];
        return NO;
    }

    if ([type isEqualToString:PUTypeInt]) {
        NSScanner *sc = [NSScanner scannerWithString:val];
        long long n = 0;
        if (![sc scanLongLong:&n] || !sc.isAtEnd) {
            if (errorMessage) *errorMessage = [NSString stringWithFormat:@"%@ must be a whole number.", prompt];
            return NO;
        }
        if (maxVal > minVal && ((double)n < minVal || (double)n > maxVal)) {
            if (errorMessage) *errorMessage = [NSString stringWithFormat:@"%@ must be between %.0f and %.0f.", prompt, minVal, maxVal];
            return NO;
        }
    } else if ([type isEqualToString:PUTypeFloat] || [type isEqualToString:PUTypeMoney]) {
        NSScanner *sc = [NSScanner scannerWithString:val];
        double d = 0;
        if (![sc scanDouble:&d] || !sc.isAtEnd) {
            if (errorMessage) *errorMessage = [NSString stringWithFormat:@"%@ must be a valid number.", prompt];
            return NO;
        }
        if (maxVal > minVal && (d < minVal || d > maxVal)) {
            if (errorMessage) *errorMessage = [NSString stringWithFormat:@"%@ must be between %.2f and %.2f.", prompt, minVal, maxVal];
            return NO;
        }
    } else if ([type isEqualToString:PUTypePhone]) {
        NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:@"0123456789-+() .extEXT"];
        if ([val rangeOfCharacterFromSet:[allowed invertedSet]].location != NSNotFound) {
            if (errorMessage) *errorMessage = [NSString stringWithFormat:@"%@ contains invalid phone number characters.", prompt];
            return NO;
        }
    }

    return YES;
}

@end

#pragma mark - PULastAnswersManager

@implementation PULastAnswersManager

+ (instancetype)sharedManager {
    static PULastAnswersManager *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[PULastAnswersManager alloc] init];
    });
    return inst;
}

- (NSURL *)cacheFileURL {
    NSURL *caches = [[NSFileManager defaultManager] URLForDirectory:NSCachesDirectory
                                                           inDomain:NSUserDomainMask
                                                  appropriateForURL:nil
                                                             create:YES
                                                              error:nil];
    return [caches URLByAppendingPathComponent:@"com.pharos.popup.lastanswers"];
}

- (nullable NSDictionary<NSString *, NSString *> *)savedAnswersForQueueKey:(NSString *)queueKey {
    if (queueKey.length == 0) return nil;
    NSDictionary *all = [NSDictionary dictionaryWithContentsOfURL:[self cacheFileURL]];
    NSDictionary *entry = all[queueKey];
    if (![entry isKindOfClass:[NSDictionary class]]) return nil;

    NSInteger purgeMins = [[PUPreferences sharedPreferences] lastAnswersPurgeTimeMinutes];
    NSDate *savedAt = entry[@"savedAt"];
    if (purgeMins > 0 && [savedAt isKindOfClass:[NSDate class]]) {
        if ([[NSDate date] timeIntervalSinceDate:savedAt] > (double)(purgeMins * 60)) {
            return nil;
        }
    }
    NSDictionary *answers = entry[@"answers"];
    return [answers isKindOfClass:[NSDictionary class]] ? answers : nil;
}

- (void)saveAnswersFromDescriptors:(NSArray<NSDictionary *> *)descriptors forQueueKey:(NSString *)queueKey {
    if (queueKey.length == 0) return;
    NSMutableDictionary *all = [[NSDictionary dictionaryWithContentsOfURL:[self cacheFileURL]] mutableCopy] ?: [NSMutableDictionary dictionary];
    NSMutableDictionary<NSString *, NSString *> *answers = [NSMutableDictionary dictionary];
    for (NSDictionary *d in descriptors) {
        NSInteger flags = [d[PUDescFlags] integerValue];
        // Never cache passwords!
        if (flags & PUFlagPassword) continue;
        NSString *name = d[PUDescName];
        NSString *ans = d[PUDescAnswer];
        if (name.length > 0 && ans.length > 0) {
            answers[name] = ans;
        }
    }
    all[queueKey] = @{
        @"savedAt": [NSDate date],
        @"answers": answers
    };
    [all writeToURL:[self cacheFileURL] atomically:YES];
}

- (BOOL)clearAllSavedAnswersWithError:(NSError * _Nullable * _Nullable)error {
    NSURL *url = [self cacheFileURL];
    if (![[NSFileManager defaultManager] fileExistsAtPath:url.path]) {
        return YES;
    }
    return [[NSFileManager defaultManager] removeItemAtURL:url error:error];
}

@end
