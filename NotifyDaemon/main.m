#import <Foundation/Foundation.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <unistd.h>
#import <signal.h>
#import <errno.h>

#import "PSComPacket.h"
#import "PUCrypto.h"
#import "PUIPC.h"
#import "PUPreferences.h"

static NSString * const kPSNotifydDefaultSocket = @"/var/tmp/com.pharos.psnotifyd";

static BOOL sock_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        sent += (size_t)n;
    }
    return YES;
}

static BOOL sock_read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        got += (size_t)n;
    }
    return YES;
}

static NSData * _Nullable read_pscom_packet(int fd) {
    uint8_t hdr[13];
    if (!sock_read_exact(fd, hdr, sizeof(hdr))) return nil;
    if (memcmp(hdr, "PSCOM", 5) != 0) return nil;
    uint32_t leTotal = 0;
    memcpy(&leTotal, hdr + 5, 4);
    uint32_t totalLen = CFSwapInt32LittleToHost(leTotal);
    if (totalLen < 13 || totalLen > 4 * 1024 * 1024) return nil;

    NSMutableData *pkt = [NSMutableData dataWithLength:totalLen];
    memcpy(pkt.mutableBytes, hdr, 13);
    if (totalLen > 13) {
        if (!sock_read_exact(fd, (uint8_t *)pkt.mutableBytes + 13, totalLen - 13)) {
            return nil;
        }
    }
    return pkt;
}

#pragma mark - NFListener (Session Registry + TCP 28201 Server)

@interface NFListener : NSObject
@property (nonatomic, strong) NSLock *lock;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSDictionary *> *agentsByUser;
@property (nonatomic, copy, nullable) NSString *activeUser;
@property (nonatomic, assign) NSInteger nextSessionId;
@property (nonatomic, strong) PSComRSAKeyPair *rsaKeyPair;
@property (nonatomic, strong) PUIPCServer *ipcServer;
@end

@implementation NFListener

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
        _agentsByUser = [NSMutableDictionary dictionary];
        _nextSessionId = 2;
        _rsaKeyPair = [PSComRSAKeyPair generate1024BitKeyPair];
    }
    return self;
}

- (NSDictionary *)handleIPCRequest:(NSDictionary *)req {
    NSString *action = req[@"action"];
    NSString *username = req[@"username"];

    [self.lock lock];
    @try {
        if ([action isEqualToString:@"registerAgent"] && username.length > 0) {
            NSString *agentSocket = req[@"agentSocket"] ?: @"";
            NSNumber *existingSID = self.agentsByUser[username][@"sessionId"];
            NSInteger sid = existingSID ? existingSID.integerValue : self.nextSessionId++;
            self.agentsByUser[username] = @{
                @"sessionId": @(sid),
                @"agentSocket": agentSocket
            };
            if (!self.activeUser) self.activeUser = username;
            NSLog(@"psnotifyd: registered Notify agent for '%@' (session %ld, socket %@)",
                  username, (long)sid, agentSocket);
            return @{ @"ok": @YES, @"sessionId": @(sid) };
        }
        if ([action isEqualToString:@"unregisterAgent"] && username.length > 0) {
            [self.agentsByUser removeObjectForKey:username];
            if ([self.activeUser isEqualToString:username]) self.activeUser = nil;
            return @{ @"ok": @YES };
        }
        if ([action isEqualToString:@"setActiveUser"]) {
            self.activeUser = username;
            return @{ @"ok": @YES };
        }
        if ([action isEqualToString:@"sessionIdForUsername"] && username.length > 0) {
            NSNumber *sid = self.agentsByUser[username][@"sessionId"];
            return @{ @"sessionId": sid ?: @0 };
        }
        return @{ @"error": @"unknown action" };
    } @finally {
        [self.lock unlock];
    }
}

- (nullable NSString *)agentSocketForSessionId:(NSInteger)sessionId {
    [self.lock lock];
    @try {
        if (sessionId > 0) {
            for (NSDictionary *info in self.agentsByUser.allValues) {
                if ([info[@"sessionId"] integerValue] == sessionId) {
                    return info[@"agentSocket"];
                }
            }
        }
        if (self.activeUser && self.agentsByUser[self.activeUser]) {
            return self.agentsByUser[self.activeUser][@"agentSocket"];
        }
        NSDictionary *any = self.agentsByUser.allValues.firstObject;
        return any[@"agentSocket"];
    } @finally {
        [self.lock unlock];
    }
}

- (void)handleTCPConnection:(int)clientFD {
    @autoreleasepool {
        int one = 1;
        setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        struct timeval tv = { .tv_sec = 60, .tv_usec = 0 };
        setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        // 1. Handshake: send AUTHENTICATE(challenge, encSupported=1, pubExp, pubMod)
        int32_t challenge = (int32_t)(arc4random() & 0x7fffffff);
        int32_t expectedAuth = PSComAuthValueForNumber(challenge);

        PSComPacketBuilder *authPkt = [[PSComPacketBuilder alloc] initWithVerb:@"AUTHENTICATE" packetID:1];
        [authPkt addInt32:challenge obfuscated:YES];
        [authPkt addInt32:1 obfuscated:NO];
        [authPkt addBinary:self.rsaKeyPair.publicExponent obfuscated:NO];
        [authPkt addBinary:self.rsaKeyPair.publicModulus obfuscated:NO];
        NSData *authData = [authPkt serializeWithSessionKey:nil];
        if (!authData || !sock_write_all(clientFD, authData.bytes, authData.length)) {
            close(clientFD);
            return;
        }

        // 2. Read CONNECT(authResponse, [encryptedSessionKey])
        NSData *connRaw = read_pscom_packet(clientFD);
        if (!connRaw) { close(clientFD); return; }

        PSComPacketReader *conn = [[PSComPacketReader alloc] initWithPacketData:connRaw sessionKey:nil];
        if (!conn || ![conn.verb isEqualToString:@"CONNECT"]) {
            NSLog(@"psnotifyd: expected CONNECT, got %@", conn.verb);
            close(clientFD);
            return;
        }

        // CONNECT contains username/machine or authResponse depending on server version;
        // verify auth value and optional RSA-encrypted 16-byte session key.
        NSString *clientInfo = nil;
        NSString *authStr = nil;
        int32_t authVal = 0;
        BOOL isNull = NO;

        // Match original NFRequestHandler performHandshake:
        // Reads two strings (client host/user or unused), then verifies int32 authVal, then optional binary encKey
        if ((conn.peekTag & 0x3f) == kPSComTagString) {
            [conn readString:&clientInfo isNull:&isNull];
        }
        if ((conn.peekTag & 0x3f) == kPSComTagString) {
            [conn readString:&authStr isNull:&isNull];
        }
        if ((conn.peekTag & 0x3f) == kPSComTagInt32) {
            if (![conn readInt32:&authVal isNull:&isNull] || authVal != expectedAuth) {
                NSLog(@"psnotifyd: bad authentication value (got %d, expected %d)", authVal, expectedAuth);
                close(clientFD);
                return;
            }
        }

        NSData *sessionKey = nil;
        if (conn.hasMoreFields && (conn.peekTag & 0x3f) == kPSComTagBinary) {
            NSData *encKey = nil;
            if ([conn readBinary:&encKey isNull:&isNull] && !isNull && encKey.length > 0) {
                NSData *decrypted = [self.rsaKeyPair rawDecrypt:encKey];
                if (decrypted.length >= 16) {
                    // Raw RSA decryption returns key block with 16-byte AES key in the least-significant 16 bytes
                    // (or leading bytes depending on padding). Check for non-zero 16-byte tail.
                    sessionKey = [decrypted subdataWithRange:NSMakeRange(decrypted.length - 16, 16)];
                } else {
                    NSLog(@"psnotifyd: malformed encrypted session key");
                    close(clientFD);
                    return;
                }
            }
        }

        // Send CONNECT success response
        PSComPacketBuilder *connAck = [[PSComPacketBuilder alloc] initWithVerb:conn.verb packetID:conn.packetID];
        [connAck addChar:'S' obfuscated:NO];
        NSData *ackData = [connAck serializeWithSessionKey:sessionKey];
        if (!ackData || !sock_write_all(clientFD, ackData.bytes, ackData.length)) {
            close(clientFD);
            return;
        }

        // 3. Read request packet (NotifyMessageBox or NotifyQuestionBox)
        NSData *reqRaw = read_pscom_packet(clientFD);
        if (!reqRaw) { close(clientFD); return; }

        PSComPacketReader *req = [[PSComPacketReader alloc] initWithPacketData:reqRaw sessionKey:sessionKey];
        if (!req) { close(clientFD); return; }

        NSMutableDictionary *dict = [NSMutableDictionary dictionary];
        if ([req.verb isEqualToString:@"NotifyMessageBox"]) {
            dict[@"Request Type"] = @"Message";
            NSString *msg = @"";
            uint32_t style = 0, sessionId = 0;
            uint16_t respWanted = 0, timeout = 0;
            [req readString:&msg isNull:NULL];
            [req readUInt32:&style isNull:NULL];
            [req readUInt16:&respWanted isNull:NULL];
            [req readUInt16:&timeout isNull:NULL];
            [req readUInt32:&sessionId isNull:NULL];
            dict[@"Message"] = msg ?: @"";
            dict[@"Style"] = @(style);
            dict[@"Response Wanted"] = @(respWanted != 0);
            dict[@"Timeout"] = @(timeout);
            dict[@"SessionID"] = @(sessionId);
        } else if ([req.verb isEqualToString:@"NotifyQuestionBox"]) {
            dict[@"Request Type"] = @"Question";
            dict[@"Response Wanted"] = @YES;
            dict[@"Style"] = @1;
            uint16_t timeout = 0, answerType = 0, length = 0;
            float maxVal = 0, minVal = 0;
            NSString *msg = @"", *desc = @"", *defVal = @"";
            uint32_t sessionId = 0;

            [req readUInt16:&timeout isNull:NULL];
            [req readString:&msg isNull:NULL];
            [req readString:&desc isNull:NULL];
            [req readUInt16:&answerType isNull:NULL];
            [req readUInt16:&length isNull:NULL];
            [req readFloat:&maxVal isNull:NULL];
            [req readFloat:&minVal isNull:NULL];
            [req readString:&defVal isNull:NULL];

            dict[@"Timeout"] = @(timeout);
            dict[@"Message"] = msg ?: @"";
            dict[@"Description"] = desc ?: @"";
            dict[@"Answer Type"] = @(answerType);
            dict[@"Length"] = @(length);
            dict[@"Max Value"] = @(maxVal);
            dict[@"Min Value"] = @(minVal);
            dict[@"Default Value"] = defVal ?: @"";

            if (answerType == 4) { // List question
                uint32_t count = 0;
                NSMutableArray<NSString *> *listValues = [NSMutableArray array];
                if ([req readArrayLength:&count]) {
                    for (uint32_t i = 0; i < count && i < 10000; i++) {
                        NSString *item = nil;
                        if ([req readString:&item isNull:NULL] && item.length > 0) {
                            [listValues addObject:item];
                        }
                    }
                }
                dict[@"List Values"] = listValues;
            }
            [req readUInt32:&sessionId isNull:NULL];
            dict[@"SessionID"] = @(sessionId);
        } else {
            NSLog(@"psnotifyd: unexpected verb '%@'", req.verb);
            close(clientFD);
            return;
        }

        // 4. Forward notification to user's Notify.app agent
        NSInteger targetSession = [dict[@"SessionID"] integerValue];
        NSString *agentSock = [self agentSocketForSessionId:targetSession];
        BOOL wantsResponse = [dict[@"Response Wanted"] boolValue];

        NSDictionary *agentReply = nil;
        if (agentSock.length > 0) {
            NSTimeInterval ipcTimeout = MAX(30.0, [dict[@"Timeout"] doubleValue] + 15.0);
            agentReply = [PUIPC sendMessage:@{
                @"action": wantsResponse ? @"responseForNotification" : @"showNotification",
                @"request": dict
            } toSocketPath:agentSock timeout:ipcTimeout error:nil];
        }

        // 5. Send encrypted PSCom response packet back to Pharos Print Server
        PSComPacketBuilder *respPkt = [[PSComPacketBuilder alloc] initWithVerb:req.verb packetID:req.packetID];
        [respPkt addChar:'S' obfuscated:NO];
        if (wantsResponse) {
            uint16_t didTimeout = (uint16_t)[agentReply[@"Did Timeout"] unsignedIntValue];
            uint16_t dialogResult = (uint16_t)[agentReply[@"Dialog Result"] unsignedIntValue];
            [respPkt addUInt16:didTimeout obfuscated:NO];
            [respPkt addUInt16:dialogResult obfuscated:NO];
            NSString *respVal = agentReply[@"Response Value"];
            if ([respVal isKindOfClass:[NSString class]]) {
                [respPkt addString:respVal obfuscated:YES];
            }
        }
        NSData *respData = [respPkt serializeWithSessionKey:sessionKey];
        if (respData) {
            sock_write_all(clientFD, respData.bytes, respData.length);
        }
        close(clientFD);
    }
}

- (void)start {
    // 1. Start Unix IPC server for Notify.app and Popup.app
    const char *sockOverride = getenv("PHAROS_PSNOTIFYD_SOCKET");
    NSString *sockPath = (sockOverride && sockOverride[0])
        ? [NSString stringWithUTF8String:sockOverride]
        : kPSNotifydDefaultSocket;

    __weak typeof(self) weakSelf = self;
    self.ipcServer = [[PUIPCServer alloc] initWithSocketPath:sockPath
                                                 permissions:0666
                                                     handler:^NSDictionary * _Nullable(NSDictionary *req) {
        return [weakSelf handleIPCRequest:req];
    }];
    NSError *err = nil;
    if (![self.ipcServer startWithError:&err]) {
        NSLog(@"psnotifyd: failed to bind IPC socket %@: %@", sockPath, err);
    }

    // 2. Notify running Notify.app instances that psnotifyd is ready
    [[NSDistributedNotificationCenter defaultCenter]
        postNotificationName:@"com.pharos.psnotifyd.started"
                      object:nil
                    userInfo:nil
          deliverImmediately:YES];

    // 3. Start TCP listener on port 28201 (or preference/env override)
    NSInteger port = [[PUPreferences sharedPreferences] notifyClientPort];
    const char *portOverride = getenv("PHAROS_NOTIFY_PORT");
    if (portOverride && portOverride[0]) {
        port = atoi(portOverride);
    }

    int listenFD = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFD < 0) {
        NSLog(@"psnotifyd: socket() failed: %s", strerror(errno));
        return;
    }
    int one = 1;
    setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(listenFD, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        NSLog(@"psnotifyd: bind(port %ld) failed: %s", (long)port, strerror(errno));
        close(listenFD);
        return;
    }
    if (listen(listenFD, 16) != 0) {
        NSLog(@"psnotifyd: listen() failed: %s", strerror(errno));
        close(listenFD);
        return;
    }

    NSLog(@"psnotifyd: listening on TCP port %ld and Unix socket %@", (long)port, sockPath);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
        while (YES) {
            struct sockaddr_in peer;
            socklen_t peerLen = sizeof(peer);
            int clientFD = accept(listenFD, (struct sockaddr *)&peer, &peerLen);
            if (clientFD < 0) {
                if (errno == EINTR) continue;
                usleep(50000);
                continue;
            }
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                [self handleTCPConnection:clientFD];
            });
        }
    });
}

@end

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    signal(SIGPIPE, SIG_IGN);
    @autoreleasepool {
        NFListener *listener = [[NFListener alloc] init];
        [listener start];
        [[NSRunLoop mainRunLoop] run];
    }
    return 0;
}
