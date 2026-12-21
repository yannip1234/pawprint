#import "PUIPC.h"
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/un.h>
#import <unistd.h>
#import <errno.h>
#import <arpa/inet.h>

static const uint32_t kPUIPCMaxPayload = 16 * 1024 * 1024; // 16 MB

static BOOL pu_write_all(int fd, const void *buf, size_t len) {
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

static BOOL pu_read_all(int fd, void *buf, size_t len) {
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

static BOOL pu_send_dict(int fd, NSDictionary *dict) {
    NSError *err = nil;
    NSData *payload = [NSPropertyListSerialization dataWithPropertyList:dict
                                                                 format:NSPropertyListBinaryFormat_v1_0
                                                                options:0
                                                                  error:&err];
    if (!payload || payload.length > kPUIPCMaxPayload) return NO;
    uint32_t netLen = htonl((uint32_t)payload.length);
    if (!pu_write_all(fd, &netLen, sizeof(netLen))) return NO;
    return pu_write_all(fd, payload.bytes, payload.length);
}

static NSDictionary * _Nullable pu_recv_dict(int fd) {
    uint32_t netLen = 0;
    if (!pu_read_all(fd, &netLen, sizeof(netLen))) return nil;
    uint32_t len = ntohl(netLen);
    if (len == 0 || len > kPUIPCMaxPayload) return nil;
    NSMutableData *buf = [NSMutableData dataWithLength:len];
    if (!pu_read_all(fd, buf.mutableBytes, len)) return nil;
    NSError *err = nil;
    id obj = [NSPropertyListSerialization propertyListWithData:buf
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:&err];
    if (![obj isKindOfClass:[NSDictionary class]]) return nil;
    return (NSDictionary *)obj;
}

static void pu_set_timeouts(int fd, NSTimeInterval timeoutSeconds) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    if (timeoutSeconds > 0) {
        struct timeval tv;
        tv.tv_sec = (time_t)timeoutSeconds;
        tv.tv_usec = (suseconds_t)((timeoutSeconds - (double)tv.tv_sec) * 1e6);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
}

@implementation PUIPC

+ (nullable NSDictionary *)sendMessage:(NSDictionary *)message
                          toSocketPath:(NSString *)socketPath
                               timeout:(NSTimeInterval)timeoutSeconds
                                 error:(NSError * _Nullable * _Nullable)error {
    if (!message || socketPath.length == 0) {
        if (error) *error = [NSError errorWithDomain:@"PUIPC" code:EINVAL userInfo:@{NSLocalizedDescriptionKey: @"Invalid IPC arguments"}];
        return nil;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return nil;
    }
    pu_set_timeouts(fd, timeoutSeconds);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const char *cpath = socketPath.fileSystemRepresentation;
    if (strlen(cpath) >= sizeof(addr.sun_path)) {
        close(fd);
        if (error) *error = [NSError errorWithDomain:@"PUIPC" code:ENAMETOOLONG userInfo:@{NSLocalizedDescriptionKey: @"Socket path too long"}];
        return nil;
    }
    strlcpy(addr.sun_path, cpath, sizeof(addr.sun_path));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithUTF8String:strerror(e)]}];
        return nil;
    }

    if (!pu_send_dict(fd, message)) {
        close(fd);
        if (error) *error = [NSError errorWithDomain:@"PUIPC" code:EIO userInfo:@{NSLocalizedDescriptionKey: @"Failed to write IPC request"}];
        return nil;
    }

    NSDictionary *reply = pu_recv_dict(fd);
    close(fd);
    if (!reply && error) {
        *error = [NSError errorWithDomain:@"PUIPC" code:EIO userInfo:@{NSLocalizedDescriptionKey: @"Failed to read IPC reply"}];
    }
    return reply;
}

@end

@implementation PUIPCServer {
    NSString *_socketPath;
    mode_t _mode;
    PUIPCRequestHandler _handler;
    int _listenFD;
    dispatch_queue_t _acceptQueue;
    dispatch_source_t _acceptSource;
}

- (NSString *)socketPath {
    return _socketPath;
}

- (nullable instancetype)initWithSocketPath:(NSString *)socketPath
                                permissions:(mode_t)mode
                                    handler:(PUIPCRequestHandler)handler {
    self = [super init];
    if (self) {
        _socketPath = [socketPath copy];
        _mode = mode;
        _handler = [handler copy];
        _listenFD = -1;
        _acceptQueue = dispatch_queue_create("com.pharos.ipc.accept", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (BOOL)startWithError:(NSError * _Nullable * _Nullable)error {
    if (_listenFD >= 0) return YES;

    const char *cpath = _socketPath.fileSystemRepresentation;
    unlink(cpath);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return NO;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(cpath) >= sizeof(addr.sun_path)) {
        close(fd);
        if (error) *error = [NSError errorWithDomain:@"PUIPC" code:ENAMETOOLONG userInfo:nil];
        return NO;
    }
    strlcpy(addr.sun_path, cpath, sizeof(addr.sun_path));

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil];
        return NO;
    }

    chmod(cpath, _mode);

    if (listen(fd, 16) != 0) {
        int e = errno;
        close(fd);
        unlink(cpath);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil];
        return NO;
    }

    _listenFD = fd;
    _acceptSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, _acceptQueue);
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(_acceptSource, ^{
        PUIPCServer *strongSelf = weakSelf;
        if (!strongSelf) return;
        int clientFD = accept(strongSelf->_listenFD, NULL, NULL);
        if (clientFD < 0) return;
        PUIPCRequestHandler handler = strongSelf->_handler;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            pu_set_timeouts(clientFD, 300.0); // Popup dialogs can wait for user input
            NSDictionary *req = pu_recv_dict(clientFD);
            if (req && handler) {
                NSDictionary *resp = handler(req);
                pu_send_dict(clientFD, resp ?: @{});
            }
            close(clientFD);
        });
    });
    dispatch_resume(_acceptSource);
    return YES;
}

- (void)stop {
    if (_acceptSource) {
        dispatch_source_cancel(_acceptSource);
        _acceptSource = nil;
    }
    if (_listenFD >= 0) {
        close(_listenFD);
        _listenFD = -1;
    }
    if (_socketPath.length > 0) {
        unlink(_socketPath.fileSystemRepresentation);
    }
}

- (void)dealloc {
    [self stop];
}

@end
