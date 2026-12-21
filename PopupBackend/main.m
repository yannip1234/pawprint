#import <Foundation/Foundation.h>
#import <notify.h>
#import <pwd.h>
#import <signal.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <netdb.h>
#import <unistd.h>
#import <errno.h>

#import "PUCrypto.h"
#import "PUIPC.h"

// CUPS backend exit codes (from <cups/backend.h>)
enum {
    PU_CUPS_BACKEND_OK            = 0,
    PU_CUPS_BACKEND_FAILED        = 1,
    PU_CUPS_BACKEND_AUTH_REQUIRED = 2,
    PU_CUPS_BACKEND_HOLD          = 3,
    PU_CUPS_BACKEND_STOP          = 4,
    PU_CUPS_BACKEND_CANCEL        = 5,
};

static volatile pid_t gChildPID = -1;

static void handle_sigterm(int sig) {
    (void)sig;
    pid_t pid = gChildPID;
    if (pid > 0) {
        kill(pid, SIGTERM);
    }
    _exit(0);
}

static void handle_sigpipe(int sig) {
    (void)sig;
    pid_t pid = gChildPID;
    if (pid > 0) {
        kill(pid, SIGTERM);
    }
    _exit(1);
}

static BOOL write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        sent += (size_t)n;
    }
    return YES;
}

#pragma mark - LPD Public Key Query (port 515)

static BOOL get_lpd_public_key(NSString *deviceURI,
                               NSString * _Nullable * _Nonnull outModulus,
                               NSString * _Nullable * _Nonnull outExponent) {
    *outModulus = nil;
    *outExponent = nil;

    NSURL *url = [NSURL URLWithString:deviceURI];
    NSString *host = url.host;
    if (host.length == 0) return NO;

    const char *portStr = getenv("PHAROS_LPD_PORT");
    if (!portStr || portStr[0] == '\0') {
        portStr = "515";
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host.UTF8String, portStr, &hints, &res) != 0 || !res) {
        return NO;
    }

    int sock = -1;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock < 0) continue;

        struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));

        if (connect(sock, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);
    if (sock < 0) return NO;

    // Exact 27-byte Pharos LPD GetPublicKey command
    static const char kCmd[] = "\x06printer user GetPublicKey\n";
    if (!write_all_fd(sock, (const uint8_t *)kCmd, sizeof(kCmd) - 1)) {
        close(sock);
        return NO;
    }

    uint8_t buf[0x2004];
    size_t total = 0;
    while (total < sizeof(buf)) {
        ssize_t n = recv(sock, buf + total, sizeof(buf) - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
        if (buf[total - 1] == '\n') break;
    }
    close(sock);

    // Must start with 0x01 and end with '\n'
    if (total < 3 || buf[0] != 0x01 || buf[total - 1] != '\n') {
        return NO;
    }

    NSString *line = [[NSString alloc] initWithBytes:(buf + 1)
                                              length:(total - 2)
                                            encoding:NSASCIIStringEncoding];
    if (!line) return NO;

    NSArray<NSString *> *parts = [line componentsSeparatedByString:@" "];
    if (parts.count != 2) return NO;

    // Note: LPD GetPublicKey returns "<exponentHex> <modulusHex>"
    NSString *expHex = parts[0];
    NSString *modHex = parts[1];
    if (expHex.length == 0 || modHex.length == 0) return NO;
    if ((expHex.length % 2) != 0 || (modHex.length % 2) != 0) return NO;

    *outExponent = expHex;
    *outModulus = modHex;
    return YES;
}

#pragma mark - Encryption Header & Stream Writing

static BOOL write_encryption_header(int fd,
                                    NSData *sessionKey,
                                    NSString *modulusHex,
                                    NSString *exponentHex) {
    // Original popup backend appends 4 zero bytes to 16-byte sessionKey (20 bytes total)
    NSMutableData *paddedKey = [sessionKey mutableCopy];
    [paddedKey increaseLengthBy:4];

    NSString *encHex = [PUNotRsa notRsaEncryptData:paddedKey
                                       withModulus:modulusHex
                                          exponent:exponentHex];
    if (encHex.length == 0) {
        fprintf(stderr, "ERROR: popup - failed to encrypt session key\n");
        return NO;
    }

    // Exact 13-byte headerPrefix: \xc7\xc6\xc5\xc4\xc3\xc2\xc1\xc0 + "00011"
    static const uint8_t kHeaderPrefix[13] = {
        0xc7, 0xc6, 0xc5, 0xc4, 0xc3, 0xc2, 0xc1, 0xc0,
        '0', '0', '0', '1', '1'
    };
    static const uint8_t kHeaderSuffix[1] = { ' ' };

    NSMutableData *header = [NSMutableData dataWithCapacity:13 + encHex.length + 1];
    [header appendBytes:kHeaderPrefix length:sizeof(kHeaderPrefix)];
    [header appendData:[encHex dataUsingEncoding:NSASCIIStringEncoding]];
    [header appendBytes:kHeaderSuffix length:sizeof(kHeaderSuffix)];

    if (!write_all_fd(fd, header.bytes, header.length)) {
        fprintf(stderr, "ERROR: popup - unable to write encryption header\n");
        return NO;
    }
    return YES;
}

static BOOL write_encrypted_stream(int outFD, NSData *popupBlock, FILE *inputFile, NSData *sessionKey) {
    PUAESCBC128Queue *queue = [[PUAESCBC128Queue alloc] initWithKey:sessionKey];
    if (!queue) return NO;

    if (popupBlock.length > 0) {
        [queue writePlaintext:popupBlock];
        NSData *ct = [queue readCiphertext];
        if (ct.length > 0 && !write_all_fd(outFD, ct.bytes, ct.length)) {
            return NO;
        }
    }

    uint8_t buf[65536];
    while (YES) {
        size_t n = fread(buf, 1, sizeof(buf), inputFile);
        if (n > 0) {
            [queue writePlaintext:[NSData dataWithBytesNoCopy:buf length:n freeWhenDone:NO]];
            NSData *ct = [queue readCiphertext];
            if (ct.length > 0 && !write_all_fd(outFD, ct.bytes, ct.length)) {
                return NO;
            }
        }
        if (n < sizeof(buf)) {
            if (ferror(inputFile)) {
                fprintf(stderr, "ERROR: popup - error reading print job file\n");
                return NO;
            }
            break;
        }
    }

    [queue closePlaintext];
    NSData *tail = [queue readCiphertext];
    if (tail.length > 0 && !write_all_fd(outFD, tail.bytes, tail.length)) {
        return NO;
    }
    return YES;
}

static BOOL write_plaintext_stream(int outFD, NSData *popupBlock, FILE *inputFile) {
    if (popupBlock.length > 0) {
        if (!write_all_fd(outFD, popupBlock.bytes, popupBlock.length)) {
            return NO;
        }
    }

    uint8_t buf[65536];
    while (YES) {
        size_t n = fread(buf, 1, sizeof(buf), inputFile);
        if (n > 0) {
            if (!write_all_fd(outFD, buf, n)) {
                return NO;
            }
        }
        if (n < sizeof(buf)) {
            if (ferror(inputFile)) {
                fprintf(stderr, "ERROR: popup - error reading print job file\n");
                return NO;
            }
            break;
        }
    }
    return YES;
}

#pragma mark - Popup.app Wake & IPC

static BOOL popup_socket_ready(NSString *socketPath, uid_t expectedUID) {
    struct stat st;
    if (lstat(socketPath.fileSystemRepresentation, &st) != 0) {
        return NO;
    }
    if (!S_ISSOCK(st.st_mode) || st.st_uid != expectedUID) {
        return NO;
    }
    NSDictionary *reply = [PUIPC sendMessage:@{ @"action": @"ping" }
                                toSocketPath:socketPath
                                     timeout:1.0
                                       error:nil];
    return [reply[@"ok"] boolValue];
}

static NSString * _Nullable wait_for_popup_socket(NSString *expectedUser, NSTimeInterval timeout) {
    // Allow explicit socket override for headless automated integration testing
    const char *overrideSock = getenv("PHAROS_POPUP_SOCKET");
    if (overrideSock && overrideSock[0] != '\0') {
        return [NSString stringWithUTF8String:overrideSock];
    }

    if (expectedUser.length == 0) {
        fprintf(stderr, "ERROR: popup - unknown user ''\n");
        return nil;
    }
    struct passwd *pw = getpwnam(expectedUser.UTF8String);
    if (!pw) {
        fprintf(stderr, "ERROR: popup - unknown user '%s'\n", expectedUser.UTF8String);
        return nil;
    }

    uid_t targetUID = pw->pw_uid;
    const char *dirOverride = getenv("PHAROS_POPUP_SOCKET_DIR");
    NSString *sockDir = (dirOverride && dirOverride[0] != '\0')
        ? [NSString stringWithUTF8String:dirOverride]
        : @"/var/tmp";
    NSString *socketPath = [sockDir stringByAppendingPathComponent:
                            [NSString stringWithFormat:@"com.pharos.popup.%u.sock", targetUID]];

    if (popup_socket_ready(socketPath, targetUID)) {
        return socketPath;
    }

    // Wake the user's LaunchAgent (com.pharos.popup.plist watches com.pharos.popup.start)
    notify_post("com.pharos.popup.start");

    NSDate *start = [NSDate date];
    NSDate *deadline = [start dateByAddingTimeInterval:timeout];
    BOOL retriedNotify = NO;

    while ([[NSDate date] compare:deadline] == NSOrderedAscending) {
        usleep(100000);
        if (popup_socket_ready(socketPath, targetUID)) {
            return socketPath;
        }
        if (!retriedNotify && [[NSDate date] timeIntervalSinceDate:start] >= 2.0) {
            retriedNotify = YES;
            notify_post("com.pharos.popup.start");
        }
    }

    return nil;
}

#pragma mark - Main

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        // CUPS backend discovery mode
        if (argc == 1) {
            printf("network popup \"Unknown\" \"Pharos Print Server\"\n");
            fflush(stdout);
            return PU_CUPS_BACKEND_OK;
        }

        if (argc != 6 && argc != 7) {
            fprintf(stderr, "ERROR: popup - expected 6 or 7 arguments, received %d\n", argc);
            return PU_CUPS_BACKEND_FAILED;
        }

        const char *contentType = getenv("CONTENT_TYPE");
        if (contentType && strcmp(contentType, "application/vnd.cups-command") == 0) {
            fprintf(stderr, "ERROR: popup - CUPS command jobs are not supported on popup queues\n");
            return PU_CUPS_BACKEND_CANCEL;
        }

        signal(SIGTERM, handle_sigterm);
        signal(SIGPIPE, handle_sigpipe);

        NSProcessInfo *proc = [NSProcessInfo processInfo];
        NSArray<NSString *> *args = proc.arguments;
        NSDictionary<NSString *, NSString *> *env = proc.environment;
        NSString *jobUser = (argc > 2) ? [NSString stringWithUTF8String:argv[2]] : @"";

        // 1. Wake Popup.app and obtain the per-user Unix socket path
        NSString *socketPath = wait_for_popup_socket(jobUser, 30.0);
        if (socketPath.length == 0) {
            fprintf(stderr, "ERROR: popup - timed out waiting for Popup client for user '%s'\n",
                    jobUser.UTF8String);
            return PU_CUPS_BACKEND_CANCEL;
        }

        // 2. Request popupBlock from Popup.app (may display interactive prompt dialog)
        NSError *ipcError = nil;
        NSDictionary *reply = [PUIPC sendMessage:@{
            @"action": @"popupBlock",
            @"arguments": args ?: @[],
            @"environment": env ?: @{},
        }
                                    toSocketPath:socketPath
                                         timeout:600.0
                                           error:&ipcError];

        NSData *popupBlock = reply[@"popupBlock"];
        if (![popupBlock isKindOfClass:[NSData class]] || popupBlock.length == 0) {
            NSString *reason = reply[@"error"] ?: ipcError.localizedDescription ?: @"cancelled by user";
            fprintf(stderr, "INFO: popup - job cancelled (%s)\n", reason.UTF8String);
            return PU_CUPS_BACKEND_CANCEL;
        }

        // 3. Determine Device URI and rewrite popup:// -> lpd://
        NSString *origURI = env[@"DEVICE_URI"];
        if (origURI.length == 0) {
            origURI = [NSString stringWithUTF8String:argv[0]];
        }
        NSString *lpdURI = origURI;
        if ([origURI.lowercaseString hasPrefix:@"popup://"]) {
            lpdURI = [@"lpd://" stringByAppendingString:[origURI substringFromIndex:8]];
        }

        // 4. Open job input stream (stdin if argc == 6, else file argv[6])
        FILE *inputFile = stdin;
        BOOL closeInput = NO;
        if (argc == 7) {
            inputFile = fopen(argv[6], "rb");
            if (!inputFile) {
                fprintf(stderr, "ERROR: popup - unable to open print file '%s': %s\n",
                        argv[6], strerror(errno));
                return PU_CUPS_BACKEND_FAILED;
            }
            closeInput = YES;
        }

        // 5. Negotiate LPD transport encryption (if supported by Pharos Print Server)
        NSString *modulus = nil;
        NSString *exponent = nil;
        BOOL useEncryption = get_lpd_public_key(origURI, &modulus, &exponent);
        NSData *sessionKey = nil;
        if (useEncryption) {
            sessionKey = PURandomBytes(16);
            if (!sessionKey) {
                fprintf(stderr, "ERROR: popup - failed to generate random session key\n");
                if (closeInput) fclose(inputFile);
                return PU_CUPS_BACKEND_FAILED;
            }
        }

        // 6. Spawn /usr/libexec/cups/backend/lpd (or test override) with stdin wired to pipe
        int pipeFDs[2];
        if (pipe(pipeFDs) != 0) {
            fprintf(stderr, "ERROR: popup - pipe() failed: %s\n", strerror(errno));
            if (closeInput) fclose(inputFile);
            return PU_CUPS_BACKEND_FAILED;
        }

        const char *lpdBackendPath = getenv("PHAROS_LPD_BACKEND");
        if (!lpdBackendPath || lpdBackendPath[0] == '\0') {
            lpdBackendPath = "/usr/libexec/cups/backend/lpd";
        }

        pid_t child = fork();
        if (child < 0) {
            fprintf(stderr, "ERROR: popup - fork() failed: %s\n", strerror(errno));
            close(pipeFDs[0]);
            close(pipeFDs[1]);
            if (closeInput) fclose(inputFile);
            return PU_CUPS_BACKEND_FAILED;
        }

        if (child == 0) {
            // Child process -> exec lpd backend
            close(pipeFDs[1]);
            if (dup2(pipeFDs[0], STDIN_FILENO) < 0) {
                _exit(PU_CUPS_BACKEND_FAILED);
            }
            close(pipeFDs[0]);

            setenv("DEVICE_URI", lpdURI.UTF8String, 1);

            char *lpdArgv[7];
            lpdArgv[0] = (char *)lpdURI.UTF8String;
            lpdArgv[1] = (char *)argv[1]; // job-id
            lpdArgv[2] = (char *)argv[2]; // user
            lpdArgv[3] = (char *)argv[3]; // title
            lpdArgv[4] = (char *)argv[4]; // copies
            lpdArgv[5] = (char *)argv[5]; // options
            lpdArgv[6] = NULL;            // stdin stream mode

            execv(lpdBackendPath, lpdArgv);
            fprintf(stderr, "ERROR: popup - execv(%s) failed: %s\n", lpdBackendPath, strerror(errno));
            _exit(PU_CUPS_BACKEND_FAILED);
        }

        // Parent process -> stream encryption header + popupBlock + job data into pipeFDs[1]
        gChildPID = child;
        close(pipeFDs[0]);

        BOOL writeOK = NO;
        if (useEncryption) {
            writeOK = write_encryption_header(pipeFDs[1], sessionKey, modulus, exponent)
                   && write_encrypted_stream(pipeFDs[1], popupBlock, inputFile, sessionKey);
        } else {
            writeOK = write_plaintext_stream(pipeFDs[1], popupBlock, inputFile);
        }

        close(pipeFDs[1]);
        if (closeInput) fclose(inputFile);

        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        gChildPID = -1;

        if (!writeOK) {
            return PU_CUPS_BACKEND_FAILED;
        }
        if (WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
        return PU_CUPS_BACKEND_FAILED;
    }
}
