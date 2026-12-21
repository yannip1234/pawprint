#import "PUArgumentParser.h"
#import "PUPreferences.h"
#import <unistd.h>

@implementation PUArgumentParser {
    NSDictionary<NSString *, NSString *> *_parsedOptions;
}

+ (instancetype)sharedParser {
    static PUArgumentParser *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[PUArgumentParser alloc] init];
    });
    return inst;
}

- (void)configureWithArguments:(NSArray<NSString *> *)arguments
                   environment:(NSDictionary<NSString *, NSString *> *)environment {
    self.arguments = arguments ?: @[];
    self.environment = environment ?: @{};
    self.usernameOverride = nil;
    _parsedOptions = nil;
}

- (NSString *)deviceURI {
    NSString *uri = self.environment[@"DEVICE_URI"];
    if (uri.length > 0) return uri;
    if (self.arguments.count > 0) return self.arguments[0];
    return @"";
}

- (NSString *)deviceName {
    NSURL *url = [NSURL URLWithString:[self deviceURI]];
    return url.host ?: @"";
}

- (NSString *)deviceQueue {
    NSURL *url = [NSURL URLWithString:[self deviceURI]];
    NSString *path = url.path ?: @"";
    while ([path hasPrefix:@"/"]) {
        path = [path substringFromIndex:1];
    }
    return path;
}

- (NSString *)printerName {
    NSString *p = self.environment[@"PRINTER"];
    if (p.length > 0) return p;
    return [self deviceQueue];
}

- (NSString *)hostName {
    char buf[256] = {0};
    if (gethostname(buf, sizeof(buf) - 1) == 0 && buf[0] != '\0') {
        NSString *name = [NSString stringWithUTF8String:buf];
        NSRange dot = [name rangeOfString:@"."];
        if (dot.location != NSNotFound && dot.location > 0) {
            return [name substringToIndex:dot.location];
        }
        return name;
    }
    return @"localhost";
}

- (NSString *)userName {
    if (self.usernameOverride.length > 0) {
        return self.usernameOverride;
    }
    NSString *signupUser = [[PUPreferences sharedPreferences] stringForKey:@"User Login ID"
                                                                  inDomain:@"com.pharos.signup.shared"];
    if (signupUser.length > 0) {
        return signupUser;
    }
    if (self.arguments.count > 2 && self.arguments[2].length > 0) {
        return self.arguments[2];
    }
    return NSUserName() ?: @"";
}

- (NSString *)jobName {
    if (self.arguments.count > 3 && self.arguments[3].length > 0) {
        return self.arguments[3];
    }
    return @"Untitled";
}

- (NSInteger)copies {
    if (self.arguments.count > 4) {
        NSInteger c = [self.arguments[4] integerValue];
        if (c > 0) return c;
    }
    return 1;
}

- (NSDictionary<NSString *, NSString *> *)printerOptions {
    if (_parsedOptions) return _parsedOptions;
    NSMutableDictionary<NSString *, NSString *> *opts = [NSMutableDictionary dictionary];
    if (self.arguments.count > 5) {
        NSString *raw = self.arguments[5];
        NSUInteger len = raw.length;
        NSUInteger i = 0;
        while (i < len) {
            while (i < len && [[NSCharacterSet whitespaceCharacterSet] characterIsMember:[raw characterAtIndex:i]]) i++;
            if (i >= len) break;

            NSMutableString *token = [NSMutableString string];
            BOOL inSingle = NO, inDouble = NO;
            while (i < len) {
                unichar ch = [raw characterAtIndex:i];
                if (ch == '\'' && !inDouble) {
                    inSingle = !inSingle;
                    i++;
                } else if (ch == '"' && !inSingle) {
                    inDouble = !inDouble;
                    i++;
                } else if (ch == '\\' && i + 1 < len) {
                    [token appendFormat:@"%C", [raw characterAtIndex:i + 1]];
                    i += 2;
                } else if (!inSingle && !inDouble && [[NSCharacterSet whitespaceCharacterSet] characterIsMember:ch]) {
                    break;
                } else {
                    [token appendFormat:@"%C", ch];
                    i++;
                }
            }
            NSRange eq = [token rangeOfString:@"="];
            if (eq.location != NSNotFound) {
                NSString *k = [token substringToIndex:eq.location];
                NSString *v = [token substringFromIndex:eq.location + 1];
                opts[k] = v;
            } else if (token.length > 0) {
                opts[token] = @"true";
            }
        }
    }
    _parsedOptions = [opts copy];
    return _parsedOptions;
}

- (NSInteger)sidesImaged {
    NSDictionary<NSString *, NSString *> *opts = [self printerOptions];
    NSString *v = opts[@"com.apple.print.PrintSettings.PMTotalSidesImaged"]
               ?: opts[@"PMTotalSidesImaged"]
               ?: opts[@"job-impressions"];
    return v ? [v integerValue] : 0;
}

- (NSString *)applicationName {
    NSDictionary<NSString *, NSString *> *opts = [self printerOptions];
    NSString *app = opts[@"com.apple.print.JobInfo.PMApplicationName"]
                 ?: opts[@"PMApplicationName"]
                 ?: opts[@"job-originating-app"];
    return (app.length > 0) ? app : @"Unknown";
}

@end
