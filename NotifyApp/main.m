#import <Cocoa/Cocoa.h>
#import <unistd.h>
#import "PUIPC.h"

static NSString * const kPSNotifydDefaultSocket = @"/var/tmp/com.pharos.psnotifyd";

// Win32 MessageBox style & result constants expected by Pharos Uniprint Print Server
enum {
    NF_MB_OK               = 0x0,
    NF_MB_OKCANCEL         = 0x1,
    NF_MB_ABORTRETRYIGNORE = 0x2,
    NF_MB_YESNOCANCEL      = 0x3,
    NF_MB_YESNO            = 0x4,
    NF_MB_RETRYCANCEL      = 0x5,
};

enum {
    NF_IDOK     = 1,
    NF_IDCANCEL = 2,
    NF_IDABORT  = 3,
    NF_IDRETRY  = 4,
    NF_IDIGNORE = 5,
    NF_IDYES    = 6,
    NF_IDNO     = 7,
};

@interface NFAppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, strong) PUIPCServer *agentServer;
@property (nonatomic, copy) NSString *agentSocketPath;
@property (nonatomic, copy) NSString *daemonSocketPath;
@end

@implementation NFAppDelegate

- (void)registerWithDaemon {
    NSString *user = NSUserName() ?: @"";
    NSDictionary *reply = [PUIPC sendMessage:@{
        @"action": @"registerAgent",
        @"username": user,
        @"agentSocket": self.agentSocketPath ?: @""
    } toSocketPath:self.daemonSocketPath timeout:5.0 error:nil];
    if ([reply[@"ok"] boolValue]) {
        NSLog(@"Notify: registered with psnotifyd as '%@' (session %@)", user, reply[@"sessionId"]);
    }
}

- (void)unregisterFromDaemon {
    [PUIPC sendMessage:@{
        @"action": @"unregisterAgent",
        @"username": NSUserName() ?: @""
    } toSocketPath:self.daemonSocketPath timeout:2.0 error:nil];
}

- (NSDictionary *)presentNotificationRequest:(NSDictionary *)req {
    // Support deterministic headless test reply
    const char *autoEnv = getenv("PHAROS_NOTIFY_AUTO_REPLY");
    if (autoEnv && autoEnv[0]) {
        NSData *jsonData = [[NSString stringWithUTF8String:autoEnv] dataUsingEncoding:NSUTF8StringEncoding];
        id obj = [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            return obj;
        }
    }

    __block NSMutableDictionary *result = [NSMutableDictionary dictionaryWithDictionary:@{
        @"Did Timeout": @0,
        @"Dialog Result": @(NF_IDOK)
    }];

    dispatch_sync(dispatch_get_main_queue(), ^{
        NSString *reqType = req[@"Request Type"] ?: @"Message";
        NSString *message = req[@"Message"] ?: @"";
        NSString *desc = req[@"Description"] ?: @"";
        NSUInteger style = [req[@"Style"] unsignedIntegerValue] & 0x0F;
        NSTimeInterval timeout = [req[@"Timeout"] doubleValue];

        NSAlert *alert = [[NSAlert alloc] init];
        alert.alertStyle = NSAlertStyleInformational;
        alert.messageText = [reqType isEqualToString:@"Question"] ? @"Pharos Notify Question" : @"Pharos Print Notification";
        alert.informativeText = (desc.length > 0 && ![desc isEqualToString:message])
            ? [NSString stringWithFormat:@"%@\n\n%@", message, desc]
            : message;

        NSArray<NSNumber *> *buttonCodes = nil;
        if ([reqType isEqualToString:@"Question"] || style == NF_MB_OKCANCEL) {
            [alert addButtonWithTitle:@"OK"];
            [alert addButtonWithTitle:@"Cancel"];
            buttonCodes = @[@(NF_IDOK), @(NF_IDCANCEL)];
        } else if (style == NF_MB_YESNO) {
            [alert addButtonWithTitle:@"Yes"];
            [alert addButtonWithTitle:@"No"];
            buttonCodes = @[@(NF_IDYES), @(NF_IDNO)];
        } else if (style == NF_MB_YESNOCANCEL) {
            [alert addButtonWithTitle:@"Yes"];
            [alert addButtonWithTitle:@"No"];
            [alert addButtonWithTitle:@"Cancel"];
            buttonCodes = @[@(NF_IDYES), @(NF_IDNO), @(NF_IDCANCEL)];
        } else if (style == NF_MB_RETRYCANCEL) {
            [alert addButtonWithTitle:@"Retry"];
            [alert addButtonWithTitle:@"Cancel"];
            buttonCodes = @[@(NF_IDRETRY), @(NF_IDCANCEL)];
        } else {
            [alert addButtonWithTitle:@"OK"];
            buttonCodes = @[@(NF_IDOK)];
        }

        NSTextField *inputField = nil;
        NSPopUpButton *listPopup = nil;
        if ([reqType isEqualToString:@"Question"]) {
            NSInteger ansType = [req[@"Answer Type"] integerValue];
            NSString *defVal = req[@"Default Value"] ?: @"";
            if (ansType == 4) {
                listPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(0, 0, 300, 26) pullsDown:NO];
                NSArray<NSString *> *vals = req[@"List Values"] ?: @[];
                for (NSString *v in vals) {
                    [listPopup addItemWithTitle:v];
                }
                if (defVal.length > 0 && [vals containsObject:defVal]) {
                    [listPopup selectItemWithTitle:defVal];
                }
                alert.accessoryView = listPopup;
            } else {
                inputField = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 300, 24)];
                inputField.stringValue = defVal;
                alert.accessoryView = inputField;
            }
        }

        __block BOOL timedOut = NO;
        NSTimer *timer = nil;
        if (timeout > 0) {
            timer = [NSTimer scheduledTimerWithTimeInterval:timeout repeats:NO block:^(NSTimer *t) {
                (void)t;
                timedOut = YES;
                [NSApp abortModal];
            }];
        }

        [NSApp activateIgnoringOtherApps:YES];
        NSModalResponse resp = [alert runModal];
        [timer invalidate];

        if (timedOut || resp == NSModalResponseAbort) {
            result[@"Did Timeout"] = @1;
            result[@"Dialog Result"] = @(NF_IDCANCEL);
        } else {
            NSInteger idx = 0;
            if (resp == NSAlertSecondButtonReturn) idx = 1;
            else if (resp == NSAlertThirdButtonReturn) idx = 2;
            NSNumber *code = (idx < (NSInteger)buttonCodes.count) ? buttonCodes[idx] : @(NF_IDOK);
            result[@"Did Timeout"] = @0;
            result[@"Dialog Result"] = code;
            if (listPopup) {
                result[@"Response Value"] = listPopup.titleOfSelectedItem ?: @"";
            } else if (inputField) {
                result[@"Response Value"] = inputField.stringValue ?: @"";
            }
        }
    });

    return result;
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;

    const char *daemonOverride = getenv("PHAROS_PSNOTIFYD_SOCKET");
    self.daemonSocketPath = (daemonOverride && daemonOverride[0])
        ? [NSString stringWithUTF8String:daemonOverride]
        : kPSNotifydDefaultSocket;

    const char *agentOverride = getenv("PHAROS_NOTIFY_AGENT_SOCKET");
    self.agentSocketPath = (agentOverride && agentOverride[0])
        ? [NSString stringWithUTF8String:agentOverride]
        : [NSTemporaryDirectory() stringByAppendingPathComponent:
           [NSString stringWithFormat:@"com.pharos.notify.%u.sock", getuid()]];

    __weak typeof(self) weakSelf = self;
    self.agentServer = [[PUIPCServer alloc] initWithSocketPath:self.agentSocketPath
                                                   permissions:0666
                                                       handler:^NSDictionary * _Nullable(NSDictionary *msg) {
        NSString *action = msg[@"action"];
        NSDictionary *req = msg[@"request"];
        if ([action isEqualToString:@"responseForNotification"]) {
            return [weakSelf presentNotificationRequest:req ?: @{}];
        } else if ([action isEqualToString:@"showNotification"]) {
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                [weakSelf presentNotificationRequest:req ?: @{}];
            });
            return @{ @"ok": @YES };
        }
        return @{};
    }];

    NSError *err = nil;
    if (![self.agentServer startWithError:&err]) {
        NSLog(@"Notify: failed to bind agent socket %@: %@", self.agentSocketPath, err);
    }

    // Re-register whenever psnotifyd restarts
    [[NSDistributedNotificationCenter defaultCenter]
        addObserverForName:@"com.pharos.psnotifyd.started"
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
        (void)note;
        [weakSelf registerWithDaemon];
    }];

    // Fast User Switching notifications
    NSNotificationCenter *wsCenter = [[NSWorkspace sharedWorkspace] notificationCenter];
    [wsCenter addObserverForName:NSWorkspaceSessionDidBecomeActiveNotification
                          object:nil
                           queue:[NSOperationQueue mainQueue]
                      usingBlock:^(NSNotification *note) {
        (void)note;
        [PUIPC sendMessage:@{ @"action": @"setActiveUser", @"username": NSUserName() ?: @"" }
              toSocketPath:weakSelf.daemonSocketPath
                   timeout:2.0
                     error:nil];
    }];

    [self registerWithDaemon];
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    (void)notification;
    [self unregisterFromDaemon];
    [self.agentServer stop];
}

@end

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        NFAppDelegate *delegate = [[NFAppDelegate alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
