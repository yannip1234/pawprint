#import <Cocoa/Cocoa.h>
#import <unistd.h>
#import <xpc/xpc.h>

#import "PUArgumentParser.h"
#import "PUCrypto.h"
#import "PUIPC.h"
#import "PUPreferences.h"
#import "PUProtocol.h"

static NSString * const kPSNotifydSocketPath = @"/var/tmp/com.pharos.psnotifyd";

#pragma mark - Query psnotifyd for Session ID

static NSInteger query_notify_session_id(NSString *username) {
    const char *sockOverride = getenv("PHAROS_PSNOTIFYD_SOCKET");
    NSString *sockPath = (sockOverride && sockOverride[0])
        ? [NSString stringWithUTF8String:sockOverride]
        : kPSNotifydSocketPath;
    if (![[NSFileManager defaultManager] fileExistsAtPath:sockPath]) {
        return 0;
    }
    NSDictionary *reply = [PUIPC sendMessage:@{
        @"action": @"sessionIdForUsername",
        @"username": username ?: @""
    } toSocketPath:sockPath timeout:2.0 error:nil];
    id sid = reply[@"sessionId"];
    return [sid respondsToSelector:@selector(integerValue)] ? [sid integerValue] : 0;
}

#pragma mark - Native AppKit Popup Prompt Window

@interface PUPromptDialog : NSObject
+ (BOOL)promptUserForJob:(PUJob *)job
                  parser:(PUArgumentParser *)parser
            savedAnswers:(nullable NSDictionary<NSString *, NSString *> *)savedAnswers;
@end

@interface PUPromptController : NSObject <NSWindowDelegate>
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) PUJob *job;
@property (nonatomic, strong) PUArgumentParser *parser;
@property (nonatomic, copy, nullable) NSDictionary<NSString *, NSString *> *savedAnswers;
@property (nonatomic, strong) NSMutableArray<NSDictionary *> *controls;
@property (nonatomic, strong) NSTextField *errorLabel;
@property (nonatomic, assign) BOOL accepted;
@end

@implementation PUPromptController

- (BOOL)runModal {
    NSArray<NSMutableDictionary *> *descriptors = self.job.descriptors;
    if (descriptors.count == 0) {
        return YES;
    }

    self.controls = [NSMutableArray array];
    const CGFloat winWidth = 460.0;
    const CGFloat margin = 20.0;
    const CGFloat contentWidth = winWidth - margin * 2;

    // Build stacked vertical container from top to bottom using NSStackView
    NSStackView *stack = [[NSStackView alloc] initWithFrame:NSMakeRect(0, 0, contentWidth, 100)];
    stack.orientation = NSUserInterfaceLayoutOrientationVertical;
    stack.alignment = NSLayoutAttributeLeading;
    stack.spacing = 10.0;
    stack.translatesAutoresizingMaskIntoConstraints = NO;

    // Header: App icon + Queue & Document name
    NSStackView *headerRow = [[NSStackView alloc] init];
    headerRow.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    headerRow.alignment = NSLayoutAttributeCenterY;
    headerRow.spacing = 12.0;

    NSImageView *iconView = [[NSImageView alloc] initWithFrame:NSMakeRect(0, 0, 48, 48)];
    iconView.image = [NSApp applicationIconImage] ?: [NSImage imageWithSystemSymbolName:@"printer.fill" accessibilityDescription:@"Print"];
    [iconView.widthAnchor constraintEqualToConstant:48].active = YES;
    [iconView.heightAnchor constraintEqualToConstant:48].active = YES;
    [headerRow addArrangedSubview:iconView];

    NSStackView *titleCol = [[NSStackView alloc] init];
    titleCol.orientation = NSUserInterfaceLayoutOrientationVertical;
    titleCol.alignment = NSLayoutAttributeLeading;
    titleCol.spacing = 2.0;

    NSTextField *titleLabel = [NSTextField labelWithString:[NSString stringWithFormat:@"Print to %@", self.parser.printerName]];
    titleLabel.font = [NSFont boldSystemFontOfSize:15.0];
    [titleCol addArrangedSubview:titleLabel];

    NSTextField *docLabel = [NSTextField labelWithString:[NSString stringWithFormat:@"Document: %@", self.parser.jobName]];
    docLabel.font = [NSFont systemFontOfSize:12.0];
    docLabel.textColor = [NSColor secondaryLabelColor];
    docLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [docLabel.widthAnchor constraintLessThanOrEqualToConstant:contentWidth - 68].active = YES;
    [titleCol addArrangedSubview:docLabel];

    [headerRow addArrangedSubview:titleCol];
    [stack addArrangedSubview:headerRow];

    NSBox *sep = [[NSBox alloc] init];
    sep.boxType = NSBoxSeparator;
    [sep.widthAnchor constraintEqualToConstant:contentWidth].active = YES;
    [stack addArrangedSubview:sep];

    NSView *firstResponder = nil;

    // Create input controls for each visible question descriptor
    for (NSMutableDictionary *desc in descriptors) {
        NSInteger flags = [desc[PUDescFlags] integerValue];
        if (flags & PUFlagHidden) continue;

        NSString *name = desc[PUDescName] ?: @"";
        NSString *prompt = desc[PUDescPrompt];
        if (prompt.length == 0) prompt = name;
        NSString *description = desc[PUDescDescription] ?: @"";
        NSString *type = desc[PUDescType] ?: PUTypeString;
        NSString *defaultVal = desc[PUDescAnswer];
        if (defaultVal.length == 0) defaultVal = desc[PUDescDefault] ?: @"";
        if (defaultVal.length == 0 && ([name isEqualToString:@"Username"] || [name isEqualToString:@"User"])) {
            defaultVal = self.parser.userName ?: @"";
        }
        if (defaultVal.length == 0 && [name isEqualToString:@"JobName"]) {
            defaultVal = self.parser.jobName ?: @"";
        }

        NSTextField *label = [NSTextField labelWithString:prompt];
        label.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightMedium];
        [stack addArrangedSubview:label];

        if (description.length > 0 && ![description isEqualToString:prompt]) {
            NSTextField *descField = [NSTextField wrappingLabelWithString:description];
            descField.font = [NSFont systemFontOfSize:11.0];
            descField.textColor = [NSColor secondaryLabelColor];
            [descField.widthAnchor constraintEqualToConstant:contentWidth].active = YES;
            [stack addArrangedSubview:descField];
        }

        if ([type isEqualToString:PUTypeList] || [type isEqualToString:PUTypeSQLList]) {
            NSArray<NSString *> *entries = desc[PUDescListEntries];
            if ([type isEqualToString:PUTypeSQLList] && entries.count == 0) {
                entries = [self.job fetchSQLListForQuestion:name] ?: @[];
                desc[PUDescSQLListEntries] = entries;
            }
            NSPopUpButton *popup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
            [popup.widthAnchor constraintEqualToConstant:contentWidth].active = YES;
            for (NSString *item in entries) {
                [popup addItemWithTitle:item];
            }
            if (defaultVal.length > 0 && [entries containsObject:defaultVal]) {
                [popup selectItemWithTitle:defaultVal];
            }
            [stack addArrangedSubview:popup];
            [self.controls addObject:@{@"desc": desc, @"control": popup, @"kind": @"popup"}];
            if (!firstResponder) firstResponder = popup;
        } else if ([type isEqualToString:PUTypeCostCenter]) {
            NSComboBox *combo = [[NSComboBox alloc] initWithFrame:NSZeroRect];
            combo.usesDataSource = NO;
            combo.completes = YES;
            [combo.widthAnchor constraintEqualToConstant:contentWidth].active = YES;
            NSArray<NSString *> *codes = [self.job findCostCentersMatching:@""
                                                                  forLevel:desc[PUDescHierarchyLevel] ?: @""
                                                                  userName:self.parser.userName];
            if (codes.count > 0) {
                [combo addItemsWithObjectValues:codes];
            }
            combo.stringValue = defaultVal ?: @"";
            [stack addArrangedSubview:combo];
            [self.controls addObject:@{@"desc": desc, @"control": combo, @"kind": @"combo"}];
            if (!firstResponder) firstResponder = combo;
        } else {
            BOOL isPassword = ((flags & PUFlagPassword) != 0) || [name isEqualToString:@"Password"];
            NSTextField *field = isPassword
                ? [[NSSecureTextField alloc] initWithFrame:NSZeroRect]
                : [[NSTextField alloc] initWithFrame:NSZeroRect];
            field.stringValue = isPassword ? @"" : (defaultVal ?: @"");
            field.bezelStyle = NSTextFieldRoundedBezel;
            [field.widthAnchor constraintEqualToConstant:contentWidth].active = YES;
            [stack addArrangedSubview:field];

            NSSecureTextField *confirmField = nil;
            if (isPassword && (flags & PUFlagConfirmPassword)) {
                NSTextField *confirmLabel = [NSTextField labelWithString:[NSString stringWithFormat:@"Confirm %@:", prompt]];
                confirmLabel.font = [NSFont systemFontOfSize:12.0];
                [stack addArrangedSubview:confirmLabel];
                confirmField = [[NSSecureTextField alloc] initWithFrame:NSZeroRect];
                confirmField.bezelStyle = NSTextFieldRoundedBezel;
                [confirmField.widthAnchor constraintEqualToConstant:contentWidth].active = YES;
                [stack addArrangedSubview:confirmField];
            }

            NSMutableDictionary *entry = [NSMutableDictionary dictionaryWithDictionary:@{
                @"desc": desc,
                @"control": field,
                @"kind": @"text"
            }];
            if (confirmField) entry[@"confirm"] = confirmField;
            [self.controls addObject:entry];
            if (!firstResponder) firstResponder = field;
        }
    }

    // Inline error label (hidden unless validation fails)
    self.errorLabel = [NSTextField wrappingLabelWithString:@""];
    self.errorLabel.font = [NSFont systemFontOfSize:12.0];
    self.errorLabel.textColor = [NSColor systemRedColor];
    self.errorLabel.hidden = YES;
    [self.errorLabel.widthAnchor constraintEqualToConstant:contentWidth].active = YES;
    [stack addArrangedSubview:self.errorLabel];

    // Button bar
    NSStackView *btnRow = [[NSStackView alloc] init];
    btnRow.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    btnRow.alignment = NSLayoutAttributeCenterY;
    btnRow.spacing = 8.0;
    [btnRow.widthAnchor constraintEqualToConstant:contentWidth].active = YES;

    if (self.savedAnswers.count > 0) {
        NSButton *lastBtn = [NSButton buttonWithTitle:@"Use Last Answers"
                                               target:self
                                               action:@selector(applyLastAnswers:)];
        [btnRow addArrangedSubview:lastBtn];
    }

    NSView *spacer = [[NSView alloc] init];
    [spacer setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    [btnRow addArrangedSubview:spacer];

    NSButton *cancelBtn = [NSButton buttonWithTitle:@"Cancel"
                                             target:self
                                             action:@selector(cancelClicked:)];
    cancelBtn.keyEquivalent = @"\x1b";
    [btnRow addArrangedSubview:cancelBtn];

    NSButton *printBtn = [NSButton buttonWithTitle:@"Print"
                                            target:self
                                            action:@selector(printClicked:)];
    printBtn.keyEquivalent = @"\r";
    [btnRow addArrangedSubview:printBtn];

    [stack addArrangedSubview:btnRow];

    // Compute layout height and create window
    NSView *container = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, winWidth, 240)];
    [container addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:container.topAnchor constant:margin],
        [stack.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-margin],
        [stack.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:margin],
        [stack.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-margin],
    ]];
    [container layoutSubtreeIfNeeded];
    NSSize fit = container.fittingSize;
    NSRect frame = NSMakeRect(0, 0, winWidth, MAX(fit.height, 180.0));

    NSWindow *win = [[NSWindow alloc] initWithContentRect:frame
                                                styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                                  backing:NSBackingStoreBuffered
                                                    defer:NO];
    win.title = @"Pharos Popup";
    win.delegate = self;
    win.contentView = container;
    win.level = NSFloatingWindowLevel;
    win.collectionBehavior = NSWindowCollectionBehaviorMoveToActiveSpace | NSWindowCollectionBehaviorFullScreenAuxiliary;
    [win center];
    self.window = win;

    if (firstResponder) {
        [win makeFirstResponder:firstResponder];
    }

    if (@available(macOS 14.0, *)) {
        [NSApp activate];
    } else {
        [NSApp activateIgnoringOtherApps:YES];
    }
    [win makeKeyAndOrderFront:nil];
    [NSApp runModalForWindow:win];
    [win orderOut:nil];
    return self.accepted;
}

- (void)applyLastAnswers:(id)sender {
    (void)sender;
    for (NSDictionary *entry in self.controls) {
        NSDictionary *desc = entry[@"desc"];
        NSString *name = desc[PUDescName];
        NSString *saved = self.savedAnswers[name];
        if (saved.length == 0) continue;

        NSString *kind = entry[@"kind"];
        id ctrl = entry[@"control"];
        if ([kind isEqualToString:@"popup"]) {
            [(NSPopUpButton *)ctrl selectItemWithTitle:saved];
        } else if ([kind isEqualToString:@"combo"]) {
            [(NSComboBox *)ctrl setStringValue:saved];
        } else {
            NSInteger flags = [desc[PUDescFlags] integerValue];
            if (!(flags & PUFlagPassword)) {
                [(NSTextField *)ctrl setStringValue:saved];
            }
        }
    }
}

- (void)printClicked:(id)sender {
    (void)sender;
    for (NSDictionary *entry in self.controls) {
        NSMutableDictionary *desc = entry[@"desc"];
        NSString *kind = entry[@"kind"];
        id ctrl = entry[@"control"];
        NSString *val = @"";
        if ([kind isEqualToString:@"popup"]) {
            val = [(NSPopUpButton *)ctrl titleOfSelectedItem] ?: @"";
        } else if ([kind isEqualToString:@"combo"]) {
            val = [(NSComboBox *)ctrl stringValue] ?: @"";
        } else {
            val = [(NSTextField *)ctrl stringValue] ?: @"";
        }

        NSTextField *confirm = entry[@"confirm"];
        if (confirm && ![val isEqualToString:confirm.stringValue]) {
            self.errorLabel.stringValue = [NSString stringWithFormat:@"%@ entries do not match.", desc[PUDescPrompt] ?: desc[PUDescName]];
            self.errorLabel.hidden = NO;
            return;
        }

        NSString *errMsg = nil;
        if (![PUValidator validateValue:val forDescriptor:desc errorMessage:&errMsg]) {
            self.errorLabel.stringValue = errMsg ?: @"Invalid entry.";
            self.errorLabel.hidden = NO;
            return;
        }

        if ([desc[PUDescType] isEqualToString:PUTypeCostCenter] && val.length > 0) {
            if (![self.job checkCostCenter:val
                                  forLevel:desc[PUDescHierarchyLevel] ?: @""
                                  userName:self.parser.userName]) {
                self.errorLabel.stringValue = [NSString stringWithFormat:@"Invalid cost center '%@'.", val];
                self.errorLabel.hidden = NO;
                return;
            }
        }

        desc[PUDescAnswer] = val;
        if ([desc[PUDescType] isEqualToString:PUTypeGuest] && val.length > 0) {
            self.parser.usernameOverride = val;
        }
    }

    self.accepted = YES;
    [NSApp stopModal];
}

- (void)cancelClicked:(id)sender {
    (void)sender;
    self.accepted = NO;
    [NSApp stopModal];
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    if (!self.accepted) {
        [NSApp stopModal];
    }
}

@end

@implementation PUPromptDialog
+ (BOOL)promptUserForJob:(PUJob *)job
                  parser:(PUArgumentParser *)parser
            savedAnswers:(nullable NSDictionary<NSString *, NSString *> *)savedAnswers {
    PUPromptController *ctrl = [[PUPromptController alloc] init];
    ctrl.job = job;
    ctrl.parser = parser;
    ctrl.savedAnswers = savedAnswers;
    return [ctrl runModal];
}
@end

#pragma mark - Popup App Delegate & Job Processor

@interface PUAppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, strong) PUIPCServer *ipcServer;
@property (nonatomic, copy) NSString *socketPath;
@property (nonatomic, strong) NSLock *jobLock;
@property (nonatomic, strong, nullable) NSTimer *idleTimer;
@property (nonatomic, assign) BOOL stayAlive;
@property (nonatomic, copy, nullable) NSDictionary<NSString *, NSString *> *autoAnswers;
@end

@implementation PUAppDelegate

- (instancetype)init {
    self = [super init];
    if (self) {
        _jobLock = [[NSLock alloc] init];
    }
    return self;
}

- (void)resetIdleTimer {
    if (self.stayAlive) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.idleTimer invalidate];
        self.idleTimer = [NSTimer scheduledTimerWithTimeInterval:15.0
                                                         repeats:NO
                                                           block:^(NSTimer *t) {
            (void)t;
            if ([self.jobLock tryLock]) {
                [self.jobLock unlock];
                [self.ipcServer stop];
                [NSApp terminate:nil];
            } else {
                [self resetIdleTimer];
            }
        }];
    });
}

- (NSDictionary *)handleIPCRequest:(NSDictionary *)request {
    NSString *action = request[@"action"];
    if ([action isEqualToString:@"ping"]) {
        [self resetIdleTimer];
        return @{ @"ok": @YES };
    }
    if (![action isEqualToString:@"popupBlock"]) {
        return @{ @"error": @"unknown action" };
    }

    [self.jobLock lock];
    @try {
        NSArray<NSString *> *args = request[@"arguments"];
        NSDictionary<NSString *, NSString *> *env = request[@"environment"];

        PUArgumentParser *parser = [PUArgumentParser sharedParser];
        [parser configureWithArguments:args environment:env];

        PUPreferences *prefs = [PUPreferences sharedPreferences];
        NSInteger port = [prefs popupServerPort];
        const char *portOverride = getenv("PHAROS_POPUP_PORT");
        if (portOverride && portOverride[0]) {
            port = atoi(portOverride);
        }
        NSTimeInterval timeout = (NSTimeInterval)[prefs popupServerTimeout];

        PUClient *client = [[PUClient alloc] initWithHost:parser.deviceName
                                                     port:port
                                                  timeout:timeout];
        NSError *err = nil;
        if (![client connectWithError:&err]) {
            NSLog(@"Popup: failed to connect to server %@:%ld: %@", parser.deviceName, (long)port, err);
            return @{ @"error": err.localizedDescription ?: @"connect failed" };
        }

        PUJob *job = [[PUJob alloc] initWithClient:client];
        // Negotiate AES session key (older servers may not support GETPUBLICKEY; fail closed if required)
        if (![job negotiateSessionKeyWithError:&err]) {
            NSLog(@"Popup: key negotiation failed (%@), attempting reconnect without encryption", err.localizedDescription);
            [client disconnect];
            client.sessionKey = nil;
            if (![client connectWithError:&err]) {
                return @{ @"error": err.localizedDescription ?: @"reconnect failed" };
            }
        }

        if (![job initializeJobWithHostName:parser.hostName
                                 deviceName:parser.deviceName
                                deviceQueue:parser.deviceQueue
                                   userName:parser.userName
                                    jobName:parser.jobName
                                      error:&err]) {
            NSLog(@"Popup: INITNEWJOB failed: %@", err);
            [client disconnect];
            return @{ @"error": err.localizedDescription ?: @"INITNEWJOB failed" };
        }

        NSString *queueKey = [NSString stringWithFormat:@"%@/%@/%@",
                              parser.deviceName, parser.deviceQueue, job.questionGroupName ?: @""];
        NSDictionary<NSString *, NSString *> *savedAnswers =
            [[PULastAnswersManager sharedManager] savedAnswersForQueueKey:queueKey];

        BOOL userOK = YES;
        if (!job.queueHasNoQuestions && job.descriptors.count > 0) {
            if (self.autoAnswers) {
                // Automated headless test mode
                for (NSMutableDictionary *d in job.descriptors) {
                    NSString *name = d[PUDescName];
                    if (self.autoAnswers[name]) {
                        d[PUDescAnswer] = self.autoAnswers[name];
                    }
                    NSString *valErr = nil;
                    if (![PUValidator validateValue:d[PUDescAnswer] forDescriptor:d errorMessage:&valErr]) {
                        userOK = NO;
                        break;
                    }
                }
            } else {
                __block BOOL modalOK = NO;
                dispatch_sync(dispatch_get_main_queue(), ^{
                    modalOK = [PUPromptDialog promptUserForJob:job
                                                        parser:parser
                                                  savedAnswers:savedAnswers];
                });
                userOK = modalOK;
            }
        }

        if (!userOK) {
            [client disconnect];
            return @{ @"cancelled": @YES };
        }

        if (job.descriptors.count > 0) {
            [[PULastAnswersManager sharedManager] saveAnswersFromDescriptors:job.descriptors
                                                                 forQueueKey:queueKey];
        }

        // Build StaticNotifyIP if local IP is known
        NSString *staticNotifyIP = nil;
        if (client.localIPAddress.length > 0) {
            NSInteger sid = query_notify_session_id(parser.userName);
            if (sid > 0) {
                staticNotifyIP = [NSString stringWithFormat:@"%@:S%ld", client.localIPAddress, (long)sid];
            } else {
                staticNotifyIP = client.localIPAddress;
            }
        }

        NSData *popupBlock = [PUBlockBuilder popupBlockForDescriptors:job.descriptors
                                                             hostName:parser.hostName
                                                             userName:parser.userName
                                                              jobName:parser.jobName
                                                          sidesImaged:parser.sidesImaged
                                                               copies:parser.copies
                                                      applicationName:parser.applicationName
                                                       staticNotifyIP:staticNotifyIP];
        [client disconnect];
        [self resetIdleTimer];
        return @{ @"popupBlock": popupBlock };
    } @finally {
        [self.jobLock unlock];
    }
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;

    NSArray<NSString *> *args = [NSProcessInfo processInfo].arguments;
    for (NSUInteger i = 1; i < args.count; i++) {
        if ([args[i] isEqualToString:@"--socket"] && i + 1 < args.count) {
            self.socketPath = args[++i];
            self.stayAlive = YES;
        } else if ([args[i] isEqualToString:@"--stay-alive"]) {
            self.stayAlive = YES;
        } else if ([args[i] isEqualToString:@"--auto-answers"] && i + 1 < args.count) {
            NSData *jsonData = [args[++i] dataUsingEncoding:NSUTF8StringEncoding];
            id obj = [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil];
            if ([obj isKindOfClass:[NSDictionary class]]) {
                self.autoAnswers = obj;
            }
        }
    }

    if (!self.autoAnswers) {
        const char *envAuto = getenv("PHAROS_POPUP_AUTO_ANSWERS");
        if (envAuto && envAuto[0]) {
            NSData *jsonData = [[NSString stringWithUTF8String:envAuto] dataUsingEncoding:NSUTF8StringEncoding];
            id obj = [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil];
            if ([obj isKindOfClass:[NSDictionary class]]) {
                self.autoAnswers = obj;
            }
        }
    }

    if (self.socketPath.length == 0) {
        const char *dirOverride = getenv("PHAROS_POPUP_SOCKET_DIR");
        NSString *sockDir = (dirOverride && dirOverride[0])
            ? [NSString stringWithUTF8String:dirOverride]
            : @"/var/tmp";
        self.socketPath = [sockDir stringByAppendingPathComponent:
                           [NSString stringWithFormat:@"com.pharos.popup.%u.sock", getuid()]];
    }

    __weak typeof(self) weakSelf = self;
    self.ipcServer = [[PUIPCServer alloc] initWithSocketPath:self.socketPath
                                                 permissions:0600
                                                     handler:^NSDictionary * _Nullable(NSDictionary *req) {
        return [weakSelf handleIPCRequest:req];
    }];

    NSError *err = nil;
    if (![self.ipcServer startWithError:&err]) {
        NSLog(@"Popup: failed to start IPC socket at %@: %@", self.socketPath, err);
        [NSApp terminate:nil];
        return;
    }

    // Consume launchd's notifyd LaunchEvent stream so launchd does not respawn on idle exit
    if (!self.stayAlive) {
        xpc_set_event_stream_handler("com.apple.notifyd.matching", dispatch_get_main_queue(), ^(xpc_object_t event) {
            (void)event;
            [weakSelf resetIdleTimer];
        });
    }

    [self resetIdleTimer];
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    (void)notification;
    [self.ipcServer stop];
}

@end

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        PUAppDelegate *delegate = [[PUAppDelegate alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
