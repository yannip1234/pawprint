#import <Cocoa/Cocoa.h>
#import "PUPreferences.h"

@interface PCAppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) NSButton *purgeCheck;
@property (nonatomic, strong) NSTextField *purgeMinutesField;
@property (nonatomic, strong) NSButton *notificationsCheck;
@property (nonatomic, strong) NSTextField *serverPortField;
@property (nonatomic, strong) NSTextField *serverTimeoutField;
@end

@implementation PCAppDelegate

- (NSURL *)lastAnswersCacheURL {
    NSURL *caches = [[NSFileManager defaultManager] URLForDirectory:NSCachesDirectory
                                                           inDomain:NSUserDomainMask
                                                  appropriateForURL:nil
                                                             create:NO
                                                              error:nil];
    return [caches URLByAppendingPathComponent:@"com.pharos.popup.lastanswers"];
}

- (void)loadSettings {
    PUPreferences *prefs = [PUPreferences sharedPreferences];
    NSInteger purgeTime = [prefs lastAnswersPurgeTimeMinutes];
    self.purgeCheck.state = (purgeTime > 0) ? NSControlStateValueOn : NSControlStateValueOff;
    self.purgeMinutesField.integerValue = (purgeTime > 0) ? purgeTime : 60;
    self.purgeMinutesField.enabled = (purgeTime > 0);
    self.notificationsCheck.state = [prefs showCostCenterNotifications] ? NSControlStateValueOn : NSControlStateValueOff;
    self.serverPortField.integerValue = [prefs popupServerPort];
    self.serverTimeoutField.integerValue = [prefs popupServerTimeout];
}

- (void)purgeCheckToggled:(id)sender {
    (void)sender;
    self.purgeMinutesField.enabled = (self.purgeCheck.state == NSControlStateValueOn);
}

- (void)saveChanges:(id)sender {
    (void)sender;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSMutableDictionary *domain = [[ud persistentDomainForName:kPUPreferencesDomain] mutableCopy] ?: [NSMutableDictionary dictionary];

    NSInteger purgeVal = (self.purgeCheck.state == NSControlStateValueOn) ? MAX(1, self.purgeMinutesField.integerValue) : 0;
    domain[@"LastAnswersPurgeTime"] = [NSString stringWithFormat:@"%ld", (long)purgeVal];
    domain[@"ShowCostCenterNotifications"] = (self.notificationsCheck.state == NSControlStateValueOn) ? @"1" : @"0";

    NSInteger port = self.serverPortField.integerValue;
    if (port > 0 && port <= 65535) {
        domain[@"Popup Server Port"] = [NSString stringWithFormat:@"%ld", (long)port];
    }
    NSInteger timeout = self.serverTimeoutField.integerValue;
    if (timeout > 0) {
        domain[@"Popup Server Timeout"] = [NSString stringWithFormat:@"%ld", (long)timeout];
    }

    [ud setPersistentDomain:domain forName:kPUPreferencesDomain];
    [ud synchronize];

    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"Settings Saved";
    alert.informativeText = @"Pharos Popup Client preferences have been updated.";
    [alert beginSheetModalForWindow:self.window completionHandler:nil];
}

- (void)clearSavedAnswers:(id)sender {
    (void)sender;
    NSURL *url = [self lastAnswersCacheURL];
    NSAlert *alert = [[NSAlert alloc] init];
    if (![[NSFileManager defaultManager] fileExistsAtPath:url.path]) {
        alert.messageText = @"No Saved Answers were found.";
    } else {
        NSError *err = nil;
        if ([[NSFileManager defaultManager] removeItemAtURL:url error:&err]) {
            alert.messageText = @"Saved Answers Cleared Successfully";
        } else {
            alert.messageText = @"Failed to clear Saved Answers";
            alert.informativeText = err.localizedDescription ?: @"";
        }
    }
    [alert beginSheetModalForWindow:self.window completionHandler:nil];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    NSRect frame = NSMakeRect(0, 0, 440, 270);
    self.window = [[NSWindow alloc] initWithContentRect:frame
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"Pharos Popup Configuration";
    [self.window center];

    NSView *cv = self.window.contentView;
    NSStackView *stack = [[NSStackView alloc] initWithFrame:NSInsetRect(cv.bounds, 20, 20)];
    stack.orientation = NSUserInterfaceLayoutOrientationVertical;
    stack.alignment = NSLayoutAttributeLeading;
    stack.spacing = 12;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [cv addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:cv.topAnchor constant:20],
        [stack.bottomAnchor constraintEqualToAnchor:cv.bottomAnchor constant:-20],
        [stack.leadingAnchor constraintEqualToAnchor:cv.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:cv.trailingAnchor constant:-20],
    ]];

    self.purgeCheck = [NSButton checkboxWithTitle:@"Expire saved answers after (minutes):"
                                           target:self
                                           action:@selector(purgeCheckToggled:)];
    self.purgeMinutesField = [[NSTextField alloc] initWithFrame:NSZeroRect];
    [self.purgeMinutesField.widthAnchor constraintEqualToConstant:70].active = YES;
    NSStackView *purgeRow = [NSStackView stackViewWithViews:@[self.purgeCheck, self.purgeMinutesField]];
    purgeRow.spacing = 8;
    [stack addArrangedSubview:purgeRow];

    self.notificationsCheck = [NSButton checkboxWithTitle:@"Show cost center notifications"
                                                   target:nil
                                                   action:nil];
    [stack addArrangedSubview:self.notificationsCheck];

    NSTextField *portLbl = [NSTextField labelWithString:@"Popup Server Port:"];
    self.serverPortField = [[NSTextField alloc] initWithFrame:NSZeroRect];
    [self.serverPortField.widthAnchor constraintEqualToConstant:80].active = YES;
    NSStackView *portRow = [NSStackView stackViewWithViews:@[portLbl, self.serverPortField]];
    [stack addArrangedSubview:portRow];

    NSTextField *toLbl = [NSTextField labelWithString:@"Server Timeout (sec):"];
    self.serverTimeoutField = [[NSTextField alloc] initWithFrame:NSZeroRect];
    [self.serverTimeoutField.widthAnchor constraintEqualToConstant:80].active = YES;
    NSStackView *toRow = [NSStackView stackViewWithViews:@[toLbl, self.serverTimeoutField]];
    [stack addArrangedSubview:toRow];

    NSButton *clearBtn = [NSButton buttonWithTitle:@"Clear Saved Answers"
                                            target:self
                                            action:@selector(clearSavedAnswers:)];
    NSButton *saveBtn = [NSButton buttonWithTitle:@"Save Changes"
                                           target:self
                                           action:@selector(saveChanges:)];
    saveBtn.keyEquivalent = @"\r";
    NSView *spacer = [[NSView alloc] init];
    [spacer setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSStackView *btnRow = [NSStackView stackViewWithViews:@[clearBtn, spacer, saveBtn]];
    [btnRow.widthAnchor constraintEqualToConstant:400].active = YES;
    [stack addArrangedSubview:btnRow];

    [self loadSettings];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return YES;
}

@end

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        PCAppDelegate *del = [[PCAppDelegate alloc] init];
        app.delegate = del;
        [app run];
    }
    return 0;
}
