#import <Cocoa/Cocoa.h>

@interface UIAppDelegate : NSObject <NSApplicationDelegate>
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) NSButton *popupCheck;
@property (nonatomic, strong) NSButton *uninstallerCheck;
@property (nonatomic, strong) NSTextField *statusLabel;
@end

@implementation UIAppDelegate

- (BOOL)runPrivilegedShellScript:(NSString *)scriptPath error:(NSString **)outErr {
    NSString *appleScriptSrc = [NSString stringWithFormat:
        @"do shell script \"/bin/sh \" & quoted form of \"%@\" with administrator privileges",
        [scriptPath stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""]];
    NSAppleScript *as = [[NSAppleScript alloc] initWithSource:appleScriptSrc];
    NSDictionary *errDict = nil;
    NSAppleEventDescriptor *res = [as executeAndReturnError:&errDict];
    if (!res) {
        if (outErr) *outErr = errDict[NSAppleScriptErrorMessage] ?: @"Administrator authorization failed or was cancelled.";
        return NO;
    }
    return YES;
}

- (void)uninstallClicked:(id)sender {
    (void)sender;
    NSMutableArray<NSString *> *scripts = [NSMutableArray array];
    NSString *popupRemove = @"/Library/Application Support/Pharos/Popup.app/Contents/Resources/Remove.sh";
    NSString *uninstRemove = @"/Library/Application Support/Pharos/Utilities/Uninstaller.app/Contents/Resources/Remove.sh";

    if (self.popupCheck.state == NSControlStateValueOn &&
        [[NSFileManager defaultManager] isExecutableFileAtPath:popupRemove]) {
        [scripts addObject:popupRemove];
    }
    if (self.uninstallerCheck.state == NSControlStateValueOn &&
        [[NSFileManager defaultManager] isExecutableFileAtPath:uninstRemove]) {
        [scripts addObject:uninstRemove];
    }

    if (scripts.count == 0) {
        self.statusLabel.stringValue = @"Nothing selected to uninstall.";
        return;
    }

    NSMutableArray<NSString *> *cmds = [NSMutableArray array];
    for (NSString *s in scripts) {
        [cmds addObject:[NSString stringWithFormat:@"/bin/sh '%@'", s]];
    }
    NSString *combined = [cmds componentsJoinedByString:@" && "];
    NSString *appleScriptSrc = [NSString stringWithFormat:
        @"do shell script \"%@\" with administrator privileges",
        [combined stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""]];

    NSAppleScript *as = [[NSAppleScript alloc] initWithSource:appleScriptSrc];
    NSDictionary *errDict = nil;
    NSAppleEventDescriptor *res = [as executeAndReturnError:&errDict];

    NSAlert *alert = [[NSAlert alloc] init];
    if (res) {
        alert.messageText = @"Uninstall Complete";
        alert.informativeText = @"Selected Pharos / PawPrint components and printers have been removed.";
        [alert runModal];
        [NSApp terminate:nil];
    } else {
        alert.alertStyle = NSAlertStyleWarning;
        alert.messageText = @"Uninstall Failed";
        alert.informativeText = errDict[NSAppleScriptErrorMessage] ?: @"Authorization cancelled.";
        [alert beginSheetModalForWindow:self.window completionHandler:nil];
    }
}

- (void)cancelClicked:(id)sender {
    (void)sender;
    [NSApp terminate:nil];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    NSRect frame = NSMakeRect(0, 0, 420, 210);
    self.window = [[NSWindow alloc] initWithContentRect:frame
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"Pharos / PawPrint Uninstaller";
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

    NSTextField *hdr = [NSTextField labelWithString:@"Select components to uninstall:"];
    hdr.font = [NSFont boldSystemFontOfSize:14];
    [stack addArrangedSubview:hdr];

    self.popupCheck = [NSButton checkboxWithTitle:@"Pharos Popup Client, Notify, and PawPrint Printers" target:nil action:nil];
    self.popupCheck.state = NSControlStateValueOn;
    [stack addArrangedSubview:self.popupCheck];

    self.uninstallerCheck = [NSButton checkboxWithTitle:@"Pharos Uninstaller" target:nil action:nil];
    self.uninstallerCheck.state = NSControlStateValueOn;
    [stack addArrangedSubview:self.uninstallerCheck];

    self.statusLabel = [NSTextField labelWithString:@""];
    self.statusLabel.textColor = [NSColor secondaryLabelColor];
    [stack addArrangedSubview:self.statusLabel];

    NSView *spacer = [[NSView alloc] init];
    [spacer setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSButton *cancelBtn = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(cancelClicked:)];
    cancelBtn.keyEquivalent = @"\x1b";
    NSButton *uninstBtn = [NSButton buttonWithTitle:@"Uninstall" target:self action:@selector(uninstallClicked:)];
    uninstBtn.keyEquivalent = @"\r";
    NSStackView *btnRow = [NSStackView stackViewWithViews:@[spacer, cancelBtn, uninstBtn]];
    [btnRow.widthAnchor constraintEqualToConstant:380].active = YES;
    [stack addArrangedSubview:btnRow];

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
        UIAppDelegate *del = [[UIAppDelegate alloc] init];
        app.delegate = del;
        [app run];
    }
    return 0;
}
